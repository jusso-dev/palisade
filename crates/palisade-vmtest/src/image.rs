//! Windows base-image builder, `autounattend.xml` generator, credentials store,
//! and manifest management (`cargo xtask vm image build|list|delete`, #26).

use std::fmt;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use palisade_core::platform::Clock;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::backend::{VmArch, VmBackend, VmSpec};
use crate::clock::format_utc_iso8601;
use crate::error::{Result, VmError};
use crate::os_ids::{
    COMP_FIREWALL, COMP_INTL_CORE, COMP_INTL_PE, COMP_SETUP, COMP_SHELL_SETUP, PUBLIC_KEY_TOKEN,
    UNATTEND_XMLNS, WCM_XMLNS, XSI_XMLNS,
};

/// Supported Windows guest operating-system profiles for VM images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestOs {
    /// Windows 11 24H2.
    #[serde(rename = "win11-24h2")]
    Win1124h2,
    /// Windows 11 23H2.
    #[serde(rename = "win11-23h2")]
    Win1123h2,
    /// Windows 10 22H2.
    #[serde(rename = "win10-22h2")]
    Win1022h2,
    /// Windows Server 2022 (Server Core).
    #[serde(rename = "server2022-core")]
    Server2022Core,
    /// Windows Server 2022 (Desktop Experience).
    #[serde(rename = "server2022")]
    Server2022,
    /// Windows Server 2025 (Server Core).
    #[serde(rename = "server2025-core")]
    Server2025Core,
    /// Windows Server 2025 (Desktop Experience).
    #[serde(rename = "server2025")]
    Server2025,
}

impl GuestOs {
    /// All supported guest OS identifiers in display order.
    pub const ALL: &'static [Self] = &[
        Self::Win1124h2,
        Self::Win1123h2,
        Self::Win1022h2,
        Self::Server2022Core,
        Self::Server2022,
        Self::Server2025Core,
        Self::Server2025,
    ];

    /// Canonical CLI name (`win11-24h2`, `server2022-core`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Win1124h2 => "win11-24h2",
            Self::Win1123h2 => "win11-23h2",
            Self::Win1022h2 => "win10-22h2",
            Self::Server2022Core => "server2022-core",
            Self::Server2022 => "server2022",
            Self::Server2025Core => "server2025-core",
            Self::Server2025 => "server2025",
        }
    }

    /// Reference OS build number string recorded in the image manifest.
    #[must_use]
    pub const fn default_build(self) -> &'static str {
        match self {
            Self::Win1124h2 => "10.0.26100",
            Self::Win1123h2 => "10.0.22631",
            Self::Win1022h2 => "10.0.19045",
            Self::Server2022Core | Self::Server2022 => "10.0.20348",
            Self::Server2025Core | Self::Server2025 => "10.0.26100",
        }
    }

    /// Expected Windows Setup image index (`install.wim` edition selector).
    #[must_use]
    pub const fn default_image_index(self) -> u32 {
        match self {
            Self::Win1124h2 | Self::Win1123h2 | Self::Win1022h2 => 1,
            Self::Server2022Core | Self::Server2025Core => 1,
            Self::Server2022 | Self::Server2025 => 2,
        }
    }

    /// Parses a guest OS identifier.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::InvalidInput`] if `value` is not one of the supported OS profiles.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "win11-24h2" => Ok(Self::Win1124h2),
            "win11-23h2" => Ok(Self::Win1123h2),
            "win10-22h2" => Ok(Self::Win1022h2),
            "server2022-core" => Ok(Self::Server2022Core),
            "server2022" => Ok(Self::Server2022),
            "server2025-core" => Ok(Self::Server2025Core),
            "server2025" => Ok(Self::Server2025),
            other => {
                let valid = Self::ALL
                    .iter()
                    .map(|os| os.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(VmError::InvalidInput(format!(
                    "unsupported OS `{other}`; expected one of: {valid}"
                )))
            }
        }
    }
}

impl fmt::Display for GuestOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-image random guest credentials, stored host-side only and never logged.
///
/// Both [`fmt::Debug`] and [`fmt::Display`] always emit `[REDACTED]` for
/// passwords, and [`Drop`] zeroizes the password buffers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCredentials {
    /// Local administrator account name (`paladmin`).
    pub admin_user: String,
    /// Random password generated for `paladmin`.
    admin_password: String,
    /// Unprivileged standard user account name (`paluser`).
    pub standard_user: String,
    /// Random password generated for `paluser`.
    standard_password: String,
}

impl GuestCredentials {
    /// Generates fresh random passwords for `paladmin` and `paluser` using `ring::rand::SystemRandom`.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::Backend`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            admin_user: "paladmin".to_owned(),
            admin_password: random_password(24)?,
            standard_user: "paluser".to_owned(),
            standard_password: random_password(24)?,
        })
    }

    /// Creates credentials from explicit passwords (primarily for deterministic tests).
    #[must_use]
    pub fn from_parts(
        admin_password: impl Into<String>,
        standard_password: impl Into<String>,
    ) -> Self {
        Self {
            admin_user: "paladmin".to_owned(),
            admin_password: admin_password.into(),
            standard_user: "paluser".to_owned(),
            standard_password: standard_password.into(),
        }
    }

    /// Returns the administrator password for passing to `autounattend.xml` or guest transport.
    #[must_use]
    pub fn admin_password(&self) -> &str {
        &self.admin_password
    }

    /// Returns the standard user password for passing to `autounattend.xml` or `pal-guest-helper`.
    #[must_use]
    pub fn standard_password(&self) -> &str {
        &self.standard_password
    }

    /// Persists credentials to `path` on the host with owner-only permissions (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`VmError::Io`] if writing or setting permissions fails.
    pub fn write_host_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| VmError::io(format!("creating {}", parent.display()), e))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| VmError::Parse(format!("serialising credentials: {e}")))?;
        fs::write(path, json)
            .map_err(|e| VmError::io(format!("writing credentials {}", path.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(path, perms)
                .map_err(|e| VmError::io(format!("chmod 0600 {}", path.display()), e))?;
        }
        Ok(())
    }

    /// Loads host-side credentials from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::Io`] or [`VmError::Parse`] if reading or decoding fails.
    pub fn read_host_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|e| VmError::io(format!("reading credentials {}", path.display()), e))?;
        serde_json::from_str(&text)
            .map_err(|e| VmError::Parse(format!("decoding credentials {}: {e}", path.display())))
    }
}

impl fmt::Debug for GuestCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestCredentials")
            .field("admin_user", &self.admin_user)
            .field("admin_password", &"[REDACTED]")
            .field("standard_user", &self.standard_user)
            .field("standard_password", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for GuestCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "GuestCredentials(admin={}, password=[REDACTED], user={}, password=[REDACTED])",
            self.admin_user, self.standard_user
        )
    }
}

impl Drop for GuestCredentials {
    fn drop(&mut self) {
        self.admin_password.zeroize();
        self.standard_password.zeroize();
    }
}

/// Scrubs every guest password (and any extra secrets) from collected logs or error text.
#[must_use]
pub fn redact_secrets(text: &str, creds: Option<&GuestCredentials>, extra: &[&str]) -> String {
    let mut out = text.to_owned();
    if let Some(c) = creds {
        if !c.admin_password.is_empty() {
            out = out.replace(&c.admin_password, "[REDACTED]");
        }
        if !c.standard_password.is_empty() {
            out = out.replace(&c.standard_password, "[REDACTED]");
        }
    }
    for secret in extra {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// Generates a Windows-complexity-compliant password containing upper, lower, digit, and symbol.
fn random_password(len: usize) -> Result<String> {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#$%^-_+=";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^-_+=";

    let effective_len = len.max(16);
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; effective_len];
    rng.fill(&mut bytes).map_err(|_| {
        VmError::backend("image", "generate_password", "OS random generator failed")
    })?;

    let mut out = String::with_capacity(effective_len);
    // Guarantee all four Windows password complexity classes.
    out.push(char::from(UPPER[usize::from(bytes[0]) % UPPER.len()]));
    out.push(char::from(LOWER[usize::from(bytes[1]) % LOWER.len()]));
    out.push(char::from(DIGIT[usize::from(bytes[2]) % DIGIT.len()]));
    out.push(char::from(SYMBOL[usize::from(bytes[3]) % SYMBOL.len()]));
    for &b in &bytes[4..] {
        out.push(char::from(ALL[usize::from(b) % ALL.len()]));
    }
    bytes.zeroize();
    Ok(out)
}

/// Parameters for building a disposable Windows VM base image.
#[derive(Debug, Clone)]
pub struct ImageBuildConfig {
    /// Target Windows OS profile.
    pub os: GuestOs,
    /// Target CPU architecture.
    pub arch: VmArch,
    /// Path to the Windows installation ISO on the host.
    pub iso_path: PathBuf,
    /// Enable kernel test signing (`bcdedit /set testsigning on` + reboot, Secure Boot off).
    pub test_signing: bool,
    /// Optional path to the #25 test CA certificate (`.crt` / `.cer`) to trust in the guest.
    pub test_ca_cert_path: Option<PathBuf>,
    /// Optional custom image name (defaults to `<os>-<arch>[-testsign]`).
    pub name: Option<String>,
}

impl ImageBuildConfig {
    /// Canonical image name derived from OS, architecture, and test-signing flag.
    #[must_use]
    pub fn resolved_name(&self) -> String {
        if let Some(ref custom) = self.name {
            return custom.clone();
        }
        if self.test_signing {
            format!("{}-{}-testsign", self.os, self.arch)
        } else {
            format!("{}-{}", self.os, self.arch)
        }
    }
}

/// JSON manifest persisted alongside every built VM base image.
///
/// Records OS build, architecture, snapshot name, firmware security flags, and
/// cryptographic hashes of inputs and outputs. Passwords are NEVER stored here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifest {
    /// Schema version of the image manifest format.
    pub schema_version: u32,
    /// Unique image identifier (for example `win11-24h2-x64`).
    pub name: String,
    /// Target Windows OS profile.
    pub os: GuestOs,
    /// Windows OS build string (for example `10.0.26100`).
    pub os_build: String,
    /// Target CPU architecture.
    pub arch: VmArch,
    /// Base snapshot name created after unattended provisioning (`clean`).
    pub base_snapshot: String,
    /// Whether Windows test signing (`bcdedit /set testsigning on`) is enabled.
    pub test_signing: bool,
    /// Whether UEFI Secure Boot is enabled (`false` when `test_signing` is `true`).
    pub secure_boot: bool,
    /// SHA-256 hex digest of the source Windows ISO.
    pub iso_sha256: String,
    /// SHA-256 hex digest of the generated `autounattend.xml`.
    pub autounattend_sha256: String,
    /// SHA-256 hex digest of the base disk file at `clean` snapshot time.
    pub disk_sha256: String,
    /// Optional SHA-256 hex digest of the installed #25 test CA certificate.
    pub test_ca_sha256: Option<String>,
    /// Path to the base disk image.
    pub disk_path: PathBuf,
    /// Path to the host-side restricted credentials file (passwords are never in this manifest).
    pub credentials_path: PathBuf,
    /// RFC 3339 UTC timestamp when the image was built.
    pub created_utc: String,
}

/// Generates a Windows `autounattend.xml` answer file for unattended VM provisioning.
///
/// Configures:
/// - `paladmin` (local `Administrators` group) and `paluser` (standard `Users` group)
///   with per-image random passwords from `creds`.
/// - OpenSSH Server and WinRM HTTPS (port 5986) for host-to-guest control.
/// - Disables automatic Windows Update during tests (`wuauserv` + `AU\NoAutoUpdate`).
/// - Sets timezone to `UTC` and runs a `w32tm` time-sync check.
/// - Imports the #25 test CA certificate into `LocalMachine\Root`.
/// - When `config.test_signing` is true, enables `bcdedit /set testsigning on`
///   and triggers a clean reboot (paired with `secure_boot = false` in firmware).
#[must_use]
pub fn render_autounattend_xml(config: &ImageBuildConfig, creds: &GuestCredentials) -> String {
    let arch = config.arch.unattend_arch();
    let image_index = config.os.default_image_index();
    let admin_pw = xml_escape(creds.admin_password());
    let user_pw = xml_escape(creds.standard_password());
    let admin_user = xml_escape(&creds.admin_user);
    let std_user = xml_escape(&creds.standard_user);

    let mut commands: Vec<(u32, &str, String)> = vec![
        (
            1,
            "Disable automatic Windows Update during tests",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Stop-Service wuauserv -Force -ErrorAction SilentlyContinue; Set-Service wuauserv -StartupType Disabled; New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Windows\\WindowsUpdate\\AU' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Windows\\WindowsUpdate\\AU' -Name NoAutoUpdate -Type DWord -Value 1\"".to_owned(),
        ),
        (
            2,
            "Enable OpenSSH Server and firewall rule",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction SilentlyContinue; Set-Service -Name sshd -StartupType Automatic; Start-Service sshd; New-NetFirewallRule -Name PalisadeTestSSH -DisplayName PalisadeTestSSH -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction SilentlyContinue\"".to_owned(),
        ),
        (
            3,
            "Enable WinRM HTTPS management endpoint",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Enable-PSRemoting -Force -SkipNetworkProfileCheck; $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\\LocalMachine\\My; winrm create winrm/config/Listener?Address=*+Transport=HTTPS (@{Hostname=$env:COMPUTERNAME; CertificateThumbprint=$c.Thumbprint}); New-NetFirewallRule -Name PalisadeTestWinRM -DisplayName PalisadeTestWinRM -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 5986 -ErrorAction SilentlyContinue\"".to_owned(),
        ),
        (
            4,
            "Set UTC timezone and verify time sync",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"tzutil /s UTC; Set-Service w32time -StartupType Automatic; Start-Service w32time -ErrorAction SilentlyContinue; w32tm /resync /nowait; w32tm /query /status\"".to_owned(),
        ),
        (
            5,
            "Install Palisade test CA into LocalMachine Trusted Root store",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"if (Test-Path 'D:\\palisade-test-ca.crt') { Import-Certificate -FilePath 'D:\\palisade-test-ca.crt' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null } elseif (Test-Path 'E:\\palisade-test-ca.crt') { Import-Certificate -FilePath 'E:\\palisade-test-ca.crt' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null }\"".to_owned(),
        ),
        (
            6,
            "Install pal-guest-helper into C:\\PalisadeTest",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"New-Item -ItemType Directory -Path 'C:\\PalisadeTest' -Force | Out-Null; foreach ($drv in @('D:', 'E:')) { $p = Join-Path $drv 'pal-guest-helper.exe'; if (Test-Path $p) { Copy-Item $p 'C:\\PalisadeTest\\pal-guest-helper.exe' -Force } }\"".to_owned(),
        ),
    ];

    if config.test_signing {
        commands.push((
            7,
            "Enable Windows test signing for kernel driver testing and reboot",
            "cmd.exe /c \"bcdedit /set testsigning on && shutdown /r /t 5 /c PalisadeTestSigningReboot\"".to_owned(),
        ));
    }

    let mut first_logon_xml = String::new();
    for (order, desc, cmd) in &commands {
        first_logon_xml.push_str(&format!(
            "        <SynchronousCommand wcm:action=\"add\">\n\
             \x20         <Order>{order}</Order>\n\
             \x20         <Description>{}</Description>\n\
             \x20         <CommandLine>{}</CommandLine>\n\
             \x20         <RequiresUserInput>false</RequiresUserInput>\n\
             \x20       </SynchronousCommand>\n",
            xml_escape(desc),
            xml_escape(cmd),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="{UNATTEND_XMLNS}" xmlns:wcm="{WCM_XMLNS}" xmlns:xsi="{XSI_XMLNS}">
  <settings pass="windowsPE">
    <component name="{COMP_INTL_PE}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="{COMP_SETUP}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>EFI</Type>
              <Size>260</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Type>MSR</Type>
              <Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>{image_index}</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="{COMP_SHELL_SETUP}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="{COMP_FIREWALL}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <DomainProfile_EnableFirewall>true</DomainProfile_EnableFirewall>
      <PrivateProfile_EnableFirewall>true</PrivateProfile_EnableFirewall>
      <PublicProfile_EnableFirewall>true</PublicProfile_EnableFirewall>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="{COMP_INTL_CORE}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="{COMP_SHELL_SETUP}" processorArchitecture="{arch}" publicKeyToken="{PUBLIC_KEY_TOKEN}" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <TimeZone>UTC</TimeZone>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{admin_user}</Name>
            <DisplayName>Palisade Test Admin</DisplayName>
            <Group>Administrators</Group>
            <Password>
              <Value>{admin_pw}</Value>
              <PlainText>true</PlainText>
            </Password>
          </LocalAccount>
          <LocalAccount wcm:action="add">
            <Name>{std_user}</Name>
            <DisplayName>Palisade Test Standard User</DisplayName>
            <Group>Users</Group>
            <Password>
              <Value>{user_pw}</Value>
              <PlainText>true</PlainText>
            </Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>{admin_user}</Username>
        <Password>
          <Value>{admin_pw}</Value>
          <PlainText>true</PlainText>
        </Password>
      </AutoLogon>
      <FirstLogonCommands>
{first_logon_xml}      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"#
    )
}

/// Manages locally built VM base images, manifests, and host-side credentials.
#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    /// Opens (or prepares to create) an image store rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Root directory of this image store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Builds a base image: validates host tools and ISO, generates random
    /// host-side credentials and `autounattend.xml`, provisions the base disk
    /// with a `clean` snapshot via `backend`, and writes `manifest.json`.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::ToolMissing`] if hypervisor tools are missing,
    /// [`VmError::InvalidInput`] if the ISO or test CA path does not exist, or
    /// backend/I/O errors on failure.
    pub fn build(
        &self,
        config: &ImageBuildConfig,
        backend: &dyn VmBackend,
        clock: &dyn Clock,
    ) -> Result<ImageManifest> {
        backend.check_prerequisites(config.arch)?;
        if !config.iso_path.is_file() {
            return Err(VmError::InvalidInput(format!(
                "Windows installation ISO not found at `{}`. Download an evaluation ISO and pass `--iso <path>`.",
                config.iso_path.display()
            )));
        }
        if let Some(ref ca) = config.test_ca_cert_path
            && !ca.is_file()
        {
            return Err(VmError::InvalidInput(format!(
                "test CA certificate not found at `{}`; run `cargo xtask fixtures` to generate the #25 test CA",
                ca.display()
            )));
        }

        let name = config.resolved_name();
        let image_dir = self.root.join(&name);
        fs::create_dir_all(&image_dir)
            .map_err(|e| VmError::io(format!("creating image dir {}", image_dir.display()), e))?;

        let iso_sha256 = sha256_file(&config.iso_path)?;
        let test_ca_sha256 = match config.test_ca_cert_path {
            Some(ref p) => Some(sha256_file(p)?),
            None => None,
        };

        let creds = GuestCredentials::generate()?;
        let credentials_path = image_dir.join("credentials.json");
        creds.write_host_file(&credentials_path)?;

        let xml = render_autounattend_xml(config, &creds);
        let unattend_path = image_dir.join("autounattend.xml");
        fs::write(&unattend_path, &xml)
            .map_err(|e| VmError::io(format!("writing {}", unattend_path.display()), e))?;
        let autounattend_sha256 = sha256_bytes(xml.as_bytes());

        // Stage the unattended answer media directory (autounattend.xml + optional test CA).
        let seed_dir = image_dir.join("unattend-seed");
        fs::create_dir_all(&seed_dir)
            .map_err(|e| VmError::io(format!("creating seed dir {}", seed_dir.display()), e))?;
        fs::write(seed_dir.join("autounattend.xml"), &xml).map_err(|e| {
            VmError::io(
                format!("writing {}", seed_dir.join("autounattend.xml").display()),
                e,
            )
        })?;
        if let Some(ref ca) = config.test_ca_cert_path {
            fs::copy(ca, seed_dir.join("palisade-test-ca.crt"))
                .map_err(|e| VmError::io(format!("copying test CA {}", ca.display()), e))?;
        }

        // Provision the base disk and capture the `clean` snapshot through the backend.
        let disk_path = image_dir.join("base.qcow2");
        let mut spec = VmSpec::isolated(
            format!("build-{name}"),
            config.os.as_str(),
            config.arch,
            disk_path.clone(),
            image_dir.join("build-work"),
        );
        spec.secure_boot = !config.test_signing;
        spec.credentials_file = Some(credentials_path.clone());

        let provision = crate::backend::ProvisionRequest {
            spec: &spec,
            base_disk: &disk_path,
            iso_path: &config.iso_path,
            unattend_seed_dir: &seed_dir,
            unattend_media: None,
            base_snapshot: "clean",
        };
        backend.provision_base_image(&provision)?;

        let disk_sha256 = sha256_file(&disk_path)?;
        let manifest = ImageManifest {
            schema_version: 1,
            name: name.clone(),
            os: config.os,
            os_build: config.os.default_build().to_owned(),
            arch: config.arch,
            base_snapshot: "clean".to_owned(),
            test_signing: config.test_signing,
            secure_boot: !config.test_signing,
            iso_sha256,
            autounattend_sha256,
            disk_sha256,
            test_ca_sha256,
            disk_path,
            credentials_path,
            created_utc: format_utc_iso8601(clock.now_utc()),
        };

        let manifest_path = image_dir.join("manifest.json");
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| VmError::Parse(format!("serialising image manifest: {e}")))?;
        fs::write(&manifest_path, manifest_json)
            .map_err(|e| VmError::io(format!("writing {}", manifest_path.display()), e))?;
        Ok(manifest)
    }

    /// Lists every built image manifest in the store, sorted by image name.
    ///
    /// # Errors
    ///
    /// Returns an error if the store directory exists but cannot be read or a manifest is malformed.
    pub fn list(&self) -> Result<Vec<ImageManifest>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut manifests = Vec::new();
        let entries = fs::read_dir(&self.root)
            .map_err(|e| VmError::io(format!("reading image store {}", self.root.display()), e))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| VmError::io(format!("reading {}", self.root.display()), e))?;
            let manifest_path = entry.path().join("manifest.json");
            if manifest_path.is_file() {
                let text = fs::read_to_string(&manifest_path)
                    .map_err(|e| VmError::io(format!("reading {}", manifest_path.display()), e))?;
                let manifest: ImageManifest = serde_json::from_str(&text).map_err(|e| {
                    VmError::Parse(format!("invalid manifest {}: {e}", manifest_path.display()))
                })?;
                manifests.push(manifest);
            }
        }
        manifests.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(manifests)
    }

    /// Loads one image manifest by exact name.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::InvalidInput`] if no image with `name` exists.
    pub fn get(&self, name: &str) -> Result<ImageManifest> {
        let path = self.root.join(name).join("manifest.json");
        if !path.is_file() {
            return Err(VmError::InvalidInput(format!(
                "image `{name}` not found in {}; run `cargo xtask vm image list` to see available images",
                self.root.display()
            )));
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| VmError::io(format!("reading {}", path.display()), e))?;
        serde_json::from_str(&text)
            .map_err(|e| VmError::Parse(format!("invalid manifest {}: {e}", path.display())))
    }

    /// Deletes an image directory (disk, manifest, and credentials) by name.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::InvalidInput`] if `name` is invalid or does not exist.
    pub fn delete(&self, name: &str) -> Result<()> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(VmError::InvalidInput(format!(
                "invalid image name `{name}`"
            )));
        }
        let dir = self.root.join(name);
        if !dir.exists() {
            return Err(VmError::InvalidInput(format!(
                "image `{name}` does not exist in {}",
                self.root.display()
            )));
        }
        fs::remove_dir_all(&dir)
            .map_err(|e| VmError::io(format!("deleting image {}", dir.display()), e))
    }
}

/// Computes the lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Streams a file and computes its lowercase hex SHA-256 digest.
///
/// # Errors
///
/// Returns [`VmError::Io`] if the file cannot be opened or read.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).map_err(|e| VmError::io(format!("opening {}", path.display()), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| VmError::io(format!("reading {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}
