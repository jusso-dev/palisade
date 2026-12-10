//! How lab guests reach the server, and nothing else (#240).
//!
//! - `nat`: the guest stays on the hypervisor's restricted user network
//!   (no egress, #26). Two guest forwards map [`GUEST_SERVER_ADDR`] on the
//!   guest side to the local server's ports on the host, and a hosts entry
//!   names that address [`LAB_SERVER_NAME`], which the server certificate
//!   carries. Only a local server works this way.
//! - `bridged` and `overlay`: the guest also joins an operator-chosen host
//!   bridge. Windows Firewall in the guest then blocks every outbound
//!   connection except to the server's addresses and any `--allow-egress`
//!   networks (the overlay's range), so the default is still no egress.
//!   The lab never installs or configures a VPN client: under `overlay` an
//!   optional operator hook (`--guest-bootstrap`) joins the guest to the
//!   overlay first.
//!
//! Everything here builds scripts and plans; nothing runs.

use std::net::{IpAddr, Ipv4Addr};

use palisade_vmtest::backend::GuestForward;

use super::NetworkProfile;

/// The server's address inside a `nat` guest's virtual network.
pub const GUEST_SERVER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 100);
/// The DNS name `nat` guests use for the local server.
pub const LAB_SERVER_NAME: &str = "palisade-lab";
/// Where lab files go in a guest.
pub const GUEST_DIR: &str = r"C:\PalisadeLab";

/// The two guest forwards for a local server on `admin_port` and
/// `agent_port` under `nat`.
pub fn nat_forwards(admin_port: u16, agent_port: u16) -> Vec<GuestForward> {
    [admin_port, agent_port]
        .into_iter()
        .map(|port| GuestForward {
            guest_addr: GUEST_SERVER_ADDR,
            guest_port: port,
            host_addr: Ipv4Addr::LOCALHOST,
            host_port: port,
        })
        .collect()
}

/// Checks the profile against the server choice and options.
pub fn check_profile(
    profile: NetworkProfile,
    remote: bool,
    bridge: Option<&str>,
    bootstrap: bool,
) -> Result<(), String> {
    match profile {
        NetworkProfile::Nat if bridge.is_some() => Err(
            "--bridge is for --network bridged or overlay: a `nat` guest joins no host network"
                .to_owned(),
        ),
        NetworkProfile::Nat if remote => Err(
            "--network nat reaches only a server on this host; use --network bridged or overlay for --server <url>"
                .to_owned(),
        ),
        NetworkProfile::Bridged | NetworkProfile::Overlay if bridge.is_none() => Err(format!(
            "--network {profile} needs --bridge <name>: the host bridge guests join"
        )),
        NetworkProfile::Nat | NetworkProfile::Bridged if bootstrap => Err(
            "--guest-bootstrap is for --network overlay, to join guests to the operator's overlay"
                .to_owned(),
        ),
        _ => Ok(()),
    }
}

/// Parses `--allow-egress` networks: `a.b.c.d/n` or a single address.
pub fn parse_cidrs(raw: &[String]) -> Result<Vec<String>, String> {
    raw.iter()
        .map(|c| {
            let (addr, len) = c.split_once('/').unwrap_or((c, ""));
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("--allow-egress `{c}` is not an address or network"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if !len.is_empty() && len.parse::<u8>().map_or(true, |l| l > max) {
                return Err(format!("--allow-egress `{c}` has a bad prefix length"));
            }
            Ok(c.clone())
        })
        .collect()
}

/// Quotes `s` for a single-quoted PowerShell string.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The guest script that maps `name` to `addr` in the hosts file.
pub fn hosts_script(name: &str, addr: IpAddr) -> String {
    let hosts = r"$env:SystemRoot\System32\drivers\etc\hosts";
    format!(
        "$ErrorActionPreference = 'Stop'; $line = {line}; \
         if (-not (Select-String -Path \"{hosts}\" -SimpleMatch -Pattern $line -Quiet)) \
         {{ Add-Content -Path \"{hosts}\" -Value $line }}",
        line = ps_quote(&format!("{addr} {name}")),
    )
}

/// The guest script that blocks outbound traffic except to `allow`
/// (bridged and overlay). The guest's own loopback stays open, and replies
/// to inbound management connections are stateful, so they need no rule.
///
/// Explicit outbound Allow rules override `DefaultOutboundAction Block`, so
/// every enabled outbound Allow rule the image or the bootstrap hook left
/// is disabled first, except [`KEPT_OUTBOUND_RULES`] (address
/// configuration on the bridge). The lab's rule is then the only way to
/// another host. DNS is not kept: the guest reaches the server by a hosts
/// entry ([`hosts_script`]), and an overlay's resolvers, like the rest of
/// its traffic, belong in `allow` (`--allow-egress`).
///
/// The local changes reach only the persistent store. Group Policy can
/// still add outbound Allow rules or a profile that allows outbound, and
/// those win, so the script then checks the effective policy (`ActiveStore`)
/// and fails, refusing to provision, unless every profile blocks outbound
/// and no outbound Allow rule is left but the lab's and the kept ones.
pub fn egress_script(allow: &[String]) -> String {
    let keep = KEPT_OUTBOUND_RULES
        .iter()
        .map(|n| format!("$_.Name -notlike {}", ps_quote(n)))
        .collect::<Vec<_>>()
        .join(" -and ");
    let list = allow
        .iter()
        .map(|a| ps_quote(a))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "$ErrorActionPreference = 'Stop'; \
         Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block; \
         Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True \
           | Where-Object {{ $_.Group -ne 'PalisadeFleetLab' -and {keep} }} | Disable-NetFirewallRule; \
         Get-NetFirewallRule -Group 'PalisadeFleetLab' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; \
         New-NetFirewallRule -Group 'PalisadeFleetLab' -DisplayName 'Palisade fleet lab: server and overlay' \
           -Direction Outbound -Action Allow -RemoteAddress @({list}) | Out-Null; \
         $open = Get-NetFirewallProfile -PolicyStore ActiveStore \
           | Where-Object {{ \"$($_.Enabled)\" -ne 'True' -or \"$($_.DefaultOutboundAction)\" -ne 'Block' }}; \
         if ($open) {{ throw ('effective firewall policy does not block outbound on: ' + (($open | ForEach-Object Name) -join ', ')) }}; \
         $extra = Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True \
           | Where-Object {{ $_.Group -ne 'PalisadeFleetLab' -and {keep} }}; \
         if ($extra) {{ throw ('effective firewall policy allows outbound beyond the lab allowlist: ' + (($extra | ForEach-Object DisplayName) -join ', ')) }}"
    )
}

/// The built-in outbound rules [`egress_script`] leaves enabled, by rule
/// name (stable across Windows display languages): DHCP and IPv6 neighbour
/// discovery, which address the guest on its bridge and reach no other
/// network.
pub const KEPT_OUTBOUND_RULES: &[&str] = &[
    "CoreNet-DHCP-Out",
    "CoreNet-DHCPV6-Out",
    "CoreNet-ICMP6-NDS-Out",
    "CoreNet-ICMP6-NDA-Out",
    "CoreNet-ICMP6-RS-Out",
    "CoreNet-ICMP6-LQ-Out",
    "CoreNet-ICMP6-LR-Out",
    "CoreNet-ICMP6-LR2-Out",
    "CoreNet-ICMP6-LD-Out",
    "CoreNet-ICMP6-PTB-Out",
    "CoreNet-IGMP-Out",
];

/// The guest script that renames the computer (applied on the next boot).
pub fn rename_script(hostname: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; if ($env:COMPUTERNAME -ne {name}) {{ Rename-Computer -NewName {name} -Force }}",
        name = ps_quote(hostname)
    )
}

/// The guest script that points the installed agent service at the server
/// for its first enrolment and restarts it. The registration code is read
/// from `code_file` in the guest, never from the script text, and the file
/// is deleted once read.
pub fn enrol_script(server: &str, pin: &str, code_file: &str) -> String {
    let key = r"HKLM:\SYSTEM\CurrentControlSet\Services\PalisadeAgent";
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $code = (Get-Content -LiteralPath {file} -Raw).Trim(); \
         Remove-Item -LiteralPath {file} -Force; \
         Set-ItemProperty -Path '{key}' -Name Environment -Type MultiString -Value @(\
           ('PALISADE_SERVER=' + {server}), ('PALISADE_CA_PIN=' + {pin}), ('PALISADE_REGCODE=' + $code)); \
         Remove-Variable code; \
         sc.exe stop PalisadeAgent | Out-Null; \
         $deadline = (Get-Date).AddSeconds(60); \
         while ((Get-Service PalisadeAgent).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) {{ Start-Sleep 1 }}; \
         sc.exe start PalisadeAgent | Out-Null",
        file = ps_quote(code_file),
        server = ps_quote(server),
        pin = ps_quote(pin),
    )
}

/// The guest script that removes the bootstrap environment (and with it the
/// registration code) once the device has enrolled, then checks it is gone.
/// An entry that is already absent is success; a failed removal fails the
/// script. The service keeps running on its stored identity.
pub fn clear_enrol_script() -> String {
    let key = r"HKLM:\SYSTEM\CurrentControlSet\Services\PalisadeAgent";
    format!(
        "$ErrorActionPreference = 'Stop'; $key = '{key}'; \
         if ($null -ne (Get-Item -LiteralPath $key).GetValue('Environment')) \
         {{ Remove-ItemProperty -LiteralPath $key -Name Environment }}; \
         if ($null -ne (Get-Item -LiteralPath $key).GetValue('Environment')) \
         {{ throw 'the bootstrap environment (and its registration code) is still set' }}"
    )
}

/// The guest script that turns on the agent's local runtime event sink
/// (`[local_events] enabled = true` in `agent.toml`, #197), the record
/// `fleet exec` checks decisions against. A file without the table gets
/// it; a file that already has the table must already enable it, or the
/// script fails rather than guess at an operator's settings. The agent
/// reads it on its next start (the enrol script restarts it).
pub fn local_events_script() -> String {
    "$ErrorActionPreference = 'Stop'; \
     $p = Join-Path $env:ProgramData 'Palisade\\agent.toml'; \
     $t = if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Raw } else { '' }; \
     if ($t -match '(?m)^\\s*\\[local_events\\]') { \
       if ($t -notmatch '(?ms)^\\s*\\[local_events\\][^\\[]*?^\\s*enabled\\s*=\\s*true') \
       { throw 'agent.toml has a [local_events] table that does not enable the runtime event sink' } \
     } else { Add-Content -LiteralPath $p -Value \"`r`n[local_events]`r`nenabled = true\" }"
        .to_owned()
}

/// The guest script that prints the installed agent's version.
pub fn version_script() -> String {
    r"(Get-Item -LiteralPath (Join-Path $env:ProgramFiles 'Palisade\palisade-agent.exe')).VersionInfo.ProductVersion".to_owned()
}

/// `msiexec` arguments for a silent install of `msi` with its log in the
/// lab folder. No enrolment property: the code never reaches a command
/// line ([`enrol_script`] supplies it).
pub fn msiexec_args(msi: &str) -> Vec<String> {
    vec![
        "/i".to_owned(),
        msi.to_owned(),
        "/qn".to_owned(),
        "/norestart".to_owned(),
        "/l*v".to_owned(),
        format!(r"{GUEST_DIR}\msiexec-install.log"),
        "NO_TRAY=1".to_owned(),
        "MODE=audit".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_guests_reach_only_the_two_server_ports_on_loopback() {
        let fwd = nat_forwards(8443, 8444);
        assert_eq!(fwd.len(), 2);
        assert!(fwd.iter().all(|f| f.host_addr.is_loopback()));
        assert_eq!(
            fwd.iter()
                .map(|f| (f.guest_port, f.host_port))
                .collect::<Vec<_>>(),
            [(8443, 8443), (8444, 8444)]
        );
    }

    #[test]
    fn profiles_need_what_they_use() {
        use NetworkProfile::*;
        assert!(check_profile(Nat, false, None, false).is_ok());
        // A bridge would give a `nat` guest a LAN NIC without the egress rules.
        assert!(check_profile(Nat, false, Some("br0"), false).is_err());
        assert!(check_profile(Nat, true, None, false).is_err());
        assert!(check_profile(Bridged, true, None, false).is_err());
        assert!(check_profile(Bridged, true, Some("br0"), false).is_ok());
        assert!(check_profile(Bridged, false, Some("br0"), true).is_err());
        assert!(check_profile(Overlay, true, Some("br-overlay"), true).is_ok());
    }

    #[test]
    fn egress_networks_are_checked() {
        assert!(parse_cidrs(&["100.64.0.0/10".into(), "fd7a::1".into()]).is_ok());
        assert!(parse_cidrs(&["100.64.0.0/33".into()]).is_err());
        assert!(parse_cidrs(&["example.org".into()]).is_err());
    }

    #[test]
    fn scripts_quote_values_and_keep_the_code_out() {
        assert_eq!(ps_quote("it's"), "'it''s'");
        let enrol = enrol_script(
            "https://palisade-lab:8443",
            "sha256/00",
            r"C:\PalisadeLab\enrol.code",
        );
        assert!(enrol.contains(r"Get-Content -LiteralPath 'C:\PalisadeLab\enrol.code'"));
        assert!(enrol.contains("Remove-Item -LiteralPath"));
        assert!(enrol.contains("'https://palisade-lab:8443'"));
        let egress = egress_script(&["192.0.2.10".into(), "100.64.0.0/10".into()]);
        assert!(egress.contains("-DefaultOutboundAction Block"));
        assert!(egress.contains("@('192.0.2.10','100.64.0.0/10')"));
        // Pre-existing outbound Allow rules are disabled before the lab's
        // rule goes in, or they would override the default block.
        let disable = egress.find("Disable-NetFirewallRule").unwrap();
        let add = egress.find("New-NetFirewallRule").unwrap();
        assert!(disable < add, "{egress}");
        assert!(egress.contains("-Direction Outbound -Action Allow -Enabled True"));
        assert!(egress.contains("$_.Group -ne 'PalisadeFleetLab'"));
        assert!(egress.contains("$_.Name -notlike 'CoreNet-DHCP-Out'"));
        assert!(!KEPT_OUTBOUND_RULES.iter().any(|r| r.contains("DNS")));
        // Then the effective policy (Group Policy included) is checked, and
        // anything beyond the allowlist fails the script.
        let verify = egress.find("-PolicyStore ActiveStore").unwrap();
        assert!(add < verify, "{egress}");
        assert!(egress.contains("Get-NetFirewallProfile -PolicyStore ActiveStore"));
        assert!(egress.contains(
            "Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True"
        ));
        assert_eq!(egress.matches("throw").count(), 2, "{egress}");
        assert_eq!(
            egress
                .matches("$_.Name -notlike 'CoreNet-DHCP-Out'")
                .count(),
            2
        );
        // Clearing the bootstrap environment verifies it, and fails loudly.
        let clear = clear_enrol_script();
        assert!(clear.contains("$ErrorActionPreference = 'Stop'"));
        assert!(clear.contains("throw"));
        assert!(!clear.contains("SilentlyContinue") && !clear.contains("exit 0"));
        assert!(
            hosts_script(LAB_SERVER_NAME, IpAddr::V4(GUEST_SERVER_ADDR))
                .contains("'10.0.2.100 palisade-lab'")
        );
        assert!(rename_script("pal-fleet-01").contains("-NewName 'pal-fleet-01'"));
        let sink = local_events_script();
        assert!(sink.contains(r"Palisade\agent.toml"), "{sink}");
        assert!(sink.contains("[local_events]`r`nenabled = true"), "{sink}");
        assert!(sink.contains("throw"), "{sink}");
        let msi = msiexec_args(r"C:\PalisadeLab\palisade.msi");
        assert!(msi.iter().all(|a| !a.starts_with("ENROLL_TOKEN")));
    }
}
