//! Login, profiles, version and completions: `pal login`, `pal logout`,
//! `pal whoami`, `pal auth token`, `pal profile`, `pal version` and
//! `pal completion`.

use std::io::IsTerminal as _;

use clap::{Args, CommandFactory as _, Subcommand};
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::config::{self, AuthMethod, Config, Profile};
use super::render::OutputFormat;
use super::{Ctx, Failure, Global, emit};
use crate::exit;

/// `pal login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Read a personal access or service token from stdin.
    #[arg(long)]
    pub token_stdin: bool,
    /// Store the token in a file readable only by you (`credentials.toml`
    /// next to the config). Without it, `pal` keeps no secret on disk and
    /// reads the token from PAL_TOKEN.
    #[arg(long)]
    pub insecure_file_store: bool,
    /// Make this profile the current one.
    #[arg(long)]
    pub set_current: bool,
}

/// `pal profile`.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List the profiles in the config file.
    List,
    /// Show one profile [default: the selected profile].
    Show { name: Option<String> },
    /// Create or update a profile from --server, --tenant, --output and --ca-cert.
    Set { name: String },
    /// Make a profile the current one.
    Use { name: String },
    /// Delete a profile and its stored credential.
    Delete { name: String },
}

/// `pal auth`.
#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Print the current access token, for piping into other tools.
    Token,
}

/// `pal completion`.
#[derive(Debug, Args)]
pub struct CompletionArgs {
    /// The shell to generate completions for.
    pub shell: clap_complete::Shell,
}

fn read_token_stdin() -> Result<Zeroizing<String>, Failure> {
    let bytes = Zeroizing::new(super::client::read_limited(
        std::io::stdin().lock(),
        (MAX_TOKEN_LEN + 2) as u64,
    )?);
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Failure::auth("malformed admin API token"))?;
    let token = Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_owned());
    ParsedToken::parse(&token).map_err(|e| Failure::auth(e.to_string()))?;
    Ok(token)
}

/// `pal login`: checks the token against the server and saves the profile.
pub fn login(global: &Global, args: &LoginArgs) -> Result<(), Failure> {
    if !args.token_stdin {
        return Err(Failure::usage(
            "pass --token-stdin and pipe a personal access or service token",
        )
        .hint("the OIDC device-code and client-credentials flows are not available yet"));
    }
    let (path, mut config, name, mut profile) = global.load()?;
    let token = read_token_stdin()?;
    let server = global
        .server
        .clone()
        .or(profile.server.clone())
        .ok_or_else(|| Failure::usage("no server: pass --server URL (or set PAL_SERVER)"))?;
    let server = super::client::check_origin(&server)?;
    let ctx = connect_with(global, &server, token.clone())?;
    let me = ctx.get("/api/v1/auth/sessions", &[])?;
    if global.dry_run {
        return Ok(());
    }
    profile.server = Some(server.clone());
    profile.auth = Some(AuthMethod::Token);
    if let Some(t) = &global.tenant {
        profile.tenant = Some(t.clone());
    }
    if let Some(o) = global.output {
        profile.output = Some(o);
    }
    if let Some(ca) = &global.ca_cert {
        profile.ca_cert = Some(ca.clone());
    }
    config.profiles.insert(name.clone(), profile);
    if args.set_current || config.current_profile.is_none() {
        config.current_profile = Some(name.clone());
    }
    config.save(&path)?;
    let stored = if args.insecure_file_store {
        config::store_token(&path, &name, Some(&token))?;
        "stored in the credentials file"
    } else {
        "not stored; export PAL_TOKEN for later commands"
    };
    let sessions = me["items"].as_array().map_or(0, Vec::len);
    if !global.quiet {
        eprintln!(
            "Logged in to {} as profile `{name}` ({sessions} active session(s)); token {stored}.",
            crate::output::escape(&server)
        );
    }
    Ok(())
}

fn connect_with(global: &Global, server: &str, token: Zeroizing<String>) -> Result<Ctx, Failure> {
    let (_, _, name, profile) = global.load()?;
    let ca = global.ca_cert.clone().or(profile.ca_cert);
    let client = super::client::Client::new(super::client::Settings {
        server,
        token: Some(token),
        tenant: global.tenant.clone().or(profile.tenant),
        ca_cert: ca.as_deref(),
        proxy: global.proxy.as_deref(),
        timeout: std::time::Duration::from_secs(global.timeout),
        verbose: global.verbose,
        dry_run: global.dry_run,
    })?;
    Ok(Ctx {
        client,
        output: global
            .output
            .or(profile.output)
            .unwrap_or(OutputFormat::Table),
        profile: name,
        token_source: Some("stdin"),
        global: global.clone(),
    })
}

/// `pal logout`: forgets the stored token of the selected profile.
pub fn logout(global: &Global) -> Result<(), Failure> {
    let (path, _, name, _) = global.load()?;
    let removed = config::store_token(&path, &name, None)?;
    if !global.quiet {
        if removed {
            eprintln!("Removed the stored token of profile `{name}`.");
        } else {
            eprintln!("Profile `{name}` has no stored token.");
        }
        if std::env::var_os("PAL_TOKEN").is_some() {
            eprintln!("PAL_TOKEN is still set in this environment.");
        }
    }
    Ok(())
}

/// `pal whoami`: the principal, tenant and permission check of the token.
pub fn whoami(global: &Global) -> Result<(), Failure> {
    let ctx = global.connect()?;
    if !ctx.client.has_token() {
        return Err(
            Failure::auth("not logged in").hint("run `pal login --token-stdin`, or set PAL_TOKEN")
        );
    }
    let sessions = ctx.get("/api/v1/auth/sessions", &[])?;
    let token_id = ctx.client.token_prefix();
    let out = json!({
        "profile": ctx.profile,
        "server": ctx.client.base(),
        "tenant": global.tenant,
        "token_source": ctx.token_source,
        "token_prefix": token_id,
        "sessions": sessions.get("items").cloned().unwrap_or(Value::Null),
    });
    ctx.print_object(&out);
    Ok(())
}

/// `pal auth token`: prints the token. Warns when stdout is a terminal.
pub fn auth_token(global: &Global) -> Result<(), Failure> {
    let (path, _, name, _) = global.load()?;
    let token = match std::env::var("PAL_TOKEN") {
        Ok(t) if !t.trim().is_empty() => Zeroizing::new(t.trim().to_owned()),
        _ => config::stored_token(&path, &name)?.ok_or_else(|| {
            Failure::auth("no token for this profile").hint("run `pal login --token-stdin`")
        })?,
    };
    if std::io::stdout().is_terminal() {
        eprintln!("warning: printing a credential to the terminal; pipe it instead");
    }
    emit(&format!("{}\n", token.as_str()));
    Ok(())
}

/// `pal profile ...`.
pub fn profile(global: &Global, command: &ProfileCommand) -> Result<(), Failure> {
    let path = config::config_path()?;
    let mut cfg = Config::load(&path)?;
    let output = global.output.unwrap_or(OutputFormat::Table);
    let show = |name: &str, p: &Profile, current: bool| -> Value {
        json!({
            "name": name,
            "current": current,
            "server": p.server,
            "tenant": p.tenant,
            "auth": p.auth,
            "output": p.output,
            "ca_cert": p.ca_cert,
        })
    };
    match command {
        ProfileCommand::List => {
            let current = cfg.selected(None);
            let items: Vec<Value> = cfg
                .profiles
                .iter()
                .map(|(n, p)| show(n, p, *n == current))
                .collect();
            emit(&super::render::list(
                &json!({ "profiles": items }),
                "profiles",
                &["name", "current", "server", "tenant", "output"],
                output,
                &global.view(),
            )?);
        }
        ProfileCommand::Show { name } => {
            let name = name
                .clone()
                .unwrap_or_else(|| cfg.selected(global.profile.as_deref()));
            let p = cfg
                .profiles
                .get(&name)
                .ok_or_else(|| Failure::new(exit::NOT_FOUND, format!("no profile `{name}`")))?;
            emit(&super::render::object(
                &show(&name, p, cfg.selected(None) == name),
                output,
                &global.fields,
            ));
        }
        ProfileCommand::Set { name } => {
            config::check_profile_name(name)?;
            let entry = cfg.profiles.entry(name.clone()).or_default();
            if let Some(server) = &global.server {
                entry.server = Some(super::client::check_origin(server)?);
            }
            if let Some(t) = &global.tenant {
                entry.tenant = Some(t.clone());
            }
            if let Some(o) = global.output {
                entry.output = Some(o);
            }
            if let Some(ca) = &global.ca_cert {
                entry.ca_cert = Some(ca.clone());
            }
            if cfg.current_profile.is_none() {
                cfg.current_profile = Some(name.clone());
            }
            cfg.save(&path)?;
        }
        ProfileCommand::Use { name } => {
            if !cfg.profiles.contains_key(name) {
                return Err(Failure::new(
                    exit::NOT_FOUND,
                    format!("no profile `{name}`"),
                ));
            }
            cfg.current_profile = Some(name.clone());
            cfg.save(&path)?;
        }
        ProfileCommand::Delete { name } => {
            if cfg.profiles.remove(name).is_none() {
                return Err(Failure::new(
                    exit::NOT_FOUND,
                    format!("no profile `{name}`"),
                ));
            }
            global.confirm(&format!("delete profile `{name}`"))?;
            if cfg.current_profile.as_deref() == Some(name) {
                cfg.current_profile = None;
            }
            cfg.save(&path)?;
            config::store_token(&path, name, None)?;
        }
    }
    Ok(())
}

/// `pal version`: the CLI version and, with a server configured, the
/// server's version and API compatibility.
pub fn version(global: &Global) -> Result<(), Failure> {
    let cli = env!("CARGO_PKG_VERSION");
    let server = match global.connect() {
        Ok(ctx) => match ctx.get("/api/v1/about", &[]) {
            Ok(about) => Some(about),
            Err(e) => {
                eprintln!("warning: cannot read the server version: {}", e.message);
                None
            }
        },
        Err(_) => None,
    };
    let mut out = json!({ "cli_version": cli });
    if let Some(about) = &server {
        let server_version = about["server_version"].as_str().unwrap_or("");
        let api = about["api_version"].as_str().unwrap_or("");
        out["server_version"] = json!(server_version);
        out["api_version"] = json!(api);
        out["api_compatible"] = json!(api == "v1");
        if newer_by_more_than_one_minor(server_version, cli) {
            eprintln!(
                "warning: the server ({}) is more than one minor version newer than pal ({cli}); upgrade pal",
                crate::output::escape(server_version)
            );
        }
    }
    let output = global.output.unwrap_or(OutputFormat::Table);
    emit(&super::render::object(&out, output, &global.fields));
    Ok(())
}

fn major_minor(v: &str) -> Option<(u64, u64)> {
    let mut parts = v.trim_start_matches('v').split(['.', '-', '+']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Whether `server` is newer than `cli` by more than one minor version.
fn newer_by_more_than_one_minor(server: &str, cli: &str) -> bool {
    match (major_minor(server), major_minor(cli)) {
        (Some((sm, sn)), Some((cm, cn))) => sm > cm || (sm == cm && sn > cn + 1),
        _ => false,
    }
}

/// `pal completion <shell>`: prints a completion script.
pub fn completion(args: &CompletionArgs) {
    let mut cmd = crate::Cli::command();
    let mut out = Vec::new();
    clap_complete::generate(args.shell, &mut cmd, "pal", &mut out);
    emit(&String::from_utf8_lossy(&out));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_skew_warning() {
        assert!(!newer_by_more_than_one_minor("0.1.0", "0.1.0"));
        assert!(!newer_by_more_than_one_minor("0.2.5", "0.1.0"));
        assert!(newer_by_more_than_one_minor("0.3.0", "0.1.9"));
        assert!(newer_by_more_than_one_minor("1.0.0", "0.9.0"));
        assert!(!newer_by_more_than_one_minor("garbage", "0.1.0"));
    }
}
