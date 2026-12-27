//! The management API commands of `pal` (#189): connection profiles,
//! login, resource commands and the raw `pal api` escape hatch.
//!
//! Every command here shares the [`Global`] flags and the documented exit
//! codes in [`crate::exit`]. Destructive commands ask for confirmation on a
//! terminal; without a terminal, or with `--no-input`, they need `--yes`
//! and otherwise exit 2 before sending anything.

pub mod client;
pub mod config;
pub mod render;
pub mod resources;
pub mod session;

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{ArgAction, Args};
use serde_json::Value;
use ureq::http::Method;
use zeroize::Zeroizing;

use crate::exit;
use client::{Client, Settings};
use config::Config;
use render::{OutputFormat, View};

/// A failed command: its exit code, message and hints.
#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
    pub hints: Vec<String>,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hints: Vec::new(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(exit::USAGE, message)
    }

    pub fn generic(message: impl Into<String>) -> Self {
        Self::new(exit::GENERIC, message)
    }

    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(exit::AUTH, message)
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hints.push(hint.into());
        self
    }
}

/// Runs a command and turns its failure into a message and an exit code.
pub fn run(command: impl FnOnce() -> Result<(), Failure>) -> ExitCode {
    match command() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("pal: {}", failure.message);
            for hint in &failure.hints {
                eprintln!("hint: {hint}");
            }
            exit::code(failure.code)
        }
    }
}

/// Writes `text` to stdout. A closed pipe (`pal ... | head`) is not an
/// error.
pub fn emit(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// Flags shared by every management command. Environment variables
/// override the config file, and flags override both.
#[derive(Debug, Clone, Args)]
pub struct Global {
    /// Connection profile from the config file [default: the current profile].
    #[arg(long, global = true, env = "PAL_PROFILE", value_name = "NAME")]
    pub profile: Option<String>,
    /// Server origin, such as `https://palisade.example`.
    #[arg(long, global = true, env = "PAL_SERVER", value_name = "URL")]
    pub server: Option<String>,
    /// Tenant ID or slug to act in (sent as the Palisade-Tenant header).
    #[arg(long, global = true, env = "PAL_TENANT", value_name = "TENANT")]
    pub tenant: Option<String>,
    /// Output format [default: the profile's, else table].
    #[arg(short = 'o', long, global = true, value_enum)]
    pub output: Option<OutputFormat>,
    /// Columns for table and CSV output, or fields of one object (dotted paths).
    #[arg(long, global = true, value_delimiter = ',', value_name = "FIELD")]
    pub fields: Vec<String>,
    /// Keep list items matching FIELD=VALUE, FIELD!=VALUE or FIELD~TEXT (repeatable).
    #[arg(long, global = true, value_name = "EXPR")]
    pub filter: Vec<String>,
    /// Sort list items by a field; prefix with `-` for descending.
    #[arg(long, global = true, value_name = "FIELD", allow_hyphen_values = true)]
    pub sort: Option<String>,
    /// Print at most N list items.
    #[arg(long, global = true, value_name = "N")]
    pub limit: Option<usize>,
    /// Print only requested data and errors.
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Log requests and responses to stderr.
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub verbose: u8,
    /// Confirm destructive commands without asking.
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
    /// Print the HTTP request of a command instead of sending it.
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Request timeout in seconds.
    #[arg(long, global = true, value_name = "SECONDS", default_value_t = 30,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: u64,
    /// Extra PEM CA certificate to trust, besides the OS trust store.
    #[arg(long, global = true, env = "PAL_CA_CERT", value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// Proxy URL [default: from HTTPS_PROXY, honouring NO_PROXY].
    #[arg(long, global = true, value_name = "URL")]
    pub proxy: Option<String>,
    /// Never prompt; destructive commands then need --yes.
    #[arg(long, global = true)]
    pub no_input: bool,
}

/// A resolved connection: the client, the output format and the profile.
pub struct Ctx {
    pub client: Client,
    pub output: OutputFormat,
    pub profile: String,
    pub token_source: Option<&'static str>,
    pub global: Global,
}

impl Global {
    /// The list view from `--fields`, `--filter`, `--sort` and `--limit`.
    pub fn view(&self) -> View<'_> {
        View {
            fields: &self.fields,
            filter: &self.filter,
            sort: self.sort.as_deref(),
            limit: self.limit,
        }
    }

    /// Whether `pal` may prompt.
    pub fn interactive(&self) -> bool {
        !self.no_input && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }

    /// Asks before a destructive action. Without a terminal, or with
    /// `--no-input`, it fails with exit 2 unless `--yes` was given.
    pub fn confirm(&self, action: &str) -> Result<(), Failure> {
        if self.yes || self.dry_run {
            return Ok(());
        }
        if !self.interactive() {
            return Err(Failure::usage(format!(
                "refusing to {action} without confirmation in non-interactive mode; pass --yes"
            )));
        }
        eprint!("{}? [y/N] ", capitalise(action));
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|e| Failure::generic(format!("cannot read the answer: {e}")))?;
        if matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
            Ok(())
        } else {
            Err(Failure::generic("cancelled"))
        }
    }

    /// Loads the config and the selected profile.
    pub fn load(&self) -> Result<(PathBuf, Config, String, config::Profile), Failure> {
        let path = config::config_path()?;
        let config = Config::load(&path)?;
        let name = config.selected(self.profile.as_deref());
        config::check_profile_name(&name)?;
        let profile = config.profiles.get(&name).cloned().unwrap_or_default();
        Ok((path, config, name, profile))
    }

    /// Resolves the server, tenant, token and output, and builds a client.
    pub fn connect(&self) -> Result<Ctx, Failure> {
        let (path, _, name, profile) = self.load()?;
        let server = self.server.clone().or(profile.server).ok_or_else(|| {
            Failure::usage(
                "no server: pass --server, set PAL_SERVER or run `pal login --server URL`",
            )
        })?;
        let (token, token_source) = match std::env::var("PAL_TOKEN") {
            Ok(t) if !t.trim().is_empty() => {
                (Some(Zeroizing::new(t.trim().to_owned())), Some("PAL_TOKEN"))
            }
            _ => match config::stored_token(&path, &name)? {
                Some(t) => (Some(t), Some("credentials file")),
                None => (None, None),
            },
        };
        let ca_cert = self.ca_cert.clone().or(profile.ca_cert);
        let client = Client::new(Settings {
            server: &server,
            token,
            tenant: self.tenant.clone().or(profile.tenant),
            ca_cert: ca_cert.as_deref(),
            proxy: self.proxy.as_deref(),
            timeout: Duration::from_secs(self.timeout),
            verbose: self.verbose,
            dry_run: self.dry_run,
        })?;
        Ok(Ctx {
            client,
            output: self
                .output
                .or(profile.output)
                .unwrap_or(OutputFormat::Table),
            profile: name,
            token_source,
            global: self.clone(),
        })
    }
}

fn capitalise(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

impl Ctx {
    pub fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, Failure> {
        self.client.send(Method::GET, path, query, None, false)
    }

    pub fn post(&self, path: &str, body: Option<&Value>) -> Result<Value, Failure> {
        self.client.send(Method::POST, path, &[], body, true)
    }

    pub fn delete(&self, path: &str) -> Result<Value, Failure> {
        self.client.send(Method::DELETE, path, &[], None, true)
    }

    /// Prints one object in the selected format.
    pub fn print_object(&self, value: &Value) {
        if !value.is_null() {
            emit(&render::object(value, self.output, &self.global.fields));
        }
    }

    /// Prints the list under `key`, narrowed by the list flags.
    pub fn print_list(&self, value: &Value, key: &str, defaults: &[&str]) -> Result<(), Failure> {
        if !value.is_null() {
            emit(&render::list(
                value,
                key,
                defaults,
                self.output,
                &self.global.view(),
            )?);
        }
        Ok(())
    }

    /// Prints the response of a change, unless `--quiet`.
    pub fn print_change(&self, value: &Value) {
        if !self.global.quiet {
            self.print_object(value);
        }
    }

    /// Prints a message to stderr, unless `--quiet`.
    pub fn note(&self, message: &str) {
        if !self.global.quiet {
            eprintln!("{message}");
        }
    }
}

/// A path segment from user input, validated against empty/dot-segments and percent-encoded.
pub fn seg(id: &str) -> Result<String, Failure> {
    client::segment(id)
}
