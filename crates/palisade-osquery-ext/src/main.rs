//! `palisade-osquery-ext`: the optional, read-only Palisade table provider
//! for osquery (#371). It runs as its own process, never inside the agent.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use palisade_osquery_ext::tables::{self, Table};

/// Read-only Palisade tables for osquery.
#[derive(Debug, Parser)]
#[command(name = "palisade-osquery-ext", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print every table's name, columns and required constraint, as JSON.
    Tables,
    /// Read one table from the local agent and print its rows, as JSON.
    Generate {
        /// The table: palisade_status, palisade_decisions, palisade_inventory or palisade_rules.
        table: String,
        /// An equality constraint, `column=value`. Repeat for more.
        #[arg(long = "where", value_name = "COLUMN=VALUE")]
        constraints: Vec<String>,
    },
}

fn schema_json() -> serde_json::Value {
    let table = |t: &Table| {
        serde_json::json!({
            "name": t.name,
            "description": t.description,
            "required": t.required,
            "columns": t.columns.iter().map(|c| serde_json::json!({
                "name": c.name,
                "type": c.kind.as_str(),
                "description": c.description,
            })).collect::<Vec<_>>(),
        })
    };
    tables::TABLES.iter().map(table).collect()
}

fn parse_constraints(table: &Table, raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|c| {
            let (column, value) = c
                .split_once('=')
                .ok_or_else(|| format!("`{c}` is not COLUMN=VALUE"))?;
            if !table.columns.iter().any(|col| col.name == column) {
                return Err(format!("{} has no column `{column}`", table.name));
            }
            Ok((column.to_owned(), value.to_owned()))
        })
        .collect()
}

#[cfg(windows)]
fn rows(table: &Table, constraints: &[(String, String)]) -> Result<Vec<tables::Row>, String> {
    let mut pipe = palisade_osquery_ext::pipe::AgentPipe::open().map_err(|e| e.to_string())?;
    tables::generate(&mut pipe, table, constraints).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn rows(_: &Table, _: &[(String, String)]) -> Result<Vec<tables::Row>, String> {
    Err("reading the agent needs the local Windows service".to_owned())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Tables => {
            println!("{:#}", schema_json());
            ExitCode::SUCCESS
        }
        Command::Generate { table, constraints } => {
            let Some(table) = tables::find(&table) else {
                eprintln!("unknown table `{}`", tables::text(&table));
                return ExitCode::from(2);
            };
            let result = parse_constraints(table, &constraints)
                .and_then(|c| rows(table, &c))
                .and_then(|r| serde_json::to_string_pretty(&r).map_err(|e| e.to_string()));
            match result {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}: {}", table.name, tables::text(&e));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_lists_every_table() {
        let schema = schema_json();
        let names: Vec<_> = schema
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "palisade_status",
                "palisade_decisions",
                "palisade_inventory",
                "palisade_rules"
            ]
        );
        assert_eq!(schema[2]["required"], "path");
    }

    #[test]
    fn constraints_must_name_a_column() {
        let t = tables::find("palisade_inventory").unwrap();
        assert_eq!(
            parse_constraints(t, &["path=C:\\a=b".into()]).unwrap(),
            [("path".to_owned(), "C:\\a=b".to_owned())]
        );
        assert!(parse_constraints(t, &["nope=1".into()]).is_err());
        assert!(parse_constraints(t, &["path".into()]).is_err());
    }

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
