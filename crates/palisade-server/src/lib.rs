#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod analytics;
pub mod apps;
pub mod baseline;
pub mod catalogue;
pub mod cli;
pub mod clock;
pub mod config;
pub mod db;
pub mod discovery;
pub mod enrol;
pub mod health;
pub mod http;
pub mod inbox;
pub mod lookback;
pub mod net;
pub mod problem;
pub mod recommend;
pub mod redact;
pub mod secret;
pub mod server;
pub mod telemetry;
pub mod tls;
pub mod token;
pub mod unlock;
