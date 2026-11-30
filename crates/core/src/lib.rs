//! brainproxy engine. The CLI, and later the GUI and MCP server, are thin
//! layers over this crate.

pub mod apiimport;
pub mod auth;
pub mod auth_record;
pub mod authz;
pub mod browser_crawl;
pub mod browser_login;
pub mod capture;
pub mod checks;
pub mod codec;
pub mod connection;
pub mod crawl;
pub mod data;
pub mod diff;
pub mod environment;
pub mod error;
pub mod fetch;
pub mod filter;
pub mod fuzz;
pub mod guard;
pub mod har_export;
pub mod hooks;
pub mod http;
pub mod jobs;
pub mod oauth;
pub mod oob;
pub mod poc;
pub mod provenance;
pub mod proxy;
pub mod race;
pub mod rule_presets;
pub mod rules;
pub mod sandbox;
pub mod scan;
pub mod sent;
pub mod sequence;
pub mod session;
pub mod sign;
pub mod sign_script;
pub mod sse;
pub mod store;
pub mod totp;
pub mod update;
pub mod wordlists;
pub mod ws;

pub use error::{Error, Result};
