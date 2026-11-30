//! CLI for environments: named sets of variables for requests (see
//! `brainproxy_core::environment`). A secret's value is never an argument and never shown.

use std::path::Path;

use brainproxy_core::auth::Secret;
use brainproxy_core::environment::{SecretSource, Source};
use brainproxy_core::store::Store;
use brainproxy_core::Error;
use clap::Subcommand;
use serde_json::{json, Value};

use crate::output::{escape_controls, Out};

/// How variables are written.
const SYNTAX: &str = "With --environment NAME, {{variable}} (no spaces) is replaced by that variable's value, \
    once: what a value holds isn't looked at again. With a name the environment doesn't have, nothing is sent. \
    Write {{{{name}}}} to send {{name}} itself, whatever the name. Other braces, such as {{7*7}}, are left as \
    they are, and so are fuzz payloads. Without --environment \
    nothing is replaced. A secret variable's value goes in only as the request is sent.";

#[derive(Subcommand)]
pub enum EnvironmentCmd {
    /// List the environments and their variables (a secret's value is never shown), and which
    /// one match-and-replace rules use. One whose variables can't be read is listed with why
    /// (`problem`) and none of them.
    List,
    /// Show one environment and its variables. A secret's value is never shown: only where it
    /// comes from and where it may go.
    Show { name: String },
    /// Make an empty environment: a named set of variables, for `send --environment` and
    /// `fuzz run --environment`. Names hold letters, digits, '_', '-' and '.'.
    #[command(after_help = SYNTAX)]
    Create { name: String },
    /// Rename an environment. Requests already recorded with its secret variables name the old
    /// one, so they can't be sent again as they are. Through MCP, only one an agent made and no
    /// person has changed.
    Rename { name: String, new_name: String },
    /// Set a variable: {{variable}} in a request stands for its value. Give a VALUE, or for a
    /// secret --secret-env and the origins it may be sent to.
    #[command(after_help = "A secret's value is read from an environment variable of the process that sends the \
        request, or with --store-secret from one now, and kept in the project file. Requests hold a placeholder \
        («auth::env:ENVIRONMENT:VARIABLE») in its place, in history too, and the value goes in as the request \
        is sent: only to the --origin URLs, only in --header when one is given, and never in a method, a header's \
        name, or the Host, Content-Length or Transfer-Encoding header. It goes in as it is, so store it encoded \
        for where it is used. For a secret that is there already, --origin and --header alone change where it may \
        go and keep its value (a --header not given again is removed).\n\
        Through MCP a secret comes only from a BRAINPROXY_SECRET_* variable, isn't stored, and keeps within the \
        origins and header a person gave any variable that reads the same one. Only an environment \
        an agent made and no person has changed can be changed.")]
    Set {
        environment: String,
        variable: String,
        /// The value, as text. Not for a secret.
        #[arg(allow_hyphen_values = true, conflicts_with_all = ["secret_env", "origin", "header"])]
        value: Option<String>,
        /// The variable is a secret: its value is read from this environment variable. Through
        /// MCP, only one named BRAINPROXY_SECRET_*.
        #[arg(long, value_name = "VAR")]
        secret_env: Option<String>,
        /// Read the --secret-env variable now and keep its value in the project file, for a
        /// program that can't be started with it set. Not offered through MCP.
        #[arg(long, requires = "secret_env")]
        store_secret: bool,
        /// An origin the secret may be sent to, such as https://app.example.com. Repeatable.
        #[arg(long, value_name = "URL")]
        origin: Vec<String>,
        /// The only header the secret may be put in, such as Authorization. Without it, it may
        /// go anywhere in a request to its origins, where a page could show it back.
        #[arg(long, value_name = "NAME")]
        header: Option<String>,
    },
    /// Remove a variable. Through MCP, only from an environment an agent made and no person has
    /// changed.
    Unset { environment: String, variable: String },
    /// Remove an environment and its variables. Not offered through MCP.
    Remove { name: String },
    /// Choose the environment match-and-replace rules use, for a running proxy as well (within
    /// a second), or --none for none. Rules use it unless the command applying them was given
    /// an --environment of its own. Requests don't: `send` and `fuzz run` use only theirs. Not
    /// offered through MCP.
    Use {
        #[arg(required_unless_present = "none")]
        name: Option<String>,
        /// Use no environment: rules are applied as they are written.
        #[arg(long, conflicts_with = "name")]
        none: bool,
    },
}

impl EnvironmentCmd {
    pub fn name(&self) -> &'static str {
        match self {
            EnvironmentCmd::List => "environment list",
            EnvironmentCmd::Show { .. } => "environment show",
            EnvironmentCmd::Create { .. } => "environment create",
            EnvironmentCmd::Rename { .. } => "environment rename",
            EnvironmentCmd::Set { .. } => "environment set",
            EnvironmentCmd::Unset { .. } => "environment unset",
            EnvironmentCmd::Remove { .. } => "environment remove",
            EnvironmentCmd::Use { .. } => "environment use",
        }
    }
}

/// Under a tool call, refuses `what`, which decides about what a person's rules and requests
/// send: it is theirs to decide.
fn person_only(what: &str, instead: &str) -> Result<(), Error> {
    if crate::mcp::in_tool_call() {
        return Err(Error::InvalidInput(format!("{what} isn't offered through MCP: {instead}")));
    }
    Ok(())
}

pub fn environment(project: &Path, cmd: EnvironmentCmd, out: &Out) -> Result<(), Error> {
    let mut store = Store::open(project)?;
    let changed = matches!(cmd, EnvironmentCmd::Set { .. });
    let name = match cmd {
        EnvironmentCmd::List => {
            let in_use = store.environment_in_use()?;
            let environments = store.environments_shown()?;
            let data = json!({"environments": environments, "in_use": in_use});
            out.ok(data, || match environments.is_empty() {
                true => "no environments; make one with `brainproxy environment create NAME`".into(),
                false => environments.iter().map(text).collect::<Vec<_>>().join("\n\n"),
            });
            return Ok(());
        }
        EnvironmentCmd::Show { name } => name,
        EnvironmentCmd::Create { name } => {
            store.environment_create(&name)?;
            name
        }
        EnvironmentCmd::Rename { name, new_name } => {
            store.environment_rename(&name, &new_name)?;
            new_name
        }
        EnvironmentCmd::Set { environment, variable, value, secret_env, store_secret, origin, header } => {
            if store_secret {
                person_only(
                    "--store-secret",
                    "name a BRAINPROXY_SECRET_* variable with --secret-env, which is read when a request is sent",
                )?;
            }
            if let Some(var) = &secret_env {
                crate::mcp::check_secret_env("--secret-env", var)?;
            }
            if value.is_none() && secret_env.is_none() && origin.is_empty() {
                return Err(Error::InvalidInput(
                    "give the variable's VALUE, or for a secret --secret-env VAR and --origin URL".into(),
                ));
            }
            let from = match secret_env {
                Some(var) if store_secret => Some(Secret::Literal(std::env::var(&var).map_err(|_| {
                    Error::InvalidInput(format!("--secret-env: environment variable {var} is not set (or not text)"))
                })?)),
                var => var.map(Secret::Env),
            };
            store.environment_set(&environment, &variable, |was| match (value, from, was) {
                (Some(value), _, _) => Ok(Source::Value(value)),
                (None, Some(from), _) => {
                    Ok(Source::Secret(SecretSource { from, origins: origin, header, outside: false }))
                }
                (None, None, Some(Source::Secret(was))) => {
                    let from = was.from.clone();
                    Ok(Source::Secret(SecretSource { from, origins: origin, header, outside: false }))
                }
                (None, None, _) => Err(Error::InvalidInput(format!(
                    "{variable} isn't a secret variable of environment {environment}, so there is no secret for \
                     --origin: give its --secret-env too"
                ))),
            })?;
            environment
        }
        EnvironmentCmd::Unset { environment, variable } => {
            store.environment_unset(&environment, &variable)?;
            environment
        }
        EnvironmentCmd::Remove { name } => {
            person_only("environment remove", "it may be a person's; leave it, or ask them to remove it")?;
            store.environment_remove(&name)?;
            let data = json!({"removed": name, "in_use": store.environment_in_use()?});
            out.ok(data, || format!("removed environment {name}"));
            return Ok(());
        }
        EnvironmentCmd::Use { name, .. } => {
            person_only(
                "environment use",
                "it decides what a person's rules send; give your own commands --environment instead",
            )?;
            store.environment_use(name.as_deref())?;
            let mut data = json!({"in_use": name});
            if let Some(w) = crate::proxy_cmd::environment_host_warning(&store, out) {
                data["host_warning"] = json!(w);
            }
            out.ok(data, || match &name {
                Some(name) => format!("match-and-replace rules use environment {name}"),
                None => "match-and-replace rules use no environment".into(),
            });
            return Ok(());
        }
    };
    let in_use = store.environment_in_use()?.as_ref() == Some(&name);
    let shown = store.environment(&name)?.shown(in_use);
    let mut data = json!({"environment": shown});
    if let Some(w) = (changed && in_use).then(|| crate::proxy_cmd::environment_host_warning(&store, out)).flatten() {
        data["host_warning"] = json!(w);
    }
    out.ok(data, || text(&shown));
    Ok(())
}

/// An environment as text. Its values may be an agent's, so they are shown escaped.
fn text(e: &Value) -> String {
    let str = |v: &Value| escape_controls(v.as_str().unwrap_or_default()).into_owned();
    let mut lines = vec![format!(
        "{}{} (last changed {})",
        str(&e["name"]),
        if e["in_use"] == true { ", used by match-and-replace rules" } else { "" },
        brainproxy_core::provenance::describe(e["origin"].as_str()),
    )];
    if let Some(problem) = e["problem"].as_str() {
        lines.push(format!("  can't be used: {}", escape_controls(problem)));
    }
    for v in e["variables"].as_array().into_iter().flatten() {
        let name = str(&v["name"]);
        if v["secret"] != true {
            lines.push(format!("  {name} = {}", str(&v["value"])));
            continue;
        }
        let from = match v["env"].as_str() {
            Some(var) => format!("from environment variable {}", escape_controls(var)),
            None => "stored in the project".to_string(),
        };
        let origins: Vec<String> = v["origins"].as_array().into_iter().flatten().map(str).collect();
        let header = v["header"].as_str().map(|h| format!(", in the {} header only", escape_controls(h)));
        let problem = v["problem"].as_str().map(|p| format!(" (can't be used: {})", escape_controls(p)));
        lines.push(format!(
            "  {name}: secret, {from}, sent only to {}{}{}",
            origins.join(", "),
            header.unwrap_or_default(),
            problem.unwrap_or_default()
        ));
    }
    lines.join("\n")
}

/// Says on stderr, in text mode, what an `--environment` left alone (a body that isn't text).
/// The JSON output has it in `environment.note`.
pub fn warn_left(report: &Value, out: &Out) {
    if let Some(note) = report["note"].as_str().filter(|_| !out.json()) {
        eprintln!("warning: {note}");
    }
}
