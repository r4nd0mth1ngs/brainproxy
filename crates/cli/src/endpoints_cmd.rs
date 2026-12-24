//! CLI for the endpoints recorded scripts mention.

use std::path::Path;

use brainproxy_core::endpoints::{self, Options};
use brainproxy_core::store::Store;
use brainproxy_core::Error;
use serde_json::json;

use crate::output::Out;

#[derive(clap::Args)]
#[command(
    after_help = "Reads the scripts, pages and source maps in the project's history (browse the site through the \
    proxy or `crawl` it first; a .js.map file is read once it was requested). {x} in a URL stands for a value the \
    script puts in. Hosts outside the engagement scope are named in out_of_scope_hosts only."
)]
pub struct EndpointsArgs {
    /// Only endpoints on this host.
    #[arg(long)]
    host: Option<String>,
    /// Only endpoints nothing has requested yet.
    #[arg(long)]
    unrequested: bool,
    /// Maximum endpoints to list.
    #[arg(long, default_value_t = 500)]
    limit: usize,
}

pub fn endpoints(project: &Path, args: EndpointsArgs, out: &Out) -> Result<(), Error> {
    let store = Store::open(project)?;
    let guard = crate::project_guard(project)?;
    let options = Options { host: args.host, unrequested: args.unrequested };
    let mut found = endpoints::list(&store, &options, &guard)?;
    let total = found.endpoints.len();
    found.endpoints.truncate(args.limit);
    let mut data = json!(found);
    data["total"] = json!(total);
    out.ok(data, || {
        let mut lines = vec![format!("{total} endpoints in {} scripts", found.scripts_read)];
        for e in &found.endpoints {
            let params: Vec<&str> = e.params.iter().map(String::as_str).collect();
            let seen = if e.requested { "" } else { "  (never requested)" };
            lines.push(format!("  {:<6} {} {}{seen}", e.method, e.url, params.join(",")));
        }
        lines.join("\n")
    });
    Ok(())
}
