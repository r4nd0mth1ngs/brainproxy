//! Ported from ZAP ServerHeaderInfoLeakScanRule (pscanrules, Apache License 2.0).
//!
//! The Info-level 10036-1 alert (Server header without a version) is only raised
//! by ZAP at LOW threshold and is not ported.

use super::common::header_values;
use crate::scan::{AlertDef, Confidence, Finding, Message, PassiveRule, Risk};

static VERSION_LEAK: AlertDef = AlertDef {
    alert_ref: "10036-2",
    name: "Server Leaks Version Information via \"Server\" HTTP Response Header Field",
    risk: Risk::Low,
    confidence: Confidence::High,
    cwe: 497,
    wasc: 13,
    description: "The web/application server is leaking version information via the \"Server\" HTTP response \
        header. Access to such information may facilitate attackers identifying other vulnerabilities your \
        web/application server is subject to.",
    solution: "Ensure that your web server, application server, load balancer, etc. is configured to suppress the \
        \"Server\" header or provide generic details.",
    references: &[
        "https://httpd.apache.org/docs/current/mod/core.html#servertokens",
        "https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10)",
        "https://www.troyhunt.com/shhh-dont-let-your-response-headers/",
    ],
    tags: &["OWASP_2025_A02", "OWASP_2021_A05", "OWASP_2017_A06", "WSTG-v42-INFO-02", "SYSTEMIC"],
};

static ALERTS: [&AlertDef; 1] = [&VERSION_LEAK];

/// Two numbers joined by a dot. A lone digit is part of a product name (`AmazonS3`) or a node id
/// (`ECS (dcb/7F5B)`) more often than a version.
fn has_version(server: &str) -> bool {
    server.as_bytes().windows(3).any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
}

pub struct ServerHeader;

impl PassiveRule for ServerHeader {
    fn id(&self) -> u32 {
        10036
    }

    fn name(&self) -> &'static str {
        "HTTP Server Response Header"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scan(&self, msg: &Message, out: &mut Vec<Finding>) {
        for v in header_values(msg, "Server") {
            if has_version(v) {
                out.push(VERSION_LEAK.raise("", v));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::passive::util::testing::msg;

    #[test]
    fn flags_versioned_server() {
        for server in
            ["Apache/2.4.1 (Unix)", "nginx/1.21.6", "Microsoft-IIS/10.0", "openresty/1.21.4.1", "Jetty(9.4.z-SNAPSHOT)"]
        {
            let f = msg("https://a.test/").header("Server", server).scan(&ServerHeader);
            assert_eq!(f.iter().map(|f| f.evidence.as_str()).collect::<Vec<_>>(), [server]);
        }
    }

    #[test]
    fn ignores_versionless_server() {
        for server in ["nginx", "AmazonS3", "CDN77-Turbo", "ECS (dcb/7F5B)", "a1.b2"] {
            assert!(msg("https://a.test/").header("Server", server).scan(&ServerHeader).is_empty(), "{server}");
        }
        assert!(msg("https://a.test/").scan(&ServerHeader).is_empty());
    }
}
