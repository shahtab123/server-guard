//! Open databases and admin panels on non-loopback listeners.

use std::collections::BTreeSet;
use std::net::IpAddr;

use vps_ready::facts::{Facts, Listener, Proto};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Well-known database ports.
const DB_PORTS: &[(u16, &str)] = &[
    (3306, "MySQL/MariaDB"),
    (5432, "PostgreSQL"),
    (27017, "MongoDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (9300, "Elasticsearch transport"),
    (5984, "CouchDB"),
    (1433, "MSSQL"),
    (11211, "Memcached"),
    (9042, "Cassandra"),
    (7000, "Cassandra internode"),
    (50000, "DB2"),
];

/// Well-known admin / control-plane panels.
const ADMIN_PORTS: &[(u16, &str)] = &[
    (2375, "Docker API (unencrypted)"),
    (2376, "Docker API"),
    (6443, "Kubernetes API"),
    (10250, "Kubelet"),
    (15672, "RabbitMQ management"),
    (8161, "ActiveMQ"),
    (5601, "Kibana"),
    (9000, "MinIO / common admin"),
    (9090, "Prometheus"),
    (3000, "Grafana / common admin"),
    (8080, "HTTP admin (common)"),
    (8443, "HTTPS admin (common)"),
    (10000, "Webmin"),
    (9091, "Cockpit / Transmission"),
];

/// Checks for databases listening beyond loopback.
#[must_use]
pub fn check_databases(facts: &Facts) -> GuardFinding {
    open_ports_finding(
        "EXP-DB-001",
        "Databases are not open to the network",
        "A database port that listens beyond loopback is easy for scanners to find. \
         Bind it to 127.0.0.1 or put it behind the firewall.",
        facts,
        DB_PORTS,
        SeverityJson::High,
    )
}

/// Checks for admin panels listening beyond loopback.
#[must_use]
pub fn check_admin_panels(facts: &Facts) -> GuardFinding {
    open_ports_finding(
        "EXP-ADMIN-001",
        "Admin panels are not open to the network",
        "Admin and control-plane ports on a public address are a common way in. \
         Bind them to localhost or allow only a private network.",
        facts,
        ADMIN_PORTS,
        SeverityJson::High,
    )
}

fn open_ports_finding(
    id: &str,
    title: &str,
    why: &str,
    facts: &Facts,
    table: &[(u16, &str)],
    severity: SeverityJson,
) -> GuardFinding {
    if facts.listeners.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity,
            label: Label::Must,
            title: title.into(),
            explanation: format!(
                "{why} Listening sockets could not be listed (is `ss` missing, or was \
                 the check run without enough rights?)."
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        };
    }

    let mut hits: BTreeSet<String> = BTreeSet::new();
    for listener in &facts.listeners {
        if listener.proto != Proto::Tcp {
            continue;
        }
        if is_loopback_addr(&listener.addr) {
            continue;
        }
        if let Some((_, name)) = table.iter().find(|(p, _)| *p == listener.port) {
            let procs = listener
                .processes
                .iter()
                .map(|p| sanitize::clean(p))
                .collect::<Vec<_>>()
                .join("|");
            let line = if procs.is_empty() {
                format!("{name} on {}:{}", sanitize::clean(&listener.addr), listener.port)
            } else {
                format!(
                    "{name} on {}:{} ({procs})",
                    sanitize::clean(&listener.addr),
                    listener.port
                )
            };
            hits.insert(line);
        }
    }

    if hits.is_empty() {
        return GuardFinding {
            id: id.into(),
            status: Status::Pass,
            severity,
            label: Label::Must,
            title: title.into(),
            explanation: format!(
                "{why} No matching ports were listening beyond loopback in this scan."
            ),
            fix_id: None,
            next_step: Actor::Assistant,
            detail: None,
        };
    }

    let joined = hits.iter().cloned().collect::<Vec<_>>().join("; ");
    GuardFinding {
        id: id.into(),
        status: Status::Fail,
        severity,
        label: Label::Must,
        title: title.into(),
        explanation: format!(
            "{why} Review these listeners (names are untrusted): {}.",
            sanitize::clean(&joined)
        ),
        fix_id: None,
        next_step: Actor::Owner,
        detail: Some(UntrustedText::from_raw(&joined)),
    }
}

fn is_loopback_addr(addr: &str) -> bool {
    let host = addr.split('%').next().unwrap_or(addr);
    if host == "127.0.0.1" || host == "::1" || host == "localhost" {
        return true;
    }
    // ss sometimes shows 127.0.0.53 for stub resolver — still loopback range.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Exposed for tests.
#[must_use]
pub fn listener_is_public(listener: &Listener) -> bool {
    listener.proto == Proto::Tcp && !is_loopback_addr(&listener.addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_not_public() {
        assert!(is_loopback_addr("127.0.0.1"));
        assert!(is_loopback_addr("::1"));
        assert!(!is_loopback_addr("0.0.0.0"));
        assert!(!is_loopback_addr("192.168.1.5"));
    }
}
