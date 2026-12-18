//! Open databases and admin panels — only if the internet can reach them.
//!
//! Uses [`vps_ready::audit::internet_exposure`] (same rules as FW-003), so a
//! port the firewall blocks is not reported as open.

use vps_ready::audit::{self, ExposedPort};
use vps_ready::facts::{Facts, Proto};

use crate::finding::{Actor, GuardFinding, SeverityJson, Status};
use crate::label::Label;
use crate::sanitize;
use crate::untrusted::UntrustedText;

/// Well-known database ports.
pub(crate) const DB_PORTS: &[(u16, &str)] = &[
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
pub(crate) const ADMIN_PORTS: &[(u16, &str)] = &[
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

/// Self-hosted AI tools that have no login of their own.
pub(crate) const AI_PORTS: &[(u16, &str)] = &[
    (11434, "Ollama (AI model server)"),
    (8188, "ComfyUI"),
    (7860, "Gradio or Stable Diffusion web UI"),
    (1234, "LM Studio server"),
    (8888, "Jupyter notebook"),
    (6006, "TensorBoard"),
    (5678, "n8n workflows"),
    (8265, "Ray dashboard"),
];

/// Checks for AI tools reachable from the internet.
#[must_use]
pub fn check_ai_services(facts: &Facts) -> GuardFinding {
    open_ports_finding(
        "EXP-AI-001",
        "AI tools are not open to the network",
        "Self-hosted AI tools such as Ollama, Jupyter or ComfyUI usually have no login. Anyone who finds one can run models, read files or run code on your server. \
         Bind them to 127.0.0.1 or put them behind a private network.",
        facts,
        AI_PORTS,
    )
}

/// Checks for databases reachable from the internet.
#[must_use]
pub fn check_databases(facts: &Facts) -> GuardFinding {
    open_ports_finding(
        "EXP-DB-001",
        "Databases are not open to the network",
        "A database port the internet can reach is easy for scanners to find. \
         Bind it to 127.0.0.1 or block it in the firewall.",
        facts,
        DB_PORTS,
    )
}

/// Checks for admin panels reachable from the internet.
#[must_use]
pub fn check_admin_panels(facts: &Facts) -> GuardFinding {
    open_ports_finding(
        "EXP-ADMIN-001",
        "Admin panels are not open to the network",
        "Admin and control-plane ports the internet can reach are a common way in. \
         Bind them to localhost or allow only a private network.",
        facts,
        ADMIN_PORTS,
    )
}

fn open_ports_finding(
    id: &str,
    title: &str,
    why: &str,
    facts: &Facts,
    table: &[(u16, &str)],
) -> GuardFinding {
    let exposure = audit::internet_exposure(facts);
    if let Some(reason) = exposure.unknown {
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity: SeverityJson::High,
            label: Label::Must,
            title: title.into(),
            explanation: format!(
                "{why} Could not decide which ports the internet can reach: {reason}."
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: Some(UntrustedText::from_raw(&reason)),
        };
    }

    let name_of = |port: u16| {
        table
            .iter()
            .find(|(p, _)| *p == port)
            .map(|(_, n)| *n)
    };

    let describe = |p: &ExposedPort| -> Option<String> {
        if p.proto != Proto::Tcp {
            return None;
        }
        let name = name_of(p.port)?;
        let procs = p
            .processes
            .iter()
            .map(|s| sanitize::clean(s))
            .collect::<Vec<_>>()
            .join("|");
        let mut line = format!("{name} on tcp/{}", p.port);
        if !procs.is_empty() {
            line.push_str(&format!(" ({procs})"));
        }
        if !p.anywhere && !p.interfaces.is_empty() {
            let ifs: Vec<String> = p.interfaces.iter().map(|s| sanitize::clean(s)).collect();
            line.push_str(&format!(" via {}", ifs.join(",")));
        }
        Some(line)
    };

    let open_hits: Vec<String> = exposure.open.iter().filter_map(describe).collect();
    let maybe_hits: Vec<String> = exposure.maybe.iter().filter_map(describe).collect();

    if !open_hits.is_empty() {
        let listed = sanitize::format_item_list(&open_hits);
        return GuardFinding {
            id: id.into(),
            status: Status::Fail,
            severity: SeverityJson::High,
            label: Label::Must,
            title: title.into(),
            explanation: format!("{why} Reachable from the internet:\n{listed}"),
            fix_id: None,
            next_step: Actor::Owner,
            detail: Some(UntrustedText::from_raw(&open_hits.join("\n"))),
        };
    }

    if !maybe_hits.is_empty() {
        let listed = sanitize::format_item_list(&maybe_hits);
        return GuardFinding {
            id: id.into(),
            status: Status::Unknown,
            severity: SeverityJson::High,
            label: Label::Must,
            title: title.into(),
            explanation: format!(
                "{why} These matching ports may be reachable (firewall rules were not fully \
                 readable):\n{listed}"
            ),
            fix_id: None,
            next_step: Actor::Owner,
            detail: Some(UntrustedText::from_raw(&maybe_hits.join("\n"))),
        };
    }

    GuardFinding {
        id: id.into(),
        status: Status::Pass,
        severity: SeverityJson::High,
        label: Label::Must,
        title: title.into(),
        explanation: format!(
            "{why} No matching ports are reachable from the internet (firewall-blocked \
             listeners are not reported as open)."
        ),
        fix_id: None,
        next_step: Actor::Assistant,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_include_redis_and_postgres() {
        assert!(DB_PORTS.iter().any(|(p, _)| *p == 6379));
        assert!(DB_PORTS.iter().any(|(p, _)| *p == 5432));
    }
}
