//! The unprivileged web process: routing, sessions and the safety checks
//! from PLAN 12b (Host, Origin, CSRF, one-time code, escaped output).

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::helper::{Backend, plan_hash};
use super::http::{Request, Response, read_request, write_response};
use super::pages::{self, Shell};
use super::settings::{self, Settings};
use super::sysinfo;
use crate::addons::{Block, View, parse_decisions};
use crate::check::CheckReport;

const APP_CSS: &str = include_str!("app.css");
const APP_JS: &str = include_str!("app.js");
const SESSION_SECS: u64 = 3600;
const MAX_CODE_TRIES: u32 = 5;
const MAX_CONNECTIONS: usize = 16;

struct Session {
    id: String,
    csrf: String,
    started: u64,
}

/// All state of one UI run.
pub struct App {
    backend: Box<dyn Backend>,
    port: u16,
    code: Mutex<Option<String>>,
    tries: AtomicU32,
    session: Mutex<Option<Session>>,
    report: Mutex<Option<CheckReport>>,
    pending: Mutex<Option<u64>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `n` random bytes as hex, from the kernel.
#[must_use]
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0_u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0_u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl App {
    fn containers_page(&self, csrf: &str, shell: &Shell, op: &str) -> String {
        match self.backend.call(op, &[]) {
            Ok(a) if a.exit != 0 => {
                pages::message("Containers", "/containers", a.body.trim(), shell)
            }
            Ok(a) => {
                let rep =
                    serde_json::from_str::<Option<crate::containerscan::Report>>(a.body.trim())
                        .ok()
                        .flatten();
                pages::containers_page(rep.as_ref(), now(), csrf, shell)
            }
            Err(e) => pages::message("Containers", "/containers", &e, shell),
        }
    }

    fn activity_page(&self, csrf: &str, shell: &Shell, scan: bool) -> String {
        let op = if scan { "anomaly_scan" } else { "anomaly_last" };
        let rep = self
            .backend
            .call(op, &[])
            .ok()
            .and_then(|a| {
                serde_json::from_str::<Option<crate::anomaly::Report>>(a.body.trim()).ok()
            })
            .flatten();
        pages::activity_page(rep.as_ref(), now(), csrf, shell)
    }

    fn reports_page(&self, csrf: &str, shell: &Shell, shown: Option<(String, String)>) -> String {
        let s = self.load_settings();
        let on = |e: &str| s.channel != "none" && s.events.iter().any(|x| x == e);
        pages::reports_page(
            on("digestdaily"),
            on("digest"),
            &s.channel,
            shown.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
            csrf,
            shell,
        )
    }

    fn incident_page(&self, csrf: &str, shell: &Shell, note: Option<String>) -> String {
        let list: Vec<String> = self
            .backend
            .call("incident_list", &[])
            .map(|a| {
                a.body
                    .lines()
                    .map(str::trim)
                    .filter(|l| crate::incident::valid_id(l))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        pages::incident_page(&list, note.as_deref(), csrf, shell)
    }

    fn fim_page(&self, csrf: &str, shell: &Shell, note: Option<String>) -> String {
        let status = self
            .backend
            .call("fim_status", &[])
            .ok()
            .and_then(|a| {
                serde_json::from_str::<Option<(Vec<String>, u64, usize)>>(a.body.trim()).ok()
            })
            .flatten();
        let last = self
            .backend
            .call("fim_last", &[])
            .ok()
            .and_then(|a| serde_json::from_str::<Option<crate::fim::Report>>(a.body.trim()).ok())
            .flatten();
        pages::fim_page(
            status.as_ref(),
            last.as_ref(),
            note.as_deref(),
            csrf,
            now(),
            shell,
        )
    }

    fn cve_history(&self) -> Vec<crate::cveupdate::Run> {
        self.backend
            .call("cves_update_history", &[])
            .ok()
            .and_then(|a| serde_json::from_str(a.body.trim()).ok())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn new(backend: Box<dyn Backend>, port: u16, code: String) -> Self {
        Self {
            backend,
            port,
            code: Mutex::new(Some(code)),
            tries: AtomicU32::new(0),
            session: Mutex::new(None),
            report: Mutex::new(None),
            pending: Mutex::new(None),
        }
    }

    /// True after too many wrong codes: the process should stop.
    #[must_use]
    pub fn locked_out(&self) -> bool {
        self.tries.load(Ordering::SeqCst) >= MAX_CODE_TRIES
    }

    fn host_ok(&self, req: &Request) -> bool {
        let want_a = format!("127.0.0.1:{}", self.port);
        let want_b = format!("localhost:{}", self.port);
        matches!(req.header("host"), Some(h) if h == want_a || h == want_b)
    }

    fn origin_ok(&self, req: &Request) -> bool {
        let Some(host) = req.header("host") else {
            return false;
        };
        if let Some(site) = req.header("sec-fetch-site")
            && site != "same-origin"
        {
            return false;
        }
        matches!(req.header("origin"), Some(o) if o == format!("http://{host}"))
    }

    fn csrf(&self, req: &Request) -> Option<String> {
        let guard = self.session.lock().ok()?;
        let s = guard.as_ref()?;
        let sid = req.cookie("guard_sid")?;
        (same(&sid, &s.id) && now().saturating_sub(s.started) < SESSION_SECS)
            .then(|| s.csrf.clone())
    }

    fn enter(&self, req: &Request) -> Response {
        let given = req.query_value("code").unwrap_or_default();
        let ok = {
            let mut code = self.code.lock().unwrap_or_else(|e| e.into_inner());
            match code.as_deref() {
                Some(c) if !given.is_empty() && same(c, &given) => {
                    *code = None; // one-time
                    true
                }
                _ => false,
            }
        };
        if !ok {
            self.tries.fetch_add(1, Ordering::SeqCst);
            return Response::html(401, pages::signed_out());
        }
        let id = random_hex(24);
        let csrf = random_hex(24);
        if let Ok(mut s) = self.session.lock() {
            *s = Some(Session {
                id: id.clone(),
                csrf,
                started: now(),
            });
        }
        Response::redirect("/").with(
            "Set-Cookie",
            &format!("guard_sid={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECS}"),
        )
    }

    /// Handles one request. Pure of sockets so tests can call it.
    #[must_use]
    pub fn handle(&self, req: &Request) -> Response {
        let plain = Shell::default();
        if !self.host_ok(req) {
            return Response::html(
                421,
                pages::message(
                    "Wrong address",
                    "",
                    "Open Guard at 127.0.0.1 through your SSH tunnel.",
                    &plain,
                ),
            );
        }
        let post = req.method == "POST";
        if post && !self.origin_ok(req) {
            return Response::html(
                403,
                pages::message(
                    "Blocked",
                    "",
                    "This request did not come from Guard's own pages.",
                    &plain,
                ),
            );
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/app.css") => return Response::asset("text/css; charset=utf-8", APP_CSS),
            ("GET", "/app.js") => return Response::asset("text/javascript; charset=utf-8", APP_JS),
            ("GET", "/enter") => return self.enter(req),
            _ => {}
        }
        let Some(csrf) = self.csrf(req) else {
            return Response::html(401, pages::signed_out());
        };
        if post {
            let sent = req.form_value("csrf").unwrap_or_default();
            if !same(&sent, &csrf) {
                return Response::html(
                    403,
                    pages::message(
                        "Blocked",
                        "",
                        "The form was out of date. Go back and try again.",
                        &plain,
                    ),
                );
            }
        }
        let report = self.report.lock().ok().and_then(|g| g.clone());
        let saved = self.load_settings();
        let shell = Shell {
            fixes: report.as_ref().map(|r| r.things_to_fix),
            pending: self.pending_deadline(),
            purpose: saved.purpose_key(),
            refresh: false,
        };
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/") => {
                let activity = if shell.pending.is_some() {
                    Vec::new()
                } else {
                    self.activity()
                };
                let sys = sysinfo::read();
                let blocked = self.blocks().map(|b| b.len());
                Response::html(
                    200,
                    pages::overview(report.as_ref(), &sys, &activity, blocked, &csrf, &shell),
                )
            }
            ("GET", "/fixes") => Response::html(200, pages::fixes(report.as_ref(), &csrf, &shell)),
            ("GET", "/monitor") => {
                let blocks = self.blocks();
                let web =
                    self.backend.call("webshell_list", &[]).ok().and_then(|a| {
                        serde_json::from_str::<crate::webshell::Overview>(&a.body).ok()
                    });
                let speed = self.speed_status();
                Response::html(
                    200,
                    pages::monitor(
                        report.as_ref(),
                        blocks.as_deref(),
                        web.as_ref(),
                        speed.as_ref(),
                        &csrf,
                        &shell,
                    ),
                )
            }
            ("POST", "/aide/check") => match self.backend.call("addon_data", &["aide"]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("File change check", "/addons", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message(
                        "Check did not run",
                        "/addons",
                        &format!(
                            "{e} On a big server the check can take longer than this page waits. Run it in a terminal instead: sudo guard addon data aide"
                        ),
                        &shell,
                    ),
                ),
            },
            ("POST", "/aide/accept") => match self.backend.call("addon_accept", &["aide"]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Accept changes", "/addons", a.body.trim(), &shell),
                ),
                Err(e) => {
                    Response::html(200, pages::message("Not accepted", "/addons", &e, &shell))
                }
            },
            ("GET", "/backup") => {
                let installed = self
                    .backend
                    .call("addon_status", &["restic"])
                    .is_ok_and(|a| a.body.contains("installed"));
                let st = self
                    .backend
                    .call("backup_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::backup_page(&st, installed, &csrf, &shell))
            }
            ("POST", "/backup/setup") => {
                let repo = req.form_value("repo").unwrap_or_default();
                let sources_raw = req.form_value("sources").unwrap_or_default();
                let sources: Vec<&str> = sources_raw
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut args = vec![repo.trim()];
                args.extend(sources);
                match self.backend.call("backup_setup", &args) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Backups set up"
                            } else {
                                "Not set up"
                            },
                            "/backup",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not set up", "/backup", &e, &shell))
                    }
                }
            }
            ("POST", "/backup/run")
            | ("POST", "/backup/test")
            | ("POST", "/backup/schedule-on")
            | ("POST", "/backup/schedule-off") => {
                let (op, title) = match req.path.as_str() {
                    "/backup/run" => ("backup_run", "Backup"),
                    "/backup/test" => ("backup_test", "Test restore"),
                    "/backup/schedule-on" => ("backup_schedule_on", "Schedule"),
                    _ => ("backup_schedule_off", "Schedule"),
                };
                match self.backend.call(op, &[]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            &format!(
                                "{title}: {}",
                                if a.exit == 0 { "done" } else { "did not work" }
                            ),
                            "/backup",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message(&format!("{title}: did not work"), "/backup", &e, &shell),
                    ),
                }
            }
            ("GET", "/code") => {
                let st = self
                    .backend
                    .call("codewatch_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::code_page(&st, &csrf, &shell))
            }
            ("POST", "/code/on") => {
                let raw = req.form_value("folders").unwrap_or_default();
                let folders: Vec<&str> = raw
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .collect();
                match self.backend.call("codewatch_on", &folders) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Code watch is on"
                            } else {
                                "Not turned on"
                            },
                            "/code",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not turned on", "/code", &e, &shell))
                    }
                }
            }
            ("POST", "/code/off") => match self.backend.call("codewatch_off", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message("Code watch is off", "/code", a.body.trim(), &shell),
                ),
                Err(e) => {
                    Response::html(200, pages::message("Not turned off", "/code", &e, &shell))
                }
            },
            ("POST", "/code/scan") => match self.backend.call("codewatch_scan", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Code watch", "/code", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Scan did not finish", "/code", &e, &shell),
                ),
            },
            ("GET", "/updatecheck") => {
                let st = self
                    .backend
                    .call("updatecheck_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::updatecheck_page(&st, &csrf, &shell))
            }
            ("POST", "/updatecheck/on") => {
                let u = req.form_value("address").unwrap_or_default();
                match self.backend.call("updatecheck_on", &[u.trim()]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Version notice is on"
                            } else {
                                "Not turned on"
                            },
                            "/updatecheck",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("Not turned on", "/updatecheck", &e, &shell),
                    ),
                }
            }
            ("POST", "/updatecheck/off") => match self.backend.call("updatecheck_off", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        "Version notice is off",
                        "/updatecheck",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Not turned off", "/updatecheck", &e, &shell),
                ),
            },
            ("POST", "/updatecheck/now") => match self.backend.call("updatecheck_now", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        if a.exit == 0 {
                            "Version check"
                        } else {
                            "Could not check"
                        },
                        "/updatecheck",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not check", "/updatecheck", &e, &shell),
                ),
            },
            ("GET", "/hwkeys") => Response::html(200, pages::hwkeys_page(None, &csrf, &shell)),
            ("POST", "/hwkeys/check") => {
                // Pure reading of pasted text: nothing is stored or run.
                let key = req.form_value("key").unwrap_or_default();
                let key = key.trim();
                let msg = if key.is_empty()
                    || key.contains('\n')
                    || key.chars().any(char::is_control)
                {
                    "That is not one public key line."
                } else if crate::basics::is_hardware_key(key) {
                    "Yes: this is a hardware-backed key (it needs your device)."
                } else if key.starts_with("ssh-ed25519 ")
                    || key.starts_with("ssh-rsa ")
                    || key.starts_with("ecdsa-sha2-")
                {
                    "No: this is an ordinary key file. For a hardware key, create one with ssh-keygen -t ed25519-sk."
                } else {
                    "That does not look like an SSH public key."
                };
                Response::html(200, pages::hwkeys_page(Some(msg), &csrf, &shell))
            }
            ("GET", "/fleet") => Response::html(200, pages::fleet_page(&csrf, &shell)),
            ("POST", "/fleet/run") => match self.backend.call("fleet_dir", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Many servers", "/fleet", a.body.trim_end(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not read the reports", "/fleet", &e, &shell),
                ),
            },
            ("GET", "/rebuild") => Response::html(200, pages::rebuild_page(&csrf, &shell)),
            ("POST", "/rebuild/export") => match self.backend.call("rebuild_export", &[]) {
                Ok(a) if a.exit == 0 => Response::html(
                    200,
                    pages::text_report(
                        "Rebuild file (guard.toml)",
                        "/rebuild",
                        a.body.trim_end(),
                        &shell,
                    ),
                ),
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        "Could not write the file",
                        "/rebuild",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not write the file", "/rebuild", &e, &shell),
                ),
            },
            ("POST", "/rebuild/plan") => {
                // Pure reading of pasted text: nothing runs, so the web process does it itself.
                let text = req.form_value("file").unwrap_or_default();
                match crate::rebuild::parse(&text) {
                    Ok(spec) => Response::html(
                        200,
                        pages::text_report(
                            "Steps for a new server",
                            "/rebuild",
                            &crate::rebuild::plan_text(&spec),
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("That file cannot be used", "/rebuild", &e, &shell),
                    ),
                }
            }
            ("GET", "/outbound") => {
                let st = self
                    .backend
                    .call("outbound_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::outbound_page(st.trim() == "on", &csrf, &shell))
            }
            ("POST", "/trapblock/on") | ("POST", "/trapblock/off") => {
                let on = req.path == "/trapblock/on";
                match self
                    .backend
                    .call(if on { "trapblock_on" } else { "trapblock_off" }, &[])
                {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 { "Done" } else { "Not changed" },
                            "/traps",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not changed", "/traps", &e, &shell))
                    }
                }
            }
            ("GET", "/webfw") => {
                let st = self
                    .backend
                    .call("webfw_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                let recent = self
                    .backend
                    .call("webfw_recent", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::webfw_page(&st, &recent, &csrf, &shell))
            }
            ("POST", "/webfw/block") | ("POST", "/webfw/detect") => {
                let op = if req.path == "/webfw/block" {
                    "webfw_block"
                } else {
                    "webfw_detect"
                };
                match self.backend.call(op, &[]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Web firewall"
                            } else {
                                "Not changed"
                            },
                            "/webfw",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not changed", "/webfw", &e, &shell))
                    }
                }
            }
            ("GET", "/containers") => {
                Response::html(200, self.containers_page(&csrf, &shell, "containers_last"))
            }
            ("POST", "/containers/check") => {
                Response::html(200, self.containers_page(&csrf, &shell, "containers_check"))
            }
            ("POST", "/containers/scan") => {
                Response::html(200, self.containers_page(&csrf, &shell, "containers_scan"))
            }
            ("GET", "/domain") => {
                let last = match self.backend.call("domain_last", &[]) {
                    Ok(a) if a.exit == 0 => {
                        serde_json::from_str::<Option<crate::domaincheck::Report>>(a.body.trim())
                            .ok()
                            .flatten()
                    }
                    _ => None,
                };
                Response::html(200, pages::domain_page(last.as_ref(), &csrf, &shell))
            }
            ("POST", "/domain/check") => {
                let d = req
                    .form_value("domain")
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let sel = req
                    .form_value("selectors")
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                if !crate::domaincheck::valid_domain(&d)
                    || !sel
                        .split(',')
                        .filter(|x| !x.trim().is_empty())
                        .all(|x| crate::domaincheck::valid_selector(x.trim()))
                {
                    return Response::html(
                        400,
                        pages::message(
                            "Domain check",
                            "/domain",
                            "Type a plain domain name like example.com. Selectors may only use letters, digits, - and _.",
                            &shell,
                        ),
                    );
                }
                let sel = sel
                    .split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                let res = if sel.is_empty() {
                    self.backend.call("domain_check", &[d.as_str()])
                } else {
                    self.backend
                        .call("domain_check", &[d.as_str(), sel.as_str()])
                };
                match res {
                    Ok(a) if a.exit == 0 => {
                        let r = serde_json::from_str::<Option<crate::domaincheck::Report>>(
                            a.body.trim(),
                        )
                        .ok()
                        .flatten();
                        Response::html(200, pages::domain_page(r.as_ref(), &csrf, &shell))
                    }
                    Ok(a) => Response::html(
                        200,
                        pages::message("Domain check", "/domain", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Domain check", "/domain", &e, &shell))
                    }
                }
            }
            ("GET", "/compliance") => {
                Response::html(200, pages::compliance_page(None, &csrf, &shell))
            }
            ("POST", "/compliance/run") => {
                let id = req.form_value("profile").unwrap_or_default();
                if crate::compliance::profile(&id).is_none() {
                    return Response::html(
                        400,
                        pages::message(
                            "No such profile",
                            "/compliance",
                            "Choose one of the listed profiles.",
                            &shell,
                        ),
                    );
                }
                match self.backend.call("compliance_run", &[id.as_str()]) {
                    Ok(a) if a.exit == 0 => {
                        match serde_json::from_str::<crate::compliance::Result>(a.body.trim()) {
                            Ok(r) => {
                                Response::html(200, pages::compliance_page(Some(&r), &csrf, &shell))
                            }
                            Err(_) => Response::html(
                                200,
                                pages::message(
                                    "No result",
                                    "/compliance",
                                    "Guard could not read the result.",
                                    &shell,
                                ),
                            ),
                        }
                    }
                    Ok(a) => Response::html(
                        200,
                        pages::message("No result", "/compliance", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("No result", "/compliance", &e, &shell))
                    }
                }
            }
            ("GET", "/activity") => Response::html(200, self.activity_page(&csrf, &shell, false)),
            ("POST", "/activity/scan") => {
                Response::html(200, self.activity_page(&csrf, &shell, true))
            }
            ("GET", "/reports") => Response::html(200, self.reports_page(&csrf, &shell, None)),
            ("POST", "/reports/preview" | "/reports/send") => {
                let kind = req.form_value("kind").unwrap_or_default();
                if kind != "daily" && kind != "weekly" {
                    return Response::html(
                        400,
                        pages::message(
                            "Not a report",
                            "/reports",
                            "Choose the daily or the weekly report.",
                            &shell,
                        ),
                    );
                }
                let op = if req.path == "/reports/send" {
                    "digest_send"
                } else {
                    "digest_preview"
                };
                match self.backend.call(op, &[kind.as_str()]) {
                    Ok(a) if a.exit == 0 => Response::html(
                        200,
                        self.reports_page(
                            &csrf,
                            &shell,
                            Some((format!("The {kind} report"), a.body.trim().to_owned())),
                        ),
                    ),
                    Ok(a) => Response::html(
                        200,
                        pages::message("No report", "/reports", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("No report", "/reports", &e, &shell))
                    }
                }
            }
            ("GET", "/incident") => Response::html(200, self.incident_page(&csrf, &shell, None)),
            ("POST", "/incident/save") => match self.backend.call("incident_save", &[]) {
                Ok(a) if a.exit == 0 => Response::html(
                    200,
                    self.incident_page(&csrf, &shell, Some(a.body.trim().to_owned())),
                ),
                Ok(a) => Response::html(
                    200,
                    pages::message("Not saved", "/incident", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(200, pages::message("Not saved", "/incident", &e, &shell)),
            },
            ("GET", "/incident/report" | "/incident/view") => {
                let id = req.query_value("id").unwrap_or_default();
                if !crate::incident::valid_id(&id) {
                    return Response::html(
                        400,
                        pages::message(
                            "Not found",
                            "/incident",
                            "That is not a saved evidence name.",
                            &shell,
                        ),
                    );
                }
                match self.backend.call("incident_report", &[id.as_str()]) {
                    Ok(a) if a.exit == 0 && req.path == "/incident/view" => Response::html(
                        200,
                        pages::text_report("Incident report", "/incident", &a.body, &shell),
                    ),
                    Ok(a) if a.exit == 0 => Response {
                        status: 200,
                        content_type: "text/plain; charset=utf-8",
                        body: a.body.into_bytes(),
                        extra: Vec::new(),
                    }
                    .with(
                        "Content-Disposition",
                        &format!("attachment; filename=\"guard-incident-{id}.txt\""),
                    )
                    .with("X-Content-Type-Options", "nosniff"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("No report", "/incident", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("No report", "/incident", &e, &shell))
                    }
                }
            }
            ("GET", "/fim") => Response::html(200, self.fim_page(&csrf, &shell, None)),
            ("POST", "/fim/start") => {
                let sets = req.form_values("set");
                let v: Vec<&str> = sets.iter().map(String::as_str).collect();
                match self.backend.call("fim_start", &v) {
                    Ok(a) if a.exit == 0 => Response::html(
                        200,
                        self.fim_page(&csrf, &shell, Some(a.body.trim().to_owned())),
                    ),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not started", "/fim", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not started", "/fim", &e, &shell))
                    }
                }
            }
            ("POST", "/fim/check") => match self.backend.call("fim_check", &[]) {
                Ok(a) if a.exit == 0 => Response::html(200, self.fim_page(&csrf, &shell, None)),
                Ok(a) => Response::html(
                    200,
                    pages::message("Not checked", "/fim", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(200, pages::message("Not checked", "/fim", &e, &shell)),
            },
            ("POST", "/fim/accept") => match self.backend.call("fim_accept", &[]) {
                Ok(a) => Response::html(
                    200,
                    self.fim_page(&csrf, &shell, Some(a.body.trim().to_owned())),
                ),
                Err(e) => Response::html(200, pages::message("Not accepted", "/fim", &e, &shell)),
            },
            ("POST", "/fim/stop") => match self.backend.call("fim_stop", &[]) {
                Ok(a) => Response::html(
                    200,
                    self.fim_page(&csrf, &shell, Some(a.body.trim().to_owned())),
                ),
                Err(e) => Response::html(200, pages::message("Not stopped", "/fim", &e, &shell)),
            },
            ("GET", "/cves") => {
                let last =
                    self.backend.call("cves_last", &[]).ok().and_then(|a| {
                        serde_json::from_str::<crate::cves::Report>(a.body.trim()).ok()
                    });
                let hist = self.cve_history();
                let pick = |k: &str, ok: &[&str]| {
                    req.query_value(k)
                        .filter(|v| ok.contains(&v.as_str()))
                        .unwrap_or_default()
                };
                let view = pages::CveView {
                    fix: pick("fix", &["update", "repo", "none"]),
                    sev: pick("sev", &["critical", "high", "medium", "low", "unrated"]),
                    q: req
                        .query_value("q")
                        .unwrap_or_default()
                        .chars()
                        .take(60)
                        .collect(),
                    page: req
                        .query_value("page")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(1),
                };
                Response::html(
                    200,
                    pages::cves_page_view(last.as_ref(), &hist, &view, &csrf, &shell),
                )
            }
            ("POST", "/cves/update/plan") => match self.backend.call("cves_update_plan", &[]) {
                Ok(a) if a.exit == 0 => Response::html(
                    200,
                    pages::cves_update_review(&a.body, &plan_hash(&a.body), &csrf, &shell),
                ),
                Ok(a) => Response::html(
                    200,
                    pages::message("Nothing to plan", "/cves", a.body.trim(), &shell),
                ),
                Err(e) => {
                    Response::html(200, pages::message("Nothing to plan", "/cves", &e, &shell))
                }
            },
            ("POST", "/cves/update/apply") => {
                let hash = req.form_value("hash").unwrap_or_default();
                match self.backend.call("cves_update_apply", &[hash.as_str()]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Updated"
                            } else {
                                "Not updated"
                            },
                            "/cves",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not updated", "/cves", &e, &shell))
                    }
                }
            }
            ("POST", "/cves/update/undo") => match self.backend.call("cves_update_undo", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        if a.exit == 0 { "Undone" } else { "Not undone" },
                        "/cves",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(200, pages::message("Not undone", "/cves", &e, &shell)),
            },
            ("POST", "/cves/scan") => match self.backend.call("cves_scan", &[]) {
                Ok(a) if a.exit <= 1 => {
                    match serde_json::from_str::<crate::cves::Report>(a.body.trim()) {
                        Ok(r) => {
                            let hist = self.cve_history();
                            Response::html(200, pages::cves_page(Some(&r), &hist, &csrf, &shell))
                        }
                        Err(_) => Response::html(
                            200,
                            pages::message("Not checked", "/cves", a.body.trim(), &shell),
                        ),
                    }
                }
                Ok(a) => Response::html(
                    200,
                    pages::message("Not checked", "/cves", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(200, pages::message("Not checked", "/cves", &e, &shell)),
            },
            ("GET", "/sitecheck") => {
                let list = self
                    .backend
                    .call("sitecheck_list", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::sitecheck_page(&list, &csrf, &shell))
            }
            ("POST", "/sitecheck/run") => {
                let site = req.form_value("site").unwrap_or_default();
                match self.backend.call("sitecheck_run", &[site.trim()]) {
                    Ok(a) if a.exit == 0 => {
                        match serde_json::from_str::<crate::sitecheck::Report>(a.body.trim()) {
                            Ok(r) => Response::html(200, pages::sitecheck_result(&r, &shell)),
                            Err(_) => Response::html(
                                200,
                                pages::message(
                                    "Not checked",
                                    "/sitecheck",
                                    "Guard could not read the answer.",
                                    &shell,
                                ),
                            ),
                        }
                    }
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not checked", "/sitecheck", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not checked", "/sitecheck", &e, &shell))
                    }
                }
            }
            ("GET", "/leakscan") => {
                let installed = self
                    .backend
                    .call("addon_status", &["trufflehog"])
                    .is_ok_and(|a| a.body.contains("installed"));
                let list = self
                    .backend
                    .call("leakscan_list", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::leakscan_page(&list, installed, &csrf, &shell))
            }
            ("POST", "/leakscan/run") => {
                let dir = req.form_value("dir").unwrap_or_default();
                let flag = |n: &str| {
                    if req.form_value(n).as_deref() == Some("1") {
                        "1"
                    } else {
                        "0"
                    }
                };
                match self.backend.call(
                    "leakscan_run",
                    &[dir.trim(), flag("git"), flag("root"), flag("verify")],
                ) {
                    Ok(a) if a.exit == 0 => {
                        match serde_json::from_str::<crate::leakscan::Scan>(a.body.trim()) {
                            Ok(r) => Response::html(200, pages::leakscan_result(&r, &csrf, &shell)),
                            Err(_) => Response::html(
                                200,
                                pages::message(
                                    "Not scanned",
                                    "/leakscan",
                                    "Guard could not read the answer.",
                                    &shell,
                                ),
                            ),
                        }
                    }
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not scanned", "/leakscan", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not scanned", "/leakscan", &e, &shell))
                    }
                }
            }
            ("GET", "/private") => {
                let st = self
                    .backend
                    .call("private_status", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::private_page(&st, &csrf, &shell))
            }
            ("POST", "/private/plan") => {
                let args = private_args(req);
                let v: Vec<&str> = args.split(' ').collect();
                match self.backend.call("private_plan", &v) {
                    Ok(a) if a.exit == 0 => Response::html(
                        200,
                        pages::private_review(&args, &a.body, &plan_hash(&a.body), &csrf, &shell),
                    ),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Cannot show the plan", "/private", a.body.trim(), &shell),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("Cannot show the plan", "/private", &e, &shell),
                    ),
                }
            }
            ("POST", "/private/apply") => {
                let args = req.form_value("args").unwrap_or_default();
                let hash = req.form_value("hash").unwrap_or_default();
                let mut v: Vec<&str> = vec![hash.as_str()];
                v.extend(args.split(' '));
                match self.backend.call("private_apply", &v) {
                    Ok(a) => {
                        let mut after = shell;
                        if a.exit == 4 {
                            let d = now() + 300;
                            if let Ok(mut p) = self.pending.lock() {
                                *p = Some(d);
                            }
                            after.pending = Some(d);
                        }
                        Response::html(
                            200,
                            pages::apply_result("private SSH", a.exit, &a.body, &after),
                        )
                    }
                    Err(e) => {
                        Response::html(200, pages::message("Not applied", "/private", &e, &shell))
                    }
                }
            }
            ("POST", "/private/config") => {
                let name = req.form_value("name").unwrap_or_default();
                match self.backend.call("private_config", &[name.trim()]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message("Your device's settings", "/private", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("No settings", "/private", &e, &shell))
                    }
                }
            }
            ("GET", "/https") => {
                let installed = self
                    .backend
                    .call("addon_status", &["caddy"])
                    .is_ok_and(|a| a.body.contains("installed"));
                let list = self
                    .backend
                    .call("https_list", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::https_page(&list, installed, &csrf, &shell))
            }
            ("POST", "/https/add") => {
                let (d, p) = (
                    req.form_value("domain").unwrap_or_default(),
                    req.form_value("port").unwrap_or_default(),
                );
                match self.backend.call("https_add", &[d.trim(), p.trim()]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Site added"
                            } else {
                                "Not added"
                            },
                            "/https",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not added", "/https", &e, &shell))
                    }
                }
            }
            ("POST", "/https/remove") => {
                let d = req.form_value("domain").unwrap_or_default();
                match self.backend.call("https_remove", &[&d]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/https"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not removed", "/https", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not removed", "/https", &e, &shell))
                    }
                }
            }
            ("GET", "/access") => {
                let list = self
                    .backend
                    .call("keys_list", &[])
                    .map(|a| a.body)
                    .unwrap_or_default();
                Response::html(200, pages::access(&list, &csrf, &shell))
            }
            ("POST", "/access/add") => {
                let (u, h, k) = (
                    req.form_value("user").unwrap_or_default(),
                    req.form_value("hours").unwrap_or_default(),
                    req.form_value("key").unwrap_or_default(),
                );
                match self
                    .backend
                    .call("keys_add", &[u.trim(), h.trim(), k.trim()])
                {
                    Ok(a) if a.exit == 0 => Response::html(
                        200,
                        pages::message("Access given", "/access", a.body.trim(), &shell),
                    ),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not added", "/access", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not added", "/access", &e, &shell))
                    }
                }
            }
            ("POST", "/access/revoke") => {
                let id = req.form_value("id").unwrap_or_default();
                match self.backend.call("keys_revoke", &[&id]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/access"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not removed", "/access", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not removed", "/access", &e, &shell))
                    }
                }
            }
            ("POST", "/access/prune") => match self.backend.call("keys_prune", &[]) {
                Ok(_) => Response::redirect("/access"),
                Err(e) => Response::html(200, pages::message("Not cleaned", "/access", &e, &shell)),
            },
            ("POST", "/areas/run") => match self.backend.call("areas", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Results by area", "/history", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not group results", "/history", &e, &shell),
                ),
            },
            ("POST", "/changes/run") => match self.backend.call("changes", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("What changed", "/history", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not compare", "/history", &e, &shell),
                ),
            },
            ("POST", "/drill/run") => match self.backend.call("drill", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        if a.exit == 0 {
                            "Practice attack: all good"
                        } else {
                            "Practice attack: something failed"
                        },
                        "/traps",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Practice attack did not run", "/traps", &e, &shell),
                ),
            },
            ("POST", "/perms/plan") => match self.backend.call("perms_plan", &[]) {
                Ok(a) => {
                    let n = self
                        .backend
                        .call("perms_count", &[])
                        .ok()
                        .and_then(|c| c.body.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    Response::html(
                        200,
                        pages::perms_review(&a.body, &plan_hash(&a.body), n, &csrf, &shell),
                    )
                }
                Err(e) => Response::html(
                    200,
                    pages::message("Cannot show the plan", "/fixes", &e, &shell),
                ),
            },
            ("POST", "/perms/apply") => {
                let hash = req.form_value("hash").unwrap_or_default();
                match self.backend.call("perms_apply", &[&hash]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Tightened"
                            } else {
                                "Not changed"
                            },
                            "/fixes",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not changed", "/fixes", &e, &shell))
                    }
                }
            }
            ("POST", "/perms/restore") => match self.backend.call("perms_restore", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message("Put back", "/fixes", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(200, pages::message("Not put back", "/fixes", &e, &shell)),
            },
            ("POST", "/secrets/plan") => match self.backend.call("secrets_plan", &[]) {
                Ok(a) => {
                    let n = self
                        .backend
                        .call("secrets_count", &[])
                        .ok()
                        .and_then(|c| c.body.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    Response::html(
                        200,
                        pages::secrets_review(&a.body, &plan_hash(&a.body), n, &csrf, &shell),
                    )
                }
                Err(e) => Response::html(
                    200,
                    pages::message("Cannot show the plan", "/fixes", &e, &shell),
                ),
            },
            ("POST", "/secrets/lock") => {
                let hash = req.form_value("hash").unwrap_or_default();
                match self.backend.call("secrets_lock", &[&hash]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 { "Locked" } else { "Not locked" },
                            "/fixes",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not locked", "/fixes", &e, &shell))
                    }
                }
            }
            ("POST", "/secrets/restore") => match self.backend.call("secrets_restore", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message("Put back", "/fixes", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(200, pages::message("Not put back", "/fixes", &e, &shell)),
            },
            ("POST", "/webshell/quarantine") => {
                let path = req.form_value("path").unwrap_or_default();
                match self.backend.call("webshell_quarantine", &[&path]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/monitor"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not quarantined", "/monitor", a.body.trim(), &shell),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("Not quarantined", "/monitor", &e, &shell),
                    ),
                }
            }
            ("POST", "/webshell/restore") => {
                let name = req.form_value("name").unwrap_or_default();
                match self.backend.call("webshell_restore", &[&name]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/monitor"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not restored", "/monitor", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not restored", "/monitor", &e, &shell))
                    }
                }
            }
            ("GET", "/addons") => {
                let views: Vec<(&str, View)> = crate::addons::IDS
                    .iter()
                    .filter_map(|id| self.addon_view(id).map(|v| (*id, v)))
                    .collect();
                let mut busy = shell;
                busy.refresh = views.iter().any(|(_, v)| v.state == "working");
                Response::html(200, pages::addons(report.as_ref(), &views, &csrf, &busy))
            }
            ("POST", "/addon/plan") => {
                let (id, action) = (
                    req.form_value("id").unwrap_or_default(),
                    req.form_value("action").unwrap_or_default(),
                );
                match self.backend.call("addon_plan", &[&id, &action]) {
                    Ok(a) => Response::html(
                        200,
                        pages::addon_review(
                            &id,
                            &action,
                            &a.body,
                            &plan_hash(&a.body),
                            &csrf,
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("Cannot show the plan", "/addons", &e, &shell),
                    ),
                }
            }
            ("POST", "/addon/run") => {
                let (id, action, hash) = (
                    req.form_value("id").unwrap_or_default(),
                    req.form_value("action").unwrap_or_default(),
                    req.form_value("hash").unwrap_or_default(),
                );
                match self.backend.call("addon_run", &[&id, &action, &hash]) {
                    Ok(_) => Response::redirect("/addons"),
                    Err(e) => {
                        Response::html(200, pages::message("Not started", "/addons", &e, &shell))
                    }
                }
            }
            ("POST", "/addon/unblock") => {
                let (id, ip) = (
                    req.form_value("id").unwrap_or_default(),
                    req.form_value("ip").unwrap_or_default(),
                );
                match self.backend.call("addon_unblock", &[&id, &ip]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/monitor"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not unblocked", "/monitor", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not unblocked", "/monitor", &e, &shell))
                    }
                }
            }
            ("GET", "/traps") => {
                let st = self
                    .backend
                    .call("decoys_status", &[])
                    .ok()
                    .and_then(|a| serde_json::from_str::<crate::decoys::Status>(&a.body).ok());
                let audit_on = self
                    .backend
                    .call("auditlog_status", &[])
                    .is_ok_and(|a| a.body.trim() == "on");
                let block_on = self
                    .backend
                    .call("trapblock_status", &[])
                    .is_ok_and(|a| a.body.starts_with("on"));
                Response::html(
                    200,
                    pages::traps(
                        st.as_ref(),
                        self.watch_age(),
                        audit_on,
                        block_on,
                        &csrf,
                        &shell,
                    ),
                )
            }
            ("POST", "/traps/do") => {
                let action = req.form_value("action").unwrap_or_default();
                match self.backend.call("decoys_do", &[&action]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/traps"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not done", "/traps", a.body.trim(), &shell),
                    ),
                    Err(e) => Response::html(200, pages::message("Not done", "/traps", &e, &shell)),
                }
            }
            ("GET", "/updates") => {
                let st = self.backend.call("updates_status", &[]).ok().and_then(|a| {
                    serde_json::from_str::<crate::updates::Status>(a.body.trim()).ok()
                });
                Response::html(
                    200,
                    pages::updates(
                        st.as_ref(),
                        req.query_value("refreshed").is_some(),
                        &csrf,
                        &shell,
                    ),
                )
            }
            ("POST", "/updates/guard/check") => match self.backend.call("selfupdate_check", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::message(
                        if a.exit == 0 {
                            "Guard version"
                        } else {
                            "Could not check"
                        },
                        "/updates",
                        a.body.trim(),
                        &shell,
                    ),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Could not check", "/updates", &e, &shell),
                ),
            },
            ("POST", "/updates/guard/install") => {
                match self.backend.call("selfupdate_install", &[]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Guard updated"
                            } else {
                                "Not updated"
                            },
                            "/updates",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not updated", "/updates", &e, &shell))
                    }
                }
            }
            ("POST", "/updates/guard/rollback") => {
                match self.backend.call("selfupdate_rollback", &[]) {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 {
                                "Guard rolled back"
                            } else {
                                "Not rolled back"
                            },
                            "/updates",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(
                        200,
                        pages::message("Not rolled back", "/updates", &e, &shell),
                    ),
                }
            }
            ("POST", "/updates/refresh") => match self.backend.call("updates_refresh", &[]) {
                Ok(a) if a.exit == 0 => Response::redirect("/updates?refreshed=1"),
                Ok(a) => Response::html(
                    200,
                    pages::message("Not refreshed", "/updates", a.body.trim(), &shell),
                ),
                Err(e) => {
                    Response::html(200, pages::message("Not refreshed", "/updates", &e, &shell))
                }
            },
            ("GET", "/history") => {
                if shell.pending.is_some() {
                    return Response::html(
                        200,
                        pages::message(
                            "History",
                            "/history",
                            "A change is waiting for your confirm, so the history is locked for a moment. Confirm or wait for the timer, then open this page again.",
                            &shell,
                        ),
                    );
                }
                match self.backend.call("history", &[]) {
                    Ok(a) => Response::html(200, pages::history(&a.body, &csrf, &shell)),
                    Err(e) => {
                        Response::html(200, pages::message("History", "/history", &e, &shell))
                    }
                }
            }
            ("GET", "/settings") => {
                let svc = self
                    .backend
                    .call("watch_service", &["status"])
                    .ok()
                    .and_then(|a| {
                        serde_json::from_str::<crate::watchsvc::Status>(a.body.trim()).ok()
                    });
                Response::html(
                    200,
                    pages::settings(
                        env!("CARGO_PKG_VERSION"),
                        self.port,
                        &saved,
                        &csrf,
                        req.query_value("saved").is_some(),
                        self.watch_age(),
                        svc.as_ref(),
                        self.speed_status().as_ref(),
                        &shell,
                    ),
                )
            }
            ("POST", "/settings/speed") => {
                let (c, m) = (
                    req.form_value("count").unwrap_or_default(),
                    req.form_value("minutes").unwrap_or_default(),
                );
                match self.backend.call("speed_set", &[&c, &m]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/settings?saved=1"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not saved", "/settings", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not saved", "/settings", &e, &shell))
                    }
                }
            }
            ("POST", "/settings/service") => {
                let action = req.form_value("action").unwrap_or_default();
                match self.backend.call("watch_service", &[&action]) {
                    Ok(a) if a.exit == 0 => Response::redirect("/settings?saved=1"),
                    Ok(a) => Response::html(
                        200,
                        pages::message("Not done", "/settings", a.body.trim(), &shell),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not done", "/settings", &e, &shell))
                    }
                }
            }
            ("GET", "/change-purpose") => Response::html(200, pages::choose_purpose(&csrf, &shell)),
            ("GET", "/emergency") => {
                let locked = self
                    .backend
                    .call("panic_status", &[])
                    .is_ok_and(|a| a.body.trim() == "locked");
                let out_on = self
                    .backend
                    .call("outbound_status", &[])
                    .is_ok_and(|a| a.body.trim() == "on");
                Response::html(200, pages::emergency(locked, out_on, &csrf, &shell))
            }
            ("POST", "/auditlog/on") | ("POST", "/auditlog/off") => {
                let on = req.path == "/auditlog/on";
                match self
                    .backend
                    .call(if on { "auditlog_on" } else { "auditlog_off" }, &[])
                {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 { "Done" } else { "Not changed" },
                            "/traps",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not changed", "/traps", &e, &shell))
                    }
                }
            }
            ("POST", "/outbound/on") | ("POST", "/outbound/off") => {
                let on = req.path == "/outbound/on";
                let back = if req.form_value("back").as_deref() == Some("/outbound") {
                    "/outbound"
                } else {
                    "/emergency"
                };
                match self
                    .backend
                    .call(if on { "outbound_on" } else { "outbound_off" }, &[])
                {
                    Ok(a) => Response::html(
                        200,
                        pages::message(
                            if a.exit == 0 { "Done" } else { "Not changed" },
                            back,
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => Response::html(200, pages::message("Not changed", back, &e, &shell)),
                }
            }
            ("POST", "/emergency/evidence") => match self.backend.call("panic_evidence", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Evidence", "/emergency", a.body.trim(), &shell),
                ),
                Err(e) => Response::html(
                    200,
                    pages::message("Evidence not saved", "/emergency", &e, &shell),
                ),
            },
            ("POST", "/emergency/lock") => {
                let ip = req.form_value("ip").unwrap_or_default().trim().to_owned();
                match self.backend.call("panic_lock", &[&ip]) {
                    Ok(a) => Response::html(
                        200,
                        pages::text_report(
                            if a.exit == 0 { "Locked" } else { "Not locked" },
                            "/emergency",
                            a.body.trim(),
                            &shell,
                        ),
                    ),
                    Err(e) => {
                        Response::html(200, pages::message("Not locked", "/emergency", &e, &shell))
                    }
                }
            }
            ("POST", "/emergency/undo") => match self.backend.call("panic_undo", &[]) {
                Ok(a) => Response::html(
                    200,
                    pages::text_report("Open again", "/emergency", a.body.trim(), &shell),
                ),
                Err(e) => {
                    Response::html(200, pages::message("Not opened", "/emergency", &e, &shell))
                }
            },
            ("POST", "/purpose") => {
                let key = req.form_value("purpose").unwrap_or_default();
                if pages::PURPOSES.iter().any(|p| p.key == key) {
                    let mut next = saved.clone();
                    next.purpose = key;
                    if let Err(e) = self.save_settings(&next) {
                        return Response::html(
                            200,
                            pages::message("Not saved", "/settings", &e, &shell),
                        );
                    }
                }
                Response::redirect("/")
            }
            ("POST", "/settings/alerts") => {
                let mut next = saved.clone();
                next.channel = req.form_value("channel").unwrap_or_default();
                let typed = req.form_value("target").unwrap_or_default();
                let chat = req.form_value("chat").unwrap_or_default();
                next.target = if typed.trim().is_empty() && next.channel == saved.channel {
                    saved.target.clone()
                } else {
                    typed.trim().to_owned()
                };
                next.chat = if chat.trim().is_empty() && next.channel == saved.channel {
                    saved.chat.clone()
                } else {
                    chat.trim().to_owned()
                };
                next.events = settings::EVENTS
                    .iter()
                    .filter(|(k, _)| req.form_value(&format!("ev_{k}")).is_some())
                    .map(|(k, _)| (*k).to_owned())
                    .collect();
                match self.save_settings(&next) {
                    Ok(()) => Response::redirect("/settings?saved=1"),
                    Err(e) => {
                        Response::html(200, pages::message("Not saved", "/settings", &e, &shell))
                    }
                }
            }
            ("POST", "/settings/test") => match self.backend.call("alert_test", &[]) {
                Ok(a) => {
                    let ok = a.exit == 0;
                    Response::html(200, pages::alert_test_result(ok, a.body.trim(), &shell))
                }
                Err(e) => {
                    Response::html(200, pages::message("Test failed", "/settings", &e, &shell))
                }
            },
            ("POST", "/check") => self.run_check(&shell),
            ("POST", "/fix/plan") => self.fix_plan(req, &csrf, &shell),
            ("POST", "/fix/apply") => self.fix_apply(req, &shell),
            ("POST", "/undo") => match self.backend.call("undo", &[]) {
                Ok(a) => {
                    let mut after = shell;
                    if a.exit == 0 {
                        if let Ok(mut p) = self.pending.lock() {
                            *p = None;
                        }
                        after.pending = None;
                    }
                    Response::html(200, pages::apply_result("undo", a.exit, &a.body, &after))
                }
                Err(e) => Response::html(200, pages::message("Undo", "/emergency", &e, &shell)),
            },
            ("GET" | "POST", _) => Response::html(
                404,
                pages::message("Not found", "", "There is nothing at this address.", &shell),
            ),
            _ => Response::html(405, pages::message("Not allowed", "", "", &shell)),
        }
    }

    /// The deadline of a change waiting for confirm. While one waits, the engine
    /// holds its lock, so a probe that does not finish means "still waiting".
    fn pending_deadline(&self) -> Option<u64> {
        let d = (*self.pending.lock().ok()?)?;
        let still = d > now() && self.backend.call("probe", &[]).is_err();
        if !still {
            if let Ok(mut p) = self.pending.lock() {
                *p = None;
            }
            return None;
        }
        Some(d)
    }

    /// State of an installable add-on, if the helper can tell.
    fn addon_view(&self, id: &str) -> Option<View> {
        let a = self.backend.call("addon_status", &[id]).ok()?;
        serde_json::from_str(&a.body).ok()
    }

    /// Addresses CrowdSec blocks, only if it is installed and answering.
    fn blocks(&self) -> Option<Vec<Block>> {
        if self.addon_view("crowdsec")?.state != "installed" {
            return None;
        }
        let a = self.backend.call("addon_data", &["crowdsec"]).ok()?;
        (a.exit == 0).then(|| parse_decisions(&a.body))
    }

    fn speed_status(&self) -> Option<crate::speed::Status> {
        self.backend
            .call("speed_status", &[])
            .ok()
            .and_then(|a| serde_json::from_str(a.body.trim()).ok())
    }

    /// Seconds since the watcher last looked; `None` if it never has.
    fn watch_age(&self) -> Option<u64> {
        self.backend
            .call("watch_status", &[])
            .ok()
            .and_then(|a| crate::watch::heartbeat_age(&a.body))
    }

    fn load_settings(&self) -> Settings {
        match self.backend.call("settings", &[]) {
            Ok(a) => Settings::parse(&a.body),
            Err(_) => Settings::parse(""),
        }
    }

    fn save_settings(&self, s: &Settings) -> Result<(), String> {
        let args = s.to_args();
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.backend.call("settings_set", &refs).map(|_| ())
    }

    /// Last few lines of the history, for the Overview.
    fn activity(&self) -> Vec<String> {
        match self.backend.call("history", &[]) {
            Ok(a) => a
                .body
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with("No transactions")
                        && !l.starts_with("Add-on changes")
                })
                .take(5)
                .map(str::to_owned)
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn run_check(&self, shell: &Shell) -> Response {
        match self.backend.call("check", &[]) {
            Ok(a) => match serde_json::from_str::<CheckReport>(&a.body) {
                Ok(r) => {
                    if let Ok(mut g) = self.report.lock() {
                        *g = Some(r);
                    }
                    Response::redirect("/")
                }
                Err(_) => Response::html(
                    200,
                    pages::message(
                        "Check failed",
                        "/",
                        "The check did not produce a readable result.",
                        shell,
                    ),
                ),
            },
            Err(e) => Response::html(200, pages::message("Check failed", "/", &e, shell)),
        }
    }

    fn fix_plan(&self, req: &Request, csrf: &str, shell: &Shell) -> Response {
        let module = req.form_value("module").unwrap_or_default();
        match self.backend.call("plan", &[&module]) {
            Ok(a) => Response::html(
                200,
                pages::plan_review(&module, &a.body, &plan_hash(&a.body), csrf, shell),
            ),
            Err(e) => Response::html(
                200,
                pages::message("Cannot show the plan", "/fixes", &e, shell),
            ),
        }
    }

    fn fix_apply(&self, req: &Request, shell: &Shell) -> Response {
        let module = req.form_value("module").unwrap_or_default();
        let hash = req.form_value("hash").unwrap_or_default();
        match self.backend.call("apply", &[&module, &hash]) {
            Ok(a) => {
                let mut after = *shell;
                if a.exit == 4 {
                    let d = now() + 300;
                    if let Ok(mut p) = self.pending.lock() {
                        *p = Some(d);
                    }
                    after.pending = Some(d);
                }
                Response::html(200, pages::apply_result(&module, a.exit, &a.body, &after))
            }
            Err(e) => Response::html(200, pages::message("Not applied", "/fixes", &e, shell)),
        }
    }
}

/// The step the form asked for, as the words `guard private` takes.
fn private_args(req: &Request) -> String {
    let f = |k: &str| req.form_value(k).unwrap_or_default().trim().to_owned();
    match f("kind").as_str() {
        "wg" => format!("wg {} {} {}", f("name"), f("key"), f("host")),
        "ts" => "ts".to_owned(),
        _ => {
            let mut s = format!("via {}", f("iface"));
            for a in req.form_values("allow") {
                s.push_str(" --allow ");
                s.push_str(a.trim());
            }
            s
        }
    }
}

/// Serves until too many wrong codes. Blocks.
pub fn serve(app: Arc<App>, listener: TcpListener) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if app.locked_out() {
            eprintln!("guard ui: too many wrong codes; stopping. Run `sudo guard ui` again.");
            return;
        }
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let app = Arc::clone(&app);
        let active = Arc::clone(&active);
        std::thread::spawn(move || {
            serve_one(&app, stream);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn serve_one(app: &App, mut stream: TcpStream) {
    // Applying a fix can take a while; reads stay short, the helper call is not limited here.
    let _ = stream.set_nodelay(true);
    let resp = match read_request(&mut stream) {
        Ok(req) => app.handle(&req),
        Err(code) => Response::html(
            code,
            pages::message(
                "Bad request",
                "",
                "That request could not be read.",
                &Shell::default(),
            ),
        ),
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = write_response(&mut stream, &resp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::helper::Answer;
    use std::collections::HashMap;

    struct Fake;
    impl Backend for Fake {
        fn call(&self, op: &str, args: &[&str]) -> Result<Answer, String> {
            match op {
                "check" => Ok(Answer { exit: 1, body: sample_report() }),
                "plan" => Ok(Answer { exit: 0, body: format!("plan for {}", args[0]) }),
                "history" => Ok(Answer { exit: 0, body: "none".into() }),
                "fleet_dir" => Ok(Answer { exit: 0, body: "server  score  to fix  Must items failing\nbad<script>  40  3  1: Password login is on\n".into() }),
                "cves_last" => Ok(Answer { exit: 0, body: "null".into() }),
                "containers_last" | "containers_check" | "containers_scan" => Ok(Answer { exit: 0, body: r#"{"time":10,"containers":[{"name":"web<b>","image":"nginx:1.25","running":true,"issues":[{"severity":"high","title":"The Docker socket is mounted","why":"why","evidence":"/var/run/docker.sock -> /sock (read-write)"}]},{"name":"ok","image":"app:1","running":false,"issues":[]}],"images":[{"image":"nginx:1.25","status":"scanned","reason":"","ecosystem":"Debian:12","packages":90,"critical":1,"high":2,"medium":3,"low":4,"unrated":0,"fixable":6,"worst":["CVE-1 openssl 1 -> 2 (high)"]},{"image":"alpine:3","status":"not scanned","reason":"Only Debian and Ubuntu based images can be scanned.","ecosystem":"","packages":0,"critical":0,"high":0,"medium":0,"low":0,"unrated":0,"fixable":0,"worst":[]}],"images_scanned":true,"notes":["note"]}"#.into() }),
                "domain_last" => Ok(Answer { exit: 0, body: "null".into() }),
                "domain_check" => Ok(Answer { exit: 0, body: format!(r#"{{"domain":"example.com","time":1,"checks":[{{"id":"spf","title":"SPF","status":"fail","detail":"No SPF record.","evidence":["<b>x</b>"]}},{{"id":"dmarc","title":"DMARC","status":"pass","detail":"ok","evidence":[]}}],"notes":["note args={}"]}}"#, args.join("|")) }),
                "compliance_run" => Ok(Answer { exit: 0, body: r#"{"profile":"web","name":"Web server","passed":1,"failed":1,"not_checked":1,"controls":[{"id":"SSH-001","title":"Root login <b>disabled</b>","status":"fail","why":"Root can log in.","fix":"Plan it with: guard plan --module ssh.server"},{"id":"WEB-001","title":"Web server hides version","status":"not checked","why":"skipped","fix":""},{"id":"FW-001","title":"Incoming denied","status":"pass","why":"ok","fix":""}]}"#.into() }),
                "anomaly_last" | "anomaly_scan" => Ok(Answer { exit: 0, body: r#"{"time":10,"processes":50,"connections":4,"detections":[{"kind":"reverse-shell","severity":"high","title":"A shell is wired to a network connection (pid 20)","why":"why <b>x</b>","evidence":["input: socket:[1]","pid 20 <script>"]}]}"#.into() }),
                "digest_preview" | "digest_send" => Ok(Answer { exit: 0, body: "Score 80/100, up since yesterday (70). <i>x</i>".into() }),
                "incident_list" => Ok(Answer { exit: 0, body: "2026-12-22-10-00-00\n2026-12-21-09-00-00\n".into() }),
                "incident_save" => Ok(Answer { exit: 0, body: "Evidence saved in /var/lib/guard/evidence/2026-12-22-10-00-00.".into() }),
                "incident_report" => Ok(Answer { exit: 0, body: "INCIDENT REPORT <script>x</script>\n".into() }),
                "fim_status" => Ok(Answer { exit: 0, body: r#"[["system","ssh"],5,120]"#.into() }),
                "fim_last" => Ok(Answer { exit: 0, body: r#"{"time":10,"checked":120,"changes":[{"what":"content","path":"/etc/ssh/sshd_config","before":{"kind":"file","sha":"aaaaaaaaaaaaaaaa","mode":420,"uid":0,"gid":0,"size":10},"after":{"kind":"file","sha":"bbbbbbbbbbbbbbbb","mode":420,"uid":0,"gid":0,"size":12},"diff":"- PermitRootLogin no\n+ PermitRootLogin yes\n"},{"what":"added","path":"/var/www/<b>x</b>.php","before":null,"after":{"kind":"file","sha":"cc","mode":420,"uid":33,"gid":33,"size":5},"diff":null}],"notes":[]}"#.into() }),
                "fim_check" | "fim_accept" | "fim_stop" | "fim_start" => Ok(Answer { exit: 0, body: "ok done".into() }),
                "cves_update_plan" => Ok(Answer { exit: 0, body: "These updates install the fixes for 1 known flaws. 1 packages change:\n  ~ libssl3 1 -> 2\n".into() }),
                "cves_update_apply" => Ok(Answer { exit: 0, body: "Updated 1 packages; the new versions were read back from the system.\n".into() }),
                "cves_update_undo" => Ok(Answer { exit: 0, body: "Put back 1 packages to the saved versions.\n".into() }),
                "cves_update_history" => Ok(Answer { exit: 0, body: r#"[{"time":5,"changes":[{"name":"libssl3","old":"1","new":"2"}],"applied":true,"undone":false}]"#.into() }),
                "cves_scan" => Ok(Answer { exit: 1, body: r#"{"ecosystem":"Debian:12","checked":300,"flaws":[{"cve":"CVE-2024-0001","package":"openssl","installed":"3.0.9-1","score":9.8,"rating":"critical","fixed":"3.0.10-1","patch":"update","reboot":false},{"cve":"CVE-2024-0002","package":"<b>x</b>","installed":"1","score":null,"rating":"unrated","fixed":null,"patch":"none","reboot":false}],"reboot_pending":false,"notes":[]}"#.into() }),
                "sitecheck_list" => Ok(Answer { exit: 0, body: "shop.example.com\nblog.example.com\n".into() }),
                "sitecheck_run" if args[0] == "shop.example.com" => Ok(Answer { exit: 0, body: r#"{"site":"shop.example.com","items":[{"label":"Must","state":"problem","title":"Certificate <b>x</b>","detail":"bad \u001b[31m"},{"label":"Optional","state":"ok","title":"HSTS is set","detail":""}]}"#.into() }),
                "sitecheck_run" => Ok(Answer { exit: 1, body: "Guard only checks websites hosted on this server.".into() }),
                "leakscan_list" => Ok(Answer { exit: 0, body: "/var/www\n/root\n".into() }),
                "addon_status" if args == ["trufflehog"] => Ok(Answer { exit: 0, body: r#"{"state":"installed"}"#.into() }),
                "leakscan_run" if args[0] == "/var/www" => Ok(Answer { exit: 0, body: r#"{"folder":"/var/www","found":[{"detector":"AWS<b>x</b>","file":"/var/www/.env","line":3}],"notes":["No key was sent anywhere"]}"#.into() }),
                "leakscan_run" => Ok(Answer { exit: 1, body: "Guard only scans the folders it offers.".into() }),
                "private_status" => Ok(Answer { exit: 0, body: r#"{"wireguard_up":true,"wireguard_address":"10.77.0.1/24","wireguard_peers":1,"tailscale_up":false,"ssh_only_via":"","tailscale_key_ready":false,"open_ports":["80/tcp","443/tcp","51820/udp"]}"#.into() }),
                "private_plan" => Ok(Answer { exit: 0, body: format!("PLAN {}", args.join(" ")) }),
                "private_apply" => Ok(Answer { exit: 4, body: format!("APPLIED {}", args.join(" ")) }),
                "private_config" => Ok(Answer { exit: 0, body: "[Interface]\nPrivateKey = <stays on the device>".into() }),
                "selfupdate_check" => Ok(Answer { exit: 0, body: "Guard 9.9.9 is available <b>x</b>".into() }),
                "selfupdate_install" => Ok(Answer { exit: 1, body: "the download does not match its checksum; nothing was changed".into() }),
                "selfupdate_rollback" => Ok(Answer { exit: 0, body: "Guard is back to guard 0.9.1.".into() }),
                "rebuild_export" => Ok(Answer { exit: 0, body: "purpose = \"web\"\nmodules = [\"ssh.server\"]\n".into() }),
                _ => Err("no".into()),
            }
        }
    }

    fn sample_report() -> String {
        let hostile = "<script>alert(1)</script>\\u001b[31m evil";
        format!(
            r#"{{"tool":"guard","schema":1,"findings":[{{"id":"SSH-001","status":"fail","severity":"high","label":"Must","title":"Password login is on <b>x</b>","explanation":"{hostile}","fix_id":"ssh.server","next_step":"assistant"}}],"score":{{"value":10,"passed_weight":0,"failed_weight":10,"unknown_weight":0,"failed_count":1,"unknown_count":0}},"things_to_fix":1,"notices":[]}}"#
        )
    }

    fn app() -> App {
        App::new(Box::new(Fake), 7420, "goodcode".into())
    }

    fn req(method: &str, path: &str) -> Request {
        let mut headers = HashMap::new();
        headers.insert("host".into(), "127.0.0.1:7420".into());
        Request {
            method: method.into(),
            path: path.into(),
            headers,
            ..Request::default()
        }
    }

    fn login(app: &App) -> (String, String) {
        let mut r = req("GET", "/enter");
        r.query = "code=goodcode".into();
        let resp = app.handle(&r);
        assert_eq!(resp.status, 303);
        let cookie = resp
            .extra
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        let sid = cookie.split(';').next().unwrap().to_owned();
        let csrf = app.session.lock().unwrap().as_ref().unwrap().csrf.clone();
        (sid, csrf)
    }

    fn post(app: &App, path: &str, sid: &str, csrf: &str, body: &str) -> Response {
        let mut r = req("POST", path);
        r.headers
            .insert("origin".into(), "http://127.0.0.1:7420".into());
        r.headers.insert("cookie".into(), sid.into());
        r.body = format!("csrf={csrf}&{body}").into_bytes();
        app.handle(&r)
    }

    #[test]
    fn wrong_host_is_refused() {
        let a = app();
        let mut r = req("GET", "/");
        r.headers.insert("host".into(), "evil.example:7420".into());
        assert_eq!(a.handle(&r).status, 421);
    }

    #[test]
    fn post_without_matching_origin_is_refused() {
        let a = app();
        let (sid, csrf) = login(&a);
        let mut r = req("POST", "/check");
        r.headers.insert("cookie".into(), sid.clone());
        r.body = format!("csrf={csrf}").into_bytes();
        assert_eq!(a.handle(&r).status, 403, "no Origin header");
        r.headers
            .insert("origin".into(), "http://evil.example".into());
        assert_eq!(a.handle(&r).status, 403, "foreign Origin");
        r.headers
            .insert("origin".into(), "http://127.0.0.1:7420".into());
        r.headers
            .insert("sec-fetch-site".into(), "cross-site".into());
        assert_eq!(a.handle(&r).status, 403, "cross-site fetch");
    }

    #[test]
    fn post_without_csrf_is_refused() {
        let a = app();
        let (sid, _csrf) = login(&a);
        assert_eq!(post(&a, "/check", &sid, "wrong", "").status, 403);
    }

    #[test]
    fn code_is_single_use_and_wrong_codes_lock_out() {
        let a = app();
        let _ = login(&a);
        let mut r = req("GET", "/enter");
        r.query = "code=goodcode".into();
        assert_eq!(a.handle(&r).status, 401, "second use refused");
        for _ in 0..5 {
            r.query = "code=guess".into();
            let _ = a.handle(&r);
        }
        assert!(a.locked_out());
    }

    #[test]
    fn pages_need_a_session() {
        let a = app();
        assert_eq!(a.handle(&req("GET", "/fixes")).status, 401);
        assert_eq!(a.handle(&req("GET", "/app.css")).status, 200);
    }

    #[test]
    fn hostile_text_is_shown_as_plain_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let resp = post(&a, "/check", &sid, &csrf, "");
        assert_eq!(resp.status, 303);
        let mut r = req("GET", "/fixes");
        r.headers.insert("cookie".into(), sid);
        let html = String::from_utf8(a.handle(&r).body).unwrap();
        assert!(
            !html.contains("<script>alert"),
            "script tag must be escaped"
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<b>x</b>"));
        assert!(!html.contains('\u{1b}'));
    }

    #[test]
    fn apply_refuses_unknown_module_through_the_backend() {
        let a = app();
        let (sid, csrf) = login(&a);
        let resp = post(&a, "/fix/apply", &sid, &csrf, "module=x&hash=y");
        let html = String::from_utf8(resp.body).unwrap();
        assert!(html.contains("Not applied"));
    }

    fn get_page(a: &App, sid: &str, path: &str) -> (u16, String) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut r = req("GET", path);
        r.query = query.into();
        r.headers.insert("cookie".into(), sid.into());
        let resp = a.handle(&r);
        (resp.status, String::from_utf8(resp.body).unwrap())
    }

    #[test]
    fn fleet_page_reads_the_folder_and_escapes_names() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/fleet");
        assert_eq!(status, 200);
        assert!(
            html.contains("never connects to one") && html.contains("/fleet/run"),
            "{html}"
        );
        let out = String::from_utf8(post(&a, "/fleet/run", &sid, &csrf, "").body).unwrap();
        assert!(out.contains("Many servers") && out.contains("40"), "{out}");
        assert!(
            !out.contains("<script>"),
            "server names must be escaped: {out}"
        );
    }

    #[test]
    fn the_update_buttons_show_the_answer_and_a_failed_install_says_nothing_changed() {
        let a = app();
        let (sid, csrf) = login(&a);
        let check =
            String::from_utf8(post(&a, "/updates/guard/check", &sid, &csrf, "").body).unwrap();
        assert!(
            check.contains("Guard 9.9.9 is available") && !check.contains("<b>x</b>"),
            "{check}"
        );
        let install =
            String::from_utf8(post(&a, "/updates/guard/install", &sid, &csrf, "").body).unwrap();
        assert!(
            install.contains("Not updated") && install.contains("nothing was changed"),
            "{install}"
        );
        let back =
            String::from_utf8(post(&a, "/updates/guard/rollback", &sid, &csrf, "").body).unwrap();
        assert!(back.contains("Guard rolled back"), "{back}");
        let no_csrf = post(&a, "/updates/guard/install", &sid, "wrong", "");
        assert_ne!(no_csrf.status, 200);
    }

    #[test]
    fn the_containers_page_shows_issues_with_evidence_and_image_results() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/containers");
        assert_eq!(status, 200);
        assert!(
            html.contains("2 container(s), 1 with something to look at")
                && html.contains("/var/run/docker.sock -&gt; /sock"),
            "{html}"
        );
        assert!(
            html.contains("web&lt;b&gt;") && !html.contains("web<b>"),
            "{html}"
        );
        assert!(
            html.contains("1 critical, 2 high, 3 medium, 4 low")
                && html.contains("Only Debian and Ubuntu"),
            "{html}"
        );
        for p in ["/containers/check", "/containers/scan"] {
            assert_eq!(post(&a, p, &sid, &csrf, "").status, 200, "{p}");
            assert_eq!(post(&a, p, &sid, "wrong", "").status, 403, "{p}");
        }
    }

    #[test]
    fn the_domain_page_says_it_goes_online_and_checks_input_before_the_helper() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/domain");
        assert_eq!(status, 200);
        assert!(
            html.contains("sends something off the server") && html.contains("cloudflare-dns.com"),
            "{html}"
        );
        let ok = post(
            &a,
            "/domain/check",
            &sid,
            &csrf,
            "domain=example.com&selectors=google%2C+k1",
        );
        assert_eq!(ok.status, 200);
        let body = String::from_utf8_lossy(&ok.body).into_owned();
        assert!(
            body.contains("No SPF record")
                && body.contains("&lt;b&gt;x&lt;/b&gt;")
                && !body.contains("<b>x</b>"),
            "{body}"
        );
        assert!(body.contains("example.com|google,k1"), "{body}");
        for bad in [
            "domain=localhost",
            "domain=a.com%2F..%2Fx",
            "domain=example.com&selectors=a%20b",
            "domain=",
        ] {
            assert_eq!(
                post(&a, "/domain/check", &sid, &csrf, bad).status,
                400,
                "{bad}"
            );
        }
        assert_eq!(
            post(&a, "/domain/check", &sid, "wrong", "domain=example.com").status,
            403
        );
    }

    #[test]
    fn known_flaws_list_pages_filters_and_puts_fixable_first() {
        use crate::cves::{Flaw, Report};
        let fl = |i: usize, patch: &str, rating: &str, score: f32, pkg: &str, reboot: bool| Flaw {
            cve: format!("CVE-2024-{i:04}"),
            package: pkg.into(),
            installed: "1".into(),
            score: Some(score),
            rating: rating.into(),
            fixed: (patch != "none").then(|| "2".to_owned()),
            patch: patch.into(),
            reboot,
            upgrade: vec![],
        };
        let mut flaws = vec![fl(1, "none", "critical", 9.8, "glibc", false)];
        for i in 0..120 {
            flaws.push(fl(10 + i, "update", "high", 7.0, "openssl", false));
        }
        flaws.push(fl(500, "update", "critical", 9.0, "linux", true));
        let r = Report {
            flaws,
            checked: 3,
            ..Report::default()
        };
        let rows = pages::cve_rows(&r, &pages::CveView::default());
        assert_eq!(rows.len(), 122);
        assert_eq!(rows[0].package, "linux", "fixable first, worst first");
        assert_eq!(rows.last().unwrap().patch, "none");
        let v = pages::CveView {
            fix: "update".into(),
            q: "OPENSSL".into(),
            ..Default::default()
        };
        assert_eq!(pages::cve_rows(&r, &v).len(), 120);
        let v = pages::CveView {
            sev: "critical".into(),
            ..Default::default()
        };
        assert_eq!(pages::cve_rows(&r, &v).len(), 2);
        let shell = Shell::default();
        let html = pages::cves_page_view(
            Some(&r),
            &[],
            &pages::CveView {
                page: 3,
                ..Default::default()
            },
            "c",
            &shell,
        );
        assert!(
            html.contains("Page 3 of 3") && html.contains("Previous") && !html.contains("Next"),
            "{html}"
        );
        assert!(
            html.contains("CVE-2024-0119") && !html.contains("CVE-2024-0010<"),
            "last page holds the tail"
        );
        let first = pages::cves_page_view(Some(&r), &[], &pages::CveView::default(), "c", &shell);
        assert!(
            first.contains("a reboot is needed for this one")
                && first.contains("Sends the names and versions"),
            "{first}"
        );
        assert!(
            first.contains("Only the lookup button on this page sends anything off it"),
            "{first}"
        );
    }

    #[test]
    fn the_profiles_page_lists_failures_with_a_plan_and_never_claims_cis() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/compliance");
        assert_eq!(status, 200);
        assert!(
            html.contains("Development server") && html.contains("not the CIS Benchmark"),
            "{html}"
        );
        let r = post(&a, "/compliance/run", &sid, &csrf, "profile=web");
        let body = String::from_utf8(r.body).unwrap();
        assert!(
            body.contains("Remediation plan")
                && body.contains("guard plan --module ssh.server")
                && body.contains("1 pass, 1 fail, 1 not checked"),
            "{body}"
        );
        assert!(
            body.contains("Root login &lt;b&gt;disabled") && !body.contains("<b>disabled"),
            "{body}"
        );
        assert_eq!(
            post(&a, "/compliance/run", &sid, &csrf, "profile=../x").status,
            400
        );
        assert_eq!(
            post(&a, "/compliance/run", &sid, "wrong", "profile=web").status,
            403
        );
    }

    #[test]
    fn the_activity_page_shows_each_detection_with_its_evidence_as_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/activity");
        assert_eq!(status, 200);
        assert!(
            html.contains("1 unusual thing(s)")
                && html.contains("socket:[1]")
                && html.contains("href=\"/activity\""),
            "{html}"
        );
        assert!(
            html.contains("pid 20 &lt;script&gt;") && !html.contains("pid 20 <script>"),
            "{html}"
        );
        assert_eq!(post(&a, "/activity/scan", &sid, &csrf, "").status, 200);
        assert_eq!(post(&a, "/activity/scan", &sid, "wrong", "").status, 403);
    }

    #[test]
    fn the_reports_page_shows_a_report_as_text_and_refuses_other_kinds() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/reports");
        assert_eq!(status, 200);
        assert!(
            html.contains("Show the daily report") && html.contains("Send the weekly report now"),
            "{html}"
        );
        let r = post(&a, "/reports/preview", &sid, &csrf, "kind=daily");
        let body = String::from_utf8(r.body).unwrap();
        assert!(
            body.contains("up since yesterday") && body.contains("&lt;i&gt;x&lt;/i&gt;"),
            "{body}"
        );
        assert_eq!(
            post(&a, "/reports/send", &sid, &csrf, "kind=weekly").status,
            200
        );
        assert_eq!(
            post(&a, "/reports/send", &sid, &csrf, "kind=../x").status,
            400
        );
        assert_eq!(
            post(&a, "/reports/send", &sid, "wrong", "kind=daily").status,
            403
        );
    }

    #[test]
    fn the_incident_page_saves_evidence_and_downloads_a_report_as_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/incident");
        assert_eq!(status, 200);
        assert!(
            html.contains("2026-12-22-10-00-00") && html.contains("Save evidence now"),
            "{html}"
        );
        assert_eq!(post(&a, "/incident/save", &sid, &csrf, "").status, 200);
        assert_eq!(post(&a, "/incident/save", &sid, "wrong", "").status, 403);
        let (_, view) = get_page(&a, &sid, "/incident/view?id=2026-12-22-10-00-00");
        assert!(
            view.contains("&lt;script&gt;") && !view.contains("<script>x"),
            "{view}"
        );
        let (bad, _) = get_page(&a, &sid, "/incident/report?id=..%2Fetc");
        assert_eq!(bad, 400);
    }

    #[test]
    fn the_file_watch_page_shows_changes_as_plain_text_with_before_and_after() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/fim");
        assert_eq!(status, 200);
        assert!(
            html.contains("Watching 120 files") && html.contains("href=\"/fim\""),
            "{html}"
        );
        assert!(
            html.contains("2 changes since the normal state")
                && html.contains("PermitRootLogin yes"),
            "{html}"
        );
        assert!(
            html.contains("&lt;b&gt;x&lt;/b&gt;.php") && !html.contains("<b>x</b>"),
            "{html}"
        );
        for path in ["/fim/check", "/fim/accept", "/fim/stop"] {
            assert_eq!(post(&a, path, &sid, &csrf, "").status, 200, "{path}");
            assert_eq!(post(&a, path, &sid, "wrong", "").status, 403, "{path}");
        }
        assert_eq!(
            post(&a, "/fim/start", &sid, &csrf, "set=system&set=ssh").status,
            200
        );
    }

    #[test]
    fn the_known_flaws_page_scans_on_request_and_shows_plain_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/cves");
        assert_eq!(status, 200);
        assert!(
            html.contains("/cves/scan") && html.contains("href=\"/cves\""),
            "{html}"
        );
        assert!(html.contains("No result yet"), "{html}");
        let r = String::from_utf8(post(&a, "/cves/scan", &sid, &csrf, "").body).unwrap();
        assert!(
            r.contains("2 known flaws in 300 packages")
                && r.contains("CVE-2024-0001")
                && r.contains("Fixed in 3.0.10-1"),
            "{r}"
        );
        assert!(
            r.contains("No fix has been published yet") && !r.contains("<b>x</b>"),
            "{r}"
        );
        assert_eq!(post(&a, "/cves/scan", &sid, "wrong", "").status, 403);
        assert!(
            r.contains("/cves/update/plan") && r.contains("/cves/update/undo"),
            "{r}"
        );
        let p = String::from_utf8(post(&a, "/cves/update/plan", &sid, &csrf, "").body).unwrap();
        assert!(
            p.contains("libssl3 1 -&gt; 2")
                && p.contains("/cves/update/apply")
                && p.contains("name=\"hash\""),
            "{p}"
        );
        let done = String::from_utf8(post(&a, "/cves/update/apply", &sid, &csrf, "hash=abc").body)
            .unwrap();
        assert!(done.contains("Updated 1 packages"), "{done}");
        assert_eq!(
            post(&a, "/cves/update/apply", &sid, "wrong", "hash=abc").status,
            403
        );
        let u = String::from_utf8(post(&a, "/cves/update/undo", &sid, &csrf, "").body).unwrap();
        assert!(u.contains("Put back 1 packages"), "{u}");
    }

    #[test]
    fn the_website_check_lists_this_servers_sites_and_shows_results_as_plain_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/sitecheck");
        assert_eq!(status, 200);
        assert!(html.contains("shop.example.com") && html.contains("/sitecheck/run"));
        assert!(html.contains("href=\"/sitecheck\""), "no sidebar button");
        let ok = String::from_utf8(
            post(&a, "/sitecheck/run", &sid, &csrf, "site=shop.example.com").body,
        )
        .unwrap();
        assert!(
            ok.contains("1 thing(s) to look at") && ok.contains("HSTS is set"),
            "{ok}"
        );
        assert!(!ok.contains("<b>x</b>") && !ok.contains('\u{1b}'), "{ok}");
        let other =
            String::from_utf8(post(&a, "/sitecheck/run", &sid, &csrf, "site=google.com").body)
                .unwrap();
        assert!(
            other.contains("only checks websites hosted on this server"),
            "{other}"
        );
        assert_ne!(
            post(&a, "/sitecheck/run", &sid, "wrong", "site=shop.example.com").status,
            200
        );
    }

    #[test]
    fn the_leaked_key_scan_page_offers_fixed_folders_and_shows_no_key() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/leakscan");
        assert_eq!(status, 200);
        assert!(
            html.contains("/var/www")
                && html.contains("AGPL-3.0")
                && html.contains("name=\"verify\""),
            "{html}"
        );
        let ok = String::from_utf8(
            post(&a, "/leakscan/run", &sid, &csrf, "dir=%2Fvar%2Fwww&git=1").body,
        )
        .unwrap();
        assert!(
            ok.contains("1 possible key(s) found")
                && ok.contains("/var/www/.env")
                && ok.contains("line 3"),
            "{ok}"
        );
        assert!(
            !ok.contains("<b>x</b>") && ok.contains("/secrets/plan"),
            "{ok}"
        );
        let bad =
            String::from_utf8(post(&a, "/leakscan/run", &sid, &csrf, "dir=%2Fetc").body).unwrap();
        assert!(bad.contains("only scans the folders it offers"), "{bad}");
        assert_ne!(
            post(&a, "/leakscan/run", &sid, "wrong", "dir=%2Fvar%2Fwww").status,
            200
        );
    }

    #[test]
    fn the_private_ssh_page_has_two_steps_and_passes_exactly_what_was_asked() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/private");
        assert_eq!(status, 200);
        assert!(
            html.contains("Step 1")
                && html.contains("Step 2")
                && html.contains("only works if you are logged in"),
            "{html}"
        );
        assert!(
            html.contains("value=\"443/tcp\" checked") && html.contains("value=\"51820/udp\">"),
            "{html}"
        );
        let key = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg%3D";
        let p1 = String::from_utf8(
            post(
                &a,
                "/private/plan",
                &sid,
                &csrf,
                &format!("kind=wg&name=laptop&key={key}&host=2"),
            )
            .body,
        )
        .unwrap();
        assert!(
            p1.contains("PLAN wg laptop xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= 2")
                && p1.contains("Apply this step"),
            "{p1}"
        );
        assert!(!p1.contains("Rescue sheet"), "step 1 closes nothing");
        let p2 = String::from_utf8(
            post(
                &a,
                "/private/plan",
                &sid,
                &csrf,
                "kind=via&iface=wg0&allow=80%2Ftcp&allow=443%2Ftcp",
            )
            .body,
        )
        .unwrap();
        assert!(
            p2.contains("PLAN via wg0 --allow 80/tcp --allow 443/tcp")
                && p2.contains("Rescue sheet")
                && p2.contains("through the private network"),
            "{p2}"
        );
        let done = String::from_utf8(
            post(&a, "/private/apply", &sid, &csrf, "args=via+wg0&hash=abc").body,
        )
        .unwrap();
        assert!(done.contains("waiting for you"), "{done}");
        let cfg = String::from_utf8(post(&a, "/private/config", &sid, &csrf, "name=laptop").body)
            .unwrap();
        assert!(cfg.contains("stays on the device"), "{cfg}");
        assert_ne!(
            post(&a, "/private/plan", &sid, "wrong", "kind=ts").status,
            200
        );
    }

    #[test]
    fn hwkeys_page_tells_hardware_keys_from_files_and_stores_nothing() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/hwkeys");
        assert_eq!(status, 200);
        assert!(html.contains("/hwkeys/check") && html.contains("ed25519-sk"));
        let hw = String::from_utf8(
            post(
                &a,
                "/hwkeys/check",
                &sid,
                &csrf,
                "key=sk-ssh-ed25519%40openssh.com+AAAA+me",
            )
            .body,
        )
        .unwrap();
        assert!(hw.contains("Yes: this is a hardware-backed key"), "{hw}");
        let file = String::from_utf8(
            post(&a, "/hwkeys/check", &sid, &csrf, "key=ssh-ed25519+AAAA+me").body,
        )
        .unwrap();
        assert!(file.contains("No: this is an ordinary key file"), "{file}");
        let bad = String::from_utf8(
            post(
                &a,
                "/hwkeys/check",
                &sid,
                &csrf,
                "key=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            )
            .body,
        )
        .unwrap();
        assert!(
            bad.contains("does not look like") && !bad.contains("<script>alert"),
            "{bad}"
        );
        let multi =
            String::from_utf8(post(&a, "/hwkeys/check", &sid, &csrf, "key=a%0Ab").body).unwrap();
        assert!(multi.contains("not one public key line"), "{multi}");
    }

    #[test]
    fn rebuild_page_exports_and_plans_but_runs_nothing() {
        let a = app();
        let (sid, csrf) = login(&a);
        let (status, html) = get_page(&a, &sid, "/rebuild");
        assert_eq!(status, 200);
        assert!(
            html.contains("/rebuild/export")
                && html.contains("/rebuild/plan")
                && html.contains("runs nothing"),
            "{html}"
        );
        let export = String::from_utf8(post(&a, "/rebuild/export", &sid, &csrf, "").body).unwrap();
        assert!(
            export.contains("purpose = &quot;web&quot;") || export.contains("purpose = \"web\""),
            "{export}"
        );
        let plan = String::from_utf8(
            post(
                &a,
                "/rebuild/plan",
                &sid,
                &csrf,
                "file=purpose+%3D+%22web%22%0Amodules+%3D+%5B%22ssh.server%22%5D%0A",
            )
            .body,
        )
        .unwrap();
        assert!(plan.contains("ssh.server"), "{plan}");
        assert!(plan.contains("Steps for a new server"));
    }

    #[test]
    fn rebuild_plan_refuses_odd_files_and_escapes_text() {
        let a = app();
        let (sid, csrf) = login(&a);
        let bad = String::from_utf8(
            post(
                &a,
                "/rebuild/plan",
                &sid,
                &csrf,
                "file=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            )
            .body,
        )
        .unwrap();
        assert!(bad.contains("That file cannot be used"));
        assert!(!bad.contains("<script>alert"), "{bad}");
        let unknown = String::from_utf8(
            post(
                &a,
                "/rebuild/plan",
                &sid,
                &csrf,
                "file=modules+%3D+%5B%22rm+-rf%22%5D",
            )
            .body,
        )
        .unwrap();
        assert!(unknown.contains("cannot be used"), "{unknown}");
    }

    #[test]
    fn ui_never_offers_confirm() {
        let a = app();
        let (sid, csrf) = login(&a);
        assert_eq!(post(&a, "/confirm", &sid, &csrf, "").status, 404);
    }
}
