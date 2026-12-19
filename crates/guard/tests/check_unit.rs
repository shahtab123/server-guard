//! Unit tests with FakeFs / FakeRunner. Linux-only (same as vps-ready).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use guard::breakin::ListStatus;
use guard::check::{CheckOptions, run_check};
use guard::doctor::is_supported_release;
use guard::finding::Status;
use guard::kev::KevOptions;
use guard::report::{ReportFormat, html_escape, render_report};
use guard::sanitize::{clean, format_item_list};
use guard::score::score_of;
use guard::secrets::{overexposed_for_test, secret_name_for_test};
use vps_ready::facts::Env;
use vps_ready::sys::fake::{FakeFs, FakeRunner};
use vps_ready::sys::{FileOwner, Fs, Output};

fn minimal_os_release() -> &'static str {
    r#"PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
"#
}

fn base_fs() -> FakeFs {
    let fs = FakeFs::new()
        .with_file("/etc/os-release", minimal_os_release())
        .with_file("/proc/1/comm", "systemd\n")
        .with_file(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        );
    // Stock /etc/shadow: 640 root:shadow — must not fail EXP-SECRET-001.
    fs.write_atomic(
        Path::new("/etc/shadow"),
        b"root:*:1:0:99999:7:::\n",
        FileOwner {
            mode: 0o640,
            uid: 0,
            gid: 42,
        },
    )
    .expect("shadow");
    fs
}

fn quiet_runner() -> FakeRunner {
    FakeRunner::new()
        .on("ss", ["-tulnpH"], Output::success(b"".to_vec()))
        .on(
            "systemd-detect-virt",
            ["--quiet", "--container"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "systemd-detect-virt",
            ["--quiet", "--vm"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "systemctl",
            [
                "list-units",
                "--type=service",
                "--state=running",
                "--no-legend",
                "--no-pager",
            ],
            Output::success(b"ssh.service loaded active running OpenBSD Secure Shell server\n"),
        )
}

#[test]
fn stock_shadow_does_not_fail_secrets() {
    assert!(!overexposed_for_test(
        Path::new("/etc/shadow"),
        0o640,
        0,
        42
    ));
    let report = run_check(
        &base_fs(),
        &quiet_runner(),
        &Env::default(),
        &CheckOptions {
            breakin: false,
            ..CheckOptions::default()
        },
    )
    .expect("check");
    let secret = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-SECRET-001")
        .expect("secret");
    assert_eq!(secret.status, Status::Pass, "{:?}", secret.explanation);
}

#[test]
fn world_readable_env_fails_secrets() {
    let fs = base_fs()
        .with_dir(
            "/var/www",
            FileOwner {
                mode: 0o755,
                uid: 0,
                gid: 0,
            },
        )
        .with_file("/var/www/.env", "SECRET=do-not-print\n");
    let report = run_check(
        &fs,
        &quiet_runner(),
        &Env::default(),
        &CheckOptions {
            breakin: false,
            ..CheckOptions::default()
        },
    )
    .expect("check");
    let secret = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-SECRET-001")
        .expect("secret");
    assert_eq!(secret.status, Status::Fail);
    assert!(secret.explanation.contains("/var/www/.env"));
    assert!(
        !serde_json::to_string(secret)
            .unwrap()
            .contains("do-not-print")
    );
}

#[test]
fn public_cert_names_are_not_secrets() {
    assert!(!secret_name_for_test(Path::new(
        "/etc/ssl/certs/fullchain.pem"
    )));
    assert!(!secret_name_for_test(Path::new("/etc/ssl/certs/site.crt")));
}

#[test]
fn breakin_is_not_in_findings_or_score() {
    let report = run_check(
        &base_fs(),
        &quiet_runner(),
        &Env::default(),
        &CheckOptions::default(),
    )
    .expect("check");
    assert!(
        report.findings.iter().all(|f| !f.id.starts_with("BRK-")),
        "BRK findings still present"
    );
    assert!(report.breakin.is_some());
    let brk = report.breakin.as_ref().unwrap();
    assert_eq!(brk.users.status, ListStatus::Ok);
    // Score must not be dominated by break-in "pass" weight.
    assert!(
        report.score.passed_weight != 10 || report.findings.len() < 3,
        "unexpected tiny passed_weight from break-in only: {:?}",
        report.score
    );
    assert_eq!(score_of(&report.findings), report.score);
}

#[test]
fn breakin_could_not_list_when_passwd_missing() {
    let fs = FakeFs::new()
        .with_file("/etc/os-release", minimal_os_release())
        .with_file("/proc/1/comm", "systemd\n");
    let report = run_check(
        &fs,
        &quiet_runner(),
        &Env::default(),
        &CheckOptions::default(),
    )
    .expect("check");
    let users = &report.breakin.as_ref().unwrap().users;
    assert_eq!(users.status, ListStatus::CouldNotList);
    assert!(
        users
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("could not list")
    );
}

#[test]
fn explanations_are_not_truncated_to_120() {
    let long_why_paths: Vec<String> = (0..5)
        .map(|i| format!("/var/www/very-long-site-name-{i}/application/.env"))
        .collect();
    let listed = format_item_list(&long_why_paths);
    let preface = "These paths look like secrets or .env files and are readable beyond a safe default (contents were not printed):";
    let full = format!("{preface}\n{listed}");
    assert!(full.len() > 120);
    assert!(full.starts_with(preface));
    assert!(full.contains("/var/www/very-long-site-name-0/application/.env"));
}

#[test]
fn kev_without_security_map_is_unknown_not_fail() {
    let kev = r#"{"vulnerabilities":[{"cveID":"CVE-2024-TEST","vendorProject":"Linux","product":"Kernel"}]}"#;
    let fs = base_fs().with_file("/tmp/kev.json", kev);
    let runner = quiet_runner().on(
        "dpkg-query",
        ["-W", "-f=${Package}\t${Version}\n"],
        Output::success(b"linux-image-amd64\t6.1.0-1\n".to_vec()),
    );
    let report = run_check(
        &fs,
        &runner,
        &Env::default(),
        &CheckOptions {
            kev: KevOptions {
                kev_file: Some("/tmp/kev.json".into()),
                ..KevOptions::default()
            },
            breakin: false,
        },
    )
    .expect("check");
    let kev_f = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-KEV-001")
        .expect("kev");
    assert_eq!(kev_f.status, Status::Unknown, "{}", kev_f.explanation);
}

#[test]
fn kev_patched_package_passes() {
    let kev = r#"{"vulnerabilities":[{"cveID":"CVE-2024-TEST"}]}"#;
    let sec = r#"{"fixed":[{"cve":"CVE-2024-TEST","package":"openssl","version":"3.0.11-1"}]}"#;
    let fs = base_fs()
        .with_file("/tmp/kev.json", kev)
        .with_file("/tmp/sec.json", sec);
    let runner = quiet_runner()
        .on(
            "dpkg-query",
            ["-W", "-f=${Package}\t${Version}\n"],
            Output::success(b"openssl\t3.0.15-1\n".to_vec()),
        )
        .on(
            "dpkg",
            ["--compare-versions", "3.0.15-1", "lt", "3.0.11-1"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "dpkg",
            ["--compare-versions", "3.0.15-1", "eq", "3.0.11-1"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "dpkg",
            ["--compare-versions", "3.0.15-1", "ge", "3.0.11-1"],
            Output::success(b"".to_vec()),
        );
    let report = run_check(
        &fs,
        &runner,
        &Env::default(),
        &CheckOptions {
            kev: KevOptions {
                kev_file: Some("/tmp/kev.json".into()),
                security_file: Some("/tmp/sec.json".into()),
                ..KevOptions::default()
            },
            breakin: false,
        },
    )
    .expect("check");
    let kev_f = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-KEV-001")
        .expect("kev");
    assert_eq!(kev_f.status, Status::Pass, "{}", kev_f.explanation);
}

#[test]
fn doctor_rejects_ubuntu_26() {
    assert!(!is_supported_release("ubuntu", Some("26.04")));
    assert!(is_supported_release("ubuntu", Some("24.04")));
}

#[test]
fn check_is_deterministic() {
    let fs = base_fs();
    let runner = quiet_runner();
    let options = CheckOptions {
        kev: KevOptions::default(),
        breakin: true,
    };
    let a = run_check(&fs, &runner, &Env::default(), &options).expect("check a");
    let b = run_check(&fs, &runner, &Env::default(), &options).expect("check b");
    assert_eq!(a.score, b.score);
    assert_eq!(a.findings.len(), b.findings.len());
    for (fa, fb) in a.findings.iter().zip(b.findings.iter()) {
        assert_eq!(fa.id, fb.id);
        assert_eq!(fa.status, fb.status);
    }
}

#[test]
fn html_report_escapes_content() {
    let report = run_check(
        &base_fs(),
        &quiet_runner(),
        &Env::default(),
        &CheckOptions {
            breakin: false,
            ..CheckOptions::default()
        },
    )
    .expect("check");
    let html = render_report(&report, ReportFormat::Html, None).expect("html");
    assert_eq!(html_escape("<img onerror=1>"), "&lt;img onerror=1&gt;");
    assert!(html.contains("Guard report"));
}

#[test]
fn clean_still_shortens_untrusted_items() {
    let long = "a".repeat(500);
    assert!(clean(&long).chars().count() <= 120);
}

#[test]
fn firewalled_redis_is_not_reported_open() {
    let nft = include_str!("../../vps-ready/testdata/nft/vps-ready-table.json");
    let ss = "tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=9,fd=1))\n\
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=8,fd=3))\n";
    let runner = FakeRunner::new()
        .on("ss", ["-tulnpH"], Output::success(ss.as_bytes().to_vec()))
        .on(
            "nft",
            ["-j", "list", "ruleset"],
            Output::success(nft.as_bytes().to_vec()),
        )
        .on(
            "systemd-detect-virt",
            ["--quiet", "--container"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "systemd-detect-virt",
            ["--quiet", "--vm"],
            Output {
                status: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
        .on(
            "ip",
            ["-j", "addr"],
            Output::success(
                include_bytes!("../../vps-ready/testdata/network/ip-addr.json").to_vec(),
            ),
        )
        .on(
            "ip",
            ["-j", "route", "show", "table", "all"],
            Output::success(
                include_bytes!("../../vps-ready/testdata/network/ip-route.json").to_vec(),
            ),
        );
    let report = run_check(
        &base_fs(),
        &runner,
        &Env::default(),
        &CheckOptions {
            breakin: false,
            ..CheckOptions::default()
        },
    )
    .expect("check");
    let db = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-DB-001")
        .expect("db");
    assert_eq!(
        db.status,
        Status::Pass,
        "firewall-blocked redis must not fail: {}",
        db.explanation
    );
}
