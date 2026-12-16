//! Unit tests with FakeFs / FakeRunner. Linux-only (same as vps-ready).

#![cfg(unix)]

use std::path::Path;

use guard::check::{CheckOptions, run_check};
use guard::finding::Status;
use guard::kev::KevOptions;
use guard::report::{ReportFormat, html_escape, render_report};
use guard::sanitize::clean;
use guard::score::score_of;
use guard::secrets::secret_name_for_test;
use vps_ready::facts::Env;
use vps_ready::sys::fake::{FakeFs, FakeRunner};
use vps_ready::sys::{FileOwner, Output};

fn minimal_os_release() -> &'static str {
    r#"PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
"#
}

fn base_fs() -> FakeFs {
    FakeFs::new()
        .with_file("/etc/os-release", minimal_os_release())
        .with_file("/proc/1/comm", "systemd\n")
        .with_file(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        )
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
        assert_eq!(fa.severity, fb.severity);
        assert_eq!(fa.label, fb.label);
    }
    assert_eq!(score_of(&a.findings), a.score);
}

#[test]
fn kev_skipped_without_source() {
    let fs = base_fs();
    let runner = quiet_runner();
    let report = run_check(
        &fs,
        &runner,
        &Env::default(),
        &CheckOptions::default(),
    )
    .expect("check");
    let kev = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-KEV-001")
        .expect("kev finding");
    assert_eq!(kev.status, Status::Skip);
}

#[test]
fn kev_file_parses_and_marks_untrusted_detail() {
    let kev_json = r#"{
      "vulnerabilities": [
        {
          "cveID": "CVE-2024-TEST",
          "vendorProject": "Linux",
          "product": "Kernel"
        }
      ]
    }"#;
    let fs = base_fs()
        .with_file("/tmp/kev.json", kev_json)
        .with_file("/proc/sys/kernel/osrelease", "6.1.0\n");
    let runner = quiet_runner().on(
        "dpkg-query",
        ["-W", "-f=${Package}\n"],
        Output::success(b"linux-image-6.1.0\nbash\n".to_vec()),
    );
    let options = CheckOptions {
        kev: KevOptions {
            kev_file: Some("/tmp/kev.json".into()),
            fetch_kev: false,
        },
        breakin: false,
    };
    let report = run_check(&fs, &runner, &Env::default(), &options).expect("check");
    let kev = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-KEV-001")
        .expect("kev");
    assert!(matches!(kev.status, Status::Pass | Status::Fail));
    if let Some(detail) = &kev.detail {
        assert!(detail.untrusted);
    }
}

#[test]
fn unreadable_passwd_still_completes() {
    let fs = FakeFs::new()
        .with_file("/etc/os-release", minimal_os_release())
        .with_file("/proc/1/comm", "systemd\n");
    // No /etc/passwd
    let report = run_check(&fs, &quiet_runner(), &Env::default(), &CheckOptions::default())
        .expect("check");
    assert!(!report.findings.is_empty());
}

#[test]
fn world_readable_env_is_flagged() {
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
    // Default with_file mode is 0644 (world-readable).
    let report = run_check(
        &fs,
        &quiet_runner(),
        &Env::default(),
        &CheckOptions {
            kev: KevOptions::default(),
            breakin: false,
        },
    )
    .expect("check");
    let secret = report
        .findings
        .iter()
        .find(|f| f.id == "EXP-SECRET-001")
        .expect("secret finding");
    assert_eq!(secret.status, Status::Fail);
    let text = serde_json::to_string(secret).expect("json");
    assert!(!text.contains("do-not-print"));
    assert!(!text.contains("SECRET="));
}

#[test]
fn hostile_filename_is_cleaned_in_json() {
    let dirty = "/var/www/.env\u{0000}; DROP TABLE";
    assert!(secret_name_for_test(&Path::new("/var/www/.env").to_path_buf()));
    let cleaned = clean(dirty);
    assert!(!cleaned.contains('\0'));
    let fs = base_fs()
        .with_dir(
            "/var/www",
            FileOwner {
                mode: 0o755,
                uid: 0,
                gid: 0,
            },
        )
        .with_file("/var/www/.env", "x\n");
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
    let json = serde_json::to_string_pretty(&report).expect("json");
    assert!(!json.contains('\0'));
    // Detail values are marked untrusted when present.
    if json.contains("\"detail\"") {
        assert!(json.contains("\"untrusted\": true") || json.contains("\"untrusted\":true"));
    }
}

#[test]
fn html_report_escapes_content() {
    let fs = base_fs();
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
    let html = render_report(&report, ReportFormat::Html, None).expect("html");
    assert!(html.contains("&lt;") || !html.contains("<script"));
    assert_eq!(html_escape("<img onerror=1>"), "&lt;img onerror=1&gt;");
}

#[test]
fn open_db_listener_fails_exposure() {
    let ss = "tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:((\"postgres\",pid=1,fd=1))\n";
    // First matching FakeRunner rule wins — do not prepend an empty `ss` rule.
    let runner = FakeRunner::new()
        .on("ss", ["-tulnpH"], Output::success(ss.as_bytes().to_vec()))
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
    assert_eq!(db.status, Status::Fail, "detail={:?}", db.detail);
}
