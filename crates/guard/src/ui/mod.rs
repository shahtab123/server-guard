//! `guard ui`: a small local web page, split into a root helper and an
//! unprivileged web process (PLAN 12b).

pub mod helper;
pub mod http;
pub mod pages;
pub mod settings;
pub mod sysinfo;
pub mod web;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::{Context, bail};

const SOCKET: &str = "/run/guard-ui.sock";
const NOBODY: u32 = 65534;

/// `sudo guard ui` — runs the root helper and starts the web process as `nobody`.
pub fn run_ui(port: u16) -> anyhow::Result<u8> {
    if !crate::root::running_as_root() {
        bail!("guard ui must be started with sudo, from an SSH login");
    }
    let exe = std::env::current_exe().context("finding the guard binary")?;
    let token = web::random_hex(24);
    let code = web::random_hex(12);
    let socket = PathBuf::from(SOCKET);

    let helper_exe = exe.clone();
    let helper_socket = socket.clone();
    let helper_token = token.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = helper::serve(helper_exe, &helper_socket, helper_token, NOBODY);
        let _ = tx.send(r);
    });
    // Wait for the socket to exist before the web process starts.
    for _ in 0..50 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if let Ok(Err(e)) = rx.try_recv() {
        bail!("helper could not start: {e}");
    }

    let mut child = Command::new("setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--bounding-set=-all",
        ])
        .arg(&exe)
        .arg("ui-web")
        .arg("--port")
        .arg(port.to_string())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GUARD_UI_TOKEN", &token)
        .env("GUARD_UI_CODE", &code)
        .env("GUARD_UI_SOCKET", &socket)
        .stdin(Stdio::null())
        .spawn()
        .context("starting the web process with setpriv (util-linux)")?;

    print_instructions(port, &code);
    let status = child.wait()?;
    let _ = std::fs::remove_file(&socket);
    Ok(u8::from(!status.success()))
}

fn print_instructions(port: u16, code: &str) {
    let user = std::env::var("SUDO_USER").unwrap_or_else(|_| "you".into());
    let server = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|s| s.split_whitespace().nth(2).map(str::to_owned))
        .unwrap_or_else(|| "your-server".into());
    println!(
        "Guard UI is running on this server at 127.0.0.1:{port} (not reachable from the internet)."
    );
    println!();
    println!("1. On your own computer, open a tunnel:");
    println!("   ssh -N -L {port}:127.0.0.1:{port} {user}@{server}");
    println!("2. Open this link once (it works one time only):");
    println!("   http://127.0.0.1:{port}/enter?code={code}");
    println!();
    println!(
        "To keep a change that touches SSH or the firewall, use a NEW SSH window and run: sudo guard confirm"
    );
    println!("Press Ctrl-C here to stop.");
}

/// Hidden `guard ui-web` — the unprivileged web process.
pub fn run_web(port: u16) -> anyhow::Result<u8> {
    let token = std::env::var("GUARD_UI_TOKEN").context("missing token")?;
    let code = std::env::var("GUARD_UI_CODE").context("missing code")?;
    let socket = std::env::var("GUARD_UI_SOCKET").context("missing socket")?;
    let backend = helper::SocketBackend {
        path: PathBuf::from(socket),
        token,
    };
    let app = Arc::new(web::App::new(Box::new(backend), port, code));
    let listener = TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("port {port} is busy; try --port"))?;
    web::serve(app, listener);
    Ok(1)
}
