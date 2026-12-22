# Guard web page (`guard ui`)

Our own small Rust page. No JavaScript framework, no CDN, no outside fonts. One tiny script (`app.js`) runs the countdown and the Copy button; everything else works without it.

## How to open it

```
sudo guard ui
```

From an SSH login. It prints two things: an `ssh -N -L 7420:127.0.0.1:7420 user@server` line to run on your own computer, and a link with a one-time code. The page listens on `127.0.0.1` only.

## Two processes (PLAN 12b)

| Process | Runs as | Can do |
|---|---|---|
| Root helper (inside `guard ui`) | root | Only the fixed operations below. Anything else is refused. |
| Web process (`guard ui-web`, hidden) | `nobody`, no groups, no new privileges, no capabilities (started with `setpriv`) | Serves pages and talks to the helper over `/run/guard-ui.sock` (owned by `nobody`, mode 0600, plus a per-run token). |

The helper re-runs the same `guard` binary. There is no second apply engine.

### What the helper will do

Each operation maps to one fixed `guard` command. Arguments are checked first: module names against the Personal profile, add-on names and actions against the catalog, addresses parsed as IPs, numbers as digits only, paths absolute.

| Operation | Runs |
|---|---|
| `check`, `history`, `undo` (last only) | `guard check`, `history`, `undo --last` |
| `plan`, `apply` | `guard plan --module M`; `guard apply --module M` only with the hash of the plan that was shown |
| `addon_plan`, `addon_run`, `addon_status`, `addon_data`, `addon_unblock` | `guard addon ...` (install, update, go back, remove; run only with the shown plan's hash) |
| `settings`, `settings_set`, `alert_test`, `watch_status` | read and write the settings in `/etc/guard`; send a test alert |
| `watch_service` | `guard watch-service install`, `remove`, `status` |
| `updates_status`, `updates_refresh` | `guard updates status`, `refresh` |
| `speed_status`, `speed_set` | `guard speed status`, `set <count> <minutes>` |
| `decoys_status`, `decoys_do` | `guard decoys status`, `plant`, `remove`, `ai-on`, `ai-off` |
| `webshell_list`, `webshell_quarantine`, `webshell_restore` | `guard webshell ...` |
| `drill` | `guard drill` |
| `webfw_status`, `webfw_recent`, `webfw_block`, `webfw_detect`, `trapblock_status`, `trapblock_on`, `trapblock_off`, `addon_accept` (takes a new AIDE snapshot as the baseline), `probe` (a quick check that the helper answers), `outbound_status`, `outbound_on`, `outbound_off`, `auditlog_status`, `auditlog_on`, `auditlog_off`, `perms_plan`, `perms_count`, `perms_apply`, `perms_restore`, `backup_status`, `backup_setup`, `backup_run`, `backup_test`, `backup_schedule_on`, `backup_schedule_off`, `https_list`, `https_add`, `https_remove`, `changes`, `areas`, `codewatch_status`, `codewatch_on`, `codewatch_off`, `codewatch_scan`, `updatecheck_status`, `updatecheck_on`, `updatecheck_off`, `updatecheck_now` | `guard outbound ...`, `guard auditlog ...`, `guard perms ...`, `guard backup ...`, `guard https ...`, `guard changes`, `guard areas`, `guard codewatch ...`, `guard trapblock ...`, `guard webfw ...`, `guard updatecheck ...` |
| `rebuild_export` (writes the file, reads only), `fleet_dir` (reads the report files in `/var/lib/guard/fleet`, never connects anywhere), `keys_list`, `keys_add`, `keys_revoke`, `keys_prune`, `panic_status`, `panic_evidence`, `panic_lock`, `panic_undo` | `guard rebuild export`, `guard fleet dir`, `guard keys ...`, `guard panic ...` |
| `private_status`, `private_plan`, `private_apply`, `private_config` (where the private network stands; plan and apply one of two steps, built only from a checked device name, WireGuard public key, interface `wg0` or `tailscale0` and `<port>/<tcp or udp>` list; show a device's client settings) | `guard private status`, `guard private plan|apply wg|ts|via`, `guard private config <name>` |
| `containers_last`, `containers_check`, `containers_scan` (describe containers with docker inspect and flag root users, privileged mode, the Docker socket and sensitive host folders; the scan copies the package list out of a stopped copy of each image, sends names and versions to osv.dev and is refused in offline mode) | `guard containers last --json`, `guard containers check --json`, `guard containers scan --json` |
| `domain_last`, `domain_check` (opt-in: sends the typed domain and its common subdomain names to cloudflare-dns.com over HTTPS and connects to the domain on port 443; checks SPF, DKIM, DMARC, DNSSEC, CAA, dangling subdomains and certificate expiry; refused in offline mode; the domain and selectors are validated before anything runs) | `guard domain last --json`, `guard domain check <domain> [--selectors a,b] --json` |
| `compliance_run` (check the server against one profile: baseline, web, database, production or development; lists passing, failing and not-checked controls with a fix for each failure; reads only) | `guard compliance list`, `guard compliance run <profile> --json` |
| `anomaly_last`, `anomaly_scan` (read running programs from /proc and connections from ss and list what looks wrong, each with its evidence; stops nothing) | `guard anomaly last --json`, `guard anomaly scan --json` |
| `digest_preview`, `digest_send` (compose the daily or weekly report, or compose and send it to the chosen alert channel and keep the snapshot for the next comparison; refused in offline mode) | `guard digest preview daily|weekly`, `guard digest send daily|weekly` |
| `incident_list`, `incident_save`, `incident_report` (save evidence into /var/lib/guard/evidence, list the saved folders, join one into a plain-text report; saving changes nothing; the lock button saves evidence first) | `guard incident list`, `guard incident save`, `guard incident report <name>` |
| `fim_status`, `fim_last`, `fim_check`, `fim_accept`, `fim_stop`, `fim_start` (remember fingerprints of /etc, SSH, systemd units and web folders; list what changed with a before and after view; accepting only changes Guard's own record) | `guard fim status`, `guard fim last --json`, `guard fim check`, `guard fim accept`, `guard fim stop`, `guard fim start` |
| `cves_update_plan`, `cves_update_apply` (takes the plan hash, re-plans and refuses if the plan changed), `cves_update_undo`, `cves_update_history` (install only the packages that fix a listed flaw, save the old versions first, undo reinstalls them while the repositories still carry them) | `guard cves update plan`, `guard cves update apply`, `guard cves update undo`, `guard cves update history` |
| `cves_last`, `cves_scan` (the last known-flaws result; ask osv.dev about the installed package names and versions, refused in offline mode) | `guard cves last`, `guard cves scan` |
| `sitecheck_list`, `sitecheck_run` (read the site names from this server's own web setup; check one of them over 127.0.0.1, refusing any other name) | `guard sitecheck list`, `guard sitecheck run <site>` |
| `leakscan_list`, `leakscan_run` (list the folders a scan may start in; scan one with TruffleHog, which Guard runs as a separate program, with no network, and never shows a key) | `guard leakscan list`, `guard leakscan run <folder>` |
| `selfupdate_check`, `selfupdate_install`, `selfupdate_rollback` (ask this project's GitHub releases; install checks the SHA-256, and the signature when cosign is installed, and keeps the old program) | `guard selfupdate check`, `guard selfupdate install`, `guard selfupdate rollback` |
| (CLI only) | `guard outside <host>`, `guard changes` |
| `secrets_plan`, `secrets_lock`, `secrets_restore`, `secrets_count` | `guard secrets plan`, `lock <hash>`, `restore`, `count` |

There is no operation for `confirm`. The page can never confirm a change.

## Safety rules in the web process

- `Host` must be `127.0.0.1:PORT` or `localhost:PORT` (else 421).
- Every POST needs an `Origin` equal to the page's own origin, `Sec-Fetch-Site: same-origin` when sent, and a CSRF token from the session (else 403).
- One-time login code. It stops working after first use; five wrong tries stop the process.
- Session cookie is `HttpOnly; SameSite=Strict`, one hour.
- `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'`, plus `nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, `no-store`. (`no-referrer` was tried first and real browsers then send `Origin: null` on form posts, so every button was refused. Found by clicking in a real browser, not by curl.)
- Every piece of text from the server is HTML-escaped; host-derived text was already cleaned (control characters removed, 120 characters per item).
- Requests: only `GET` and `POST`, headers limited to 8 KB, body to 8 KB, no `Transfer-Encoding`, duplicate headers refused, 16 connections at most.

## What the screens do

| Screen | What it is for |
|---|---|
| **Overview** | Health tiles, shield level 0 to 3, score, "Fix next", add-on status, recent activity. First run asks "What is this server for?" and the answer decides which items are recommended. |
| **Fixes** | Must / Optional / Advanced, each with a plain explanation and "Review and fix". Review shows the exact plan and the rescue sheet; Apply is tied to that plan's hash. |
| **Monitor** | What the last check saw, blocked attackers (CrowdSec), web shell watch (possible shells, new scripts in web folders, quarantine and restore), the machine-speed alarm. |
| **Containers** | Check containers: which run as root, are privileged, mount the Docker socket or a sensitive host folder (with the paths as evidence). Scan images for known flaws is separate (it uses the internet) and never starts an image. |
| **Domain check** | Type a domain you manage. Checks email protection (SPF, DKIM, DMARC), DNSSEC, CAA, subdomains that point at nothing (takeover risk) and certificate expiry. It is the one page that sends something off the server (the domain name, to Cloudflare DNS), so it says so at the top, needs a button press and is refused in offline mode. |
| **Profiles** | Choose baseline (CIS-inspired), web server, database server, production VPS or development server. Shows pass, fail and not-checked controls, a remediation plan for the failures and an explanation for each. It is not a CIS certification. |
| **Activity** | Look now: unusual programs and connections, each with severity, the reason and the evidence (pid, user, program path, command line, remote address and port). Guard stops nothing. An optional alert under Settings reports new high or medium findings. |
| **Reports** | Shows whether the daily and weekly reports are on (set in Settings), lets you read either now, and send either now. A report lists the score change, new and fixed problems, new or closed ports, new known flaws, changed watched files and failed logins since the last report of its kind. |
| **Incident** | Save evidence now (login logs, SSH sessions, failed logins per address, programs, connections, keys, files changed in the last 7 days), list what was saved, download one plain-text report or read it in the page. The Emergency page's lock saves evidence first. |
| **File watch** | Choose what to watch (system settings, SSH keys, services, web folders), Start watching to record the normal state, then Check now: new, removed and changed files, permission and owner changes, and a before and after text view. Accept everything as normal updates only Guard's own record. An optional alert under Settings tells you when something changes. |
| **Known flaws** | Press Look now to ask osv.dev (Debian and Ubuntu advisories) which installed packages have a known flaw (CVE): worst first with a CVSS score, the fixing version, whether an update is already offered and whether it needs a reboot. Changes nothing. Needs the network; blocked by offline mode. |
| **Website check** | Pick one of the sites this server hosts (names read from Caddy, nginx or Apache setup) and read its certificate, security headers, cookies, redirects, what it gives away, speed and open ports, as Must / Optional / Advanced lines. Works on this server only; any other name is refused. Works with offline mode on, except the DNS line. |
| **Leaked-key scan** | Page of the `trufflehog` add-on. Pick a folder (web roots, /srv, /opt, /root, home folders), optionally as a git repository, and read the kind of key, the file and the line for each possible leaked key, never the key. Runs without a network unless you tick live-key checking, which is refused in offline mode. Links to the permission fix on the Fixes page. |
| **Private SSH** | Reached from Access and the Add-ons list. Step 1 sets up WireGuard (you paste your device's public key) or Tailscale (auth key from a root-only file) beside normal SSH and closes nothing. Step 2 closes public SSH so only the private network reaches it, only from a login that came through it, keeping the ports you tick, with a 5 minute timer that undoes it unless `sudo guard confirm` runs from a new login through the private network. |
| **Add-ons** | The full catalog with Must / Optional / Advanced badges. Built-in protections turn on with a reviewed plan; CrowdSec is installed, updated, rolled back and removed by the add-on installer. Add-ons are never bundled. |
| **Traps** | Decoy files and the fake AI service: plant, remove, turn the fake service on or off, see what touched them. |
| **Updates** | Linux updates waiting (security first), "Check for new updates", CrowdSec update and "Go back to that version". Guard's own version is shown with "Look for a new version", "Update Guard now" and "Go back to the previous version"; Guard only updates when you press the button. |
| **History** | Past changes and what they did, then add-on installs, updates, go-backs and removals (newest first). Same text as `guard history`. |
| **Settings** | Server purpose, alerts (ntfy, Telegram, webhook, which events), machine-speed limit, watcher as a systemd service, **Use an AI assistant** (the paste text with a Copy button), About. |
| **Emergency** | Rescue sheet and "Undo the last change". |

## Confirming a change

The page never confirms anything. After a fix that touches SSH or the firewall it shows a live countdown and says: open a **new** SSH window and run `sudo guard confirm`. If nobody confirms, the engine's timer puts everything back.

## Assistants

Settings has the text an owner pastes into an AI assistant. It is the same text as the README (`ASSISTANT_PROMPT` in `agent.rs`; a test keeps them equal). `guard mcp` and `AGENTS.md` offer read-only steps only; see `AGENTS.md`.

## Tests

- Unit tests (`cargo test -p guard --lib`): wrong Host, missing or foreign Origin, cross-site fetch, missing CSRF, one-time code and lockout, hostile text shown as plain text, helper refuses unknown IDs and changed plans, the UI offers no confirm route, plus the add-on, alert, watcher, decoy, web shell, speed, updates and MCP logic.
- `cargo test -p guard --test agent_docs`: `AGENTS.md`, the skill file, `llms.txt` and the README paste text still match the real commands, MCP tools and modules.
- VM cases in `test/guard-m2-fast.sh` (QEMU, real systemd), run with `GUARD_ONLY=<case>`: `ui` (login rules, first-run purpose question, every screen, no route for confirm, one real fix and undo), `addon` (CrowdSec install, block, unblock, update, go back, remove) and `watchsvc` (watcher service install, restart after kill, remove). `scripts/run-addon-vm.sh` runs one of them (`GUARD_ONLY=ui`).
- `scripts/test-alert-delivery.sh` (throwaway container): real `curl` and real TLS against a local receiver that stands in for the webhook, ntfy and Telegram addresses. Checks what each receiver gets, and that an untrusted certificate and plain `http` are refused with nothing sent.
- Not covered by an automated test: the real ntfy and Telegram services; a real AI assistant using `guard mcp`. The page was checked by eye at phone width (no sideways scroll), not by a test.

## Screenshots

Taken from a throwaway Ubuntu 24.04 virtual machine (real systemd and sshd, nothing fixed yet), with `scripts/shots-vm.sh`. A machine name that appeared in an SSH key comment was replaced before the capture. Add-ons is cut off at the bottom of its list.

![Overview](screenshots/overview-desktop.png)
![Fixes](screenshots/fixes-desktop.png)
![Monitor](screenshots/monitor-desktop.png)
![Add-ons](screenshots/addons-desktop.png)
![Traps](screenshots/traps-desktop.png)
![Updates](screenshots/updates-desktop.png)
![Settings](screenshots/settings-desktop.png)
