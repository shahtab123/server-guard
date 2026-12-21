# OwnInternet Guard: build plan

"OwnInternet Guard" is a working name. Check that the name is free before publishing.

A free, open-source tool that checks a Linux server, fixes what the owner picks, can undo it, and keeps watching.
It is an OwnInternet company product, kept separate from the main app: its own public repository, its own releases,
and no code from the private OwnInternet repository. It must work on any Linux server, with or without OwnInternet.

Written 2026-12-14. Facts about other projects come from their project pages only. Their code has not been reviewed.

## 1. What makes it worth building

Many one-command hardening scripts already exist. This one is different only if all four are true:

1. Every finding has a fix, and every fix has an undo.
2. A change can never lock the owner out.
3. It keeps watching after the first run and says when something changes.
4. It explains each risk, and what a fix might break, in plain words.

## 2. Rules (apply to every milestone)

- `check` never changes anything on the server.
- `apply` shows the exact changes first and asks before making them.
- Every change is backed up first and written to a journal. `undo` restores it.
- Any change to SSH or the firewall arms a timer (default 5 minutes) that reverts it unless the owner runs `confirm`
  from a **new** SSH login. The timer must survive a reboot.
- Never turn off password login unless a key login has already worked.
- Running `apply` twice gives the same result.
- No telemetry, no account, no self-update. Nothing leaves the server unless the owner sets up an alert channel.
- Secrets are never printed, logged or put in a report.
- A security tool runs as root, so it is a target (Trivy was hijacked in March 2026). Releases are signed, every
  download is pinned to a version and checksum, and nothing is installed by piping a remote script into a shell.

## 3. Base and licences

- License: `Apache-2.0 OR MIT`.
- Core: fork [vps-ready](https://github.com/bhimrazy/vps-ready) (Rust, Apache-2.0 OR MIT). It already has audit, plan,
  apply, rollback and the revert timer. It has 2 stars, so milestone 0 is a code review that decides fork or not.
- Copy code only from permissive projects, and keep their notices: auditless (MIT), dev-sec (Apache-2.0), ssh-audit
  (MIT), velo-harden (MIT).
- GPL and AGPL tools (fail2ban, Lynis, AIDE, Wazuh, SafeLine, BunkerWeb, xcplane) are installed and run as separate
  programs. Never copy their code into this repository.

## 4. Commands

| Command | Does |
|---|---|
| `guard check` | Read-only audit, score out of 100, list of findings with fix IDs |
| `guard outside <host>` | Run from the owner's own computer: what the internet can reach on the server |
| `guard plan` | Shows what `apply` would change |
| `guard apply [--profile P] [--only ID]` | Makes the changes |
| `guard confirm` | Keeps SSH and firewall changes (from a new login) |
| `guard undo [--last \| --txn ID]` | Restores |
| `guard watch` | Scheduled re-check; reports only what changed |
| `guard alerts` | Sets up phone or chat alerts |
| `guard report` | Before and after report (text, Markdown, JSON, HTML) |

## 5. Modules and profiles

Each module declares: `check`, `plan`, `apply`, `verify`, `undo`, what it might break, and which OS versions it
supports. A module that cannot undo does not ship.

| Module | Contents | Personal | Business | Company |
|---|---|---|---|---|
| login | Admin user, SSH keys only, root login off, ssh-audit checks | yes | yes | yes |
| firewall | nftables, deny inbound by default, Docker published ports covered | yes | yes | yes |
| updates | Automatic security updates, flag flaws being exploited now (CISA KEV list) | yes | yes | yes |
| kernel | Safe sysctl settings, swap, time sync | yes | yes | yes |
| ban | fail2ban (default) | yes | yes | yes |
| exposure | Open databases and admin panels, readable secrets and `.env` files | yes | yes | yes |
| alerts | SSH login, new open port, disk full, high CPU; ntfy, Telegram, webhook | yes | yes | yes |
| crowd | CrowdSec plus its bouncer, start with few collections | | optional | yes |
| web | BunkerWeb or SafeLine, Anubis for scraper bots | | optional | optional |
| private | WireGuard, Tailscale, Cloudflare Tunnel | | optional | optional |
| apps | Docker, Caddy with HTTPS, deploy user | | optional | optional |
| backup | restic, plus a scheduled test restore | | yes | yes |
| integrity | AIDE file-change detection | | yes | yes |
| access | Temporary keys that expire, list of who can log in | | yes | yes |
| decoys | Fake secrets and trap services (section 5a) | fake secrets only | yes | yes |
| compliance | Mapping to CIS, PCI DSS, SOC 2, ISO 27001 | | | yes |
| fleet | Many servers from one file, reports; connect to Wazuh, do not rebuild it | | | yes |
| containers | Falco | | | optional |

The one settings file (`guard.toml`) records the chosen modules, so the same server can be rebuilt elsewhere.

### 5a. Decoys (honeypots and tripwires)

- Fake secrets first: a planted `.env`, API key, database password or SSH key that nothing real uses. Any use raises an
  urgent alert. Cheap and hard to argue with.
- Decoy services on unused ports: [OpenCanary](https://github.com/thinkst/opencanary) or a
  [Cowrie](https://github.com/cowrie/cowrie) SSH trap, run unprivileged, isolated, with outgoing connections blocked.
- Decoys are detectable by their default banners and pages, so change them per server.
- Never attack back. Text planted to hijack an attacker's AI agent is unreliable in recent tests, and making an
  attacker's machine run anything is likely illegal. Passive detection only.

### 5b. AI attackers

No tool blocks "AI" as such. AI agents find the same holes as people, faster and around the clock. So:

- Less to find: close ports, hide version banners, block exposed AI services (Ollama, Jupyter, vector databases, MCP
  servers without a login) as part of the exposure module.
- Slow and ban fast automated probing (rate limits, fail2ban, CrowdSec, Anubis on web).
- Shorten the window: urgent patches for flaws being exploited now.
- Catch what gets in: decoys, plus alerts for new users, keys, scheduled jobs and outgoing connections.
- Protect paid AI keys on the server: find readable ones, alert on a decoy one being used.
- Later: a self-test guide for running an AI pentest tool against a **copy** of the server, to prove the fixes.
  Only servers the owner has the right to test.

### 5c. Working with Cursor, Claude, Codex and other assistants

- Every command supports `--json`, with stable finding IDs and exit codes.
- `guard mcp`: an MCP server, so any assistant that supports MCP can use the tool.
- Ship `AGENTS.md` and a skill file that tell an assistant the safe order: check, plan, show the owner, apply.
- An assistant may run check, plan, outside and report freely. `apply` and `undo` need the owner's approval typed
  in their own terminal, which the MCP server cannot supply. `confirm` and turning off alerts are never offered to it.
- Server logs are written partly by attackers (a user name in a failed login can contain instructions). Anything taken
  from logs or files is cleaned, shortened and marked as untrusted before an assistant sees it.
- No secrets in any output.

Also add to the login module: hardware or passkey SSH keys, and the post-quantum key exchange in newer OpenSSH.

## 6. Milestones

Do them in order. Finish one, with its tests passing, before starting the next.

**0. Review the base.** Read vps-ready: the revert timer, rollback, SSH and firewall modules, dependencies, how
releases are built. Write `docs/done/base-review.md` with problems found and a fork or rewrite decision.

**1. Check only.** `check`, `report` and `--json` output for login, firewall, updates, kernel and exposure.
Done when: it runs on Debian 12, Debian 13, Ubuntu 22.04 and Ubuntu 24.04, changes nothing (proved by comparing the
filesystem before and after), and its score and findings are stable across two runs.

**2. Safe fixes.** `plan`, `apply`, `confirm`, `undo` for the Personal profile except alerts.
Done when, on all four systems:
- apply then undo leaves the server as it was;
- not confirming restores SSH and firewall access, including after a reboot mid-change;
- a server with only password login is never left with no way in;
- Docker published ports are blocked unless allowed.

**3. Outside view, alerts and assistants.** `outside`, `alerts`, `watch`, fake-secret decoys, `guard mcp`.
The MCP server must refuse apply without the owner's approval, and a test must try to get around that with a
hostile log entry.
Done when: a newly opened port produces one alert, and `outside` agrees with a port scan of the test server.

**4. First public release.** README with plain-language instructions and a warning to test first, SECURITY.md,
signed binaries, checksums, software list (SBOM), CI running the VM tests.

**5. Business modules.** backup, integrity, access, crowd, private, apps, web, trap services. One module per change.

**6. Company features.** compliance, fleet, dashboard, approval before fixes, activity log.

**7. Emergency button.** `guard panic`: save evidence (processes, connections, users, logs), then close everything but
the owner's own SSH address. Undo must work. Tell the owner that a hacked server should be rebuilt, not cleaned.

## 7. Testing

- Unit tests for every module's plan output.
- End-to-end tests in throwaway VMs, not only containers: SSH, firewall and reboot behaviour need a real system.
- Each lockout case in milestone 2 is an automated test.
- Never test first on a server that matters. Try it on a real server only after the VM tests pass, with the
  provider's web console open.

## 8. Not in scope

Windows, macOS and BSD servers or apps (this is a Linux-only project, now and later), securing the applications' own
code, replacing a firewall from the hosting provider, or promising
that a server is "unhackable". The score measures settings, not safety.

## 9. First prompt for Cursor

> Read `PLAN.md`. Do milestone 0 only: clone https://github.com/bhimrazy/vps-ready into a folder beside this one,
> review it as described, and write `docs/done/base-review.md`. Do not run its install script or any of its changes on this
> computer. End with a clear fork or rewrite recommendation and the reasons.

---

# Additions (2026-12-17)

Sections 1–9 above still apply. Where an addition is stricter than an older line, follow the addition.

## 10. Decisions

- **For everyone**, beginner to expert. One app that starts simple and opens up; no beginner or expert mode to pick.
- **Small core, features are add-ons.** An add-on that is off installs nothing, uses no memory and adds nothing to
  attack. Turning one off puts the server back as it was.
- **Web UI served by the server, opened in a browser, never public.** Linux only: no Windows or macOS version, server or app.
- **Not tied to OwnInternet.** Guard does not use the OwnInternet app or network to open its UI.
- **One server at a time first.** Many servers stay with the `fleet` module.

## 11. Language: chosen to be hard to hack and light

No language is unhackable. This choice removes whole kinds of bugs; the rules below handle the rest.

- **Rust for everything**: the command line, the root helper, the watcher, the web server and `guard mcp`. It matches
  vps-ready, prevents most memory bugs and ships as one static binary with no runtime to install.
- `#![forbid(unsafe_code)]` in Guard's own crates.
- **Never build a shell command from text.** Run programs by full path with a list of arguments. This is the most
  likely way a tool like this gets broken into.
- **Web pages are made on the server** as plain HTML, with a small hand-written script only where needed. No
  JavaScript framework, no Node on the server, no files loaded from other sites.
- Few dependencies, locked versions, `cargo audit` and `cargo deny` in CI, reproducible builds, signed releases.
- Fuzz every parser that reads files, logs or requests an attacker can influence.
- Targets (to be measured, not promised): binary under 20 MB; UI and watcher under 50 MB of memory when idle.

## 12. UI plan

### 12a. How it is opened

- `guard ui` listens on `127.0.0.1` only. It prints one `ssh -L` command and a link with a one-time code.
- The code is in the part of the link after `#`, so it is not sent in requests or written to logs. It works once and
  expires in 10 minutes.
- With the `private` add-on, the UI may also listen on the WireGuard or Tailscale address. Never on a public address.
  There is no setting that does that.
- It stops by itself after 30 minutes without use.

### 12b. Keeping the UI safe

- Two processes. The web process runs as its own user with no root. A small root helper accepts only known check,
  fix and undo IDs over a local socket, never commands or file paths.
- Check the `Host` and `Origin` headers (stops other websites reaching it through the owner's browser), use CSRF
  tokens, strict content security policy and `SameSite=Strict` cookies.
- Text from the server (user names, file names, log lines) is always escaped and marked as untrusted.
- Changing SSH or the firewall from the UI starts the same revert timer. Confirm only after a **new** SSH login, as
  in section 2. The UI shows the countdown and the exact command.

### 12c. Screens

| Screen | Shows |
|---|---|
| Home | Shield level, score, what to do next (one button), anything urgent |
| Fixes | Problems as cards, grouped Must, Optional, Advanced; Fix and Undo |
| Card opened | Plain explanation, what might break, exact commands and file changes |
| Add-ons | What each does, what it installs, memory it uses, turn on or off |
| Watch | Timeline of what changed: logins, ports, users, jobs, disk, memory, updates |
| Traps | Decoys that are planted and anything that touched them |
| History | Every change made, by whom (owner or assistant), with undo |
| Emergency | The `guard panic` button, with what it will close |

### 12d. Design rules

- Plain words first; technical words one click deeper.
- Works on a phone screen, with keyboard only and with a screen reader. Light and dark.
- Never colour alone to show a state.
- All text in one file per language so others can translate.
- The first run works with no internet access from the browser to anywhere except the server.

## 13. Levels: Must, Optional, Advanced

Every fix and add-on carries one label. The labels work like a game so people see what matters.

| Label | Meaning | Game part |
|---|---|---|
| **Must** | Leaving it out puts the server at clear risk | Required quests. All done = **Shield 1: Locked** |
| **Optional** | Worth it for many servers | Bonus quests. Chosen ones done = **Shield 2: Watched** |
| **Advanced** | Extra protection that needs care or knowledge | Expert quests. Chosen ones done = **Shield 3: Fortified** |

| Label | Items |
|---|---|
| Must | SSH keys only, root login off, firewall, automatic security updates, fix flaws being exploited now, close open databases and admin panels, protect secrets and `.env` files, ban repeated failures |
| Optional | alerts and monitor, backup with test restore, safe kernel settings, fake-secret decoys, integrity check, Caddy with HTTPS, web attack protection |
| Advanced | hide SSH behind a private network, hardware or passkey SSH keys, outbound lock, trap services, web shell watch actions, CrowdSec, Falco, compliance mapping, fleet |

Rules for the game part:

- Each card shows: label, points, time it takes, what might break, and undo.
- "What is this server for?" (website, apps, personal) decides which Optional items are suggested.
- "I did this on purpose" removes a card from the score, asks for a reason and can be reversed.
- Levels drop when something regresses, with the reason.
- No streaks, timers or nagging. The score measures settings, not safety, and the UI says so.
- Badges stay on the server. Nothing is shared unless the owner copies it.

## 14. Easy setup for AI assistants (Claude Code, Codex, Cursor and others)

Goal: the owner says "secure my server with Guard" and the assistant can do it safely.

- **One paste for the owner.** The README and UI give a short text to paste into an assistant, pointing to `AGENTS.md`.
- `AGENTS.md`, a skill file and `llms.txt` with: how to install and verify, the safe order, what needs the owner,
  and what to do if something fails. Kept in step with the program by a CI test.
- **Install without piping a script into a shell:** download a named release, check its signature and checksum, run
  one file. Later, a signed package repository.
- `guard doctor --json`: is this system supported, what is missing, what would stop a fix.
- `guard setup --plan --json`: the whole plan from a `guard.toml`, changing nothing. No interactive questions.
- Every output has `--json`, stable IDs, exit codes and a `next_step` field that says who acts: assistant or owner.
- `guard mcp` runs over SSH (`ssh server guard mcp`), so no port is opened.
- **Approval:** the assistant asks for a fix; the owner approves in the UI or their own terminal. The approval is
  tied to the exact plan shown, expires, and works once.
- **Agent account:** Guard offers to make a `guard-agent` user that can run only read and plan commands. Say this
  plainly: an assistant that has root or full `sudo` can bypass every approval, so give it `guard-agent`.

## 15. Defence against AI-run attacks

### 15a. What reports from 2026 show

- Attackers used AI agents, including ARTEX and CyberStrikeAI, against Linux servers
  ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/),
  [Unit 42](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/),
  [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-pentest-tool-used-to-breach-isps-linux-servers-steal-customer-data/)).
- Common ways in: flaws in web apps, web shells left through them, reused or guessed passwords.
- After getting in: shell commands from the web server, reading `/etc/shadow`, `.env` files and keys, moving on with
  SSH, fetching tools from outside.
- Speed: Unit 42 measured a median 1.4 seconds between commands for an agent and 23.9 for a person.

Guard cannot fix flaws in the owner's web app (section 8). It can limit what a break-in reaches and raise the alarm.

### 15b. Features added for this

- **Web shell watch:** alert when a web server process starts a shell, or a script file appears or changes in an
  upload or web folder. `guard` can quarantine the file, with undo.
- **Outbound lock:** web and database users may only connect out to listed places. Learn mode first, then enforce.
- **Machine-speed alarm:** many shell or download commands in a few minutes from one service account (start with 10
  in 5 minutes, adjustable). Optional action, off by default: pause those processes and block their outbound traffic,
  with undo. Never acts against the owner's own login.
- **Secrets check:** readable `.env`, keys and config files; reused server passwords; on cloud servers, require the
  safer metadata service (IMDSv2 on AWS). Say which secrets to replace after any break-in.
- **Patch now:** kernel and local-root flaws on the exploited list go to the top, with "reboot needed" shown.
- **Alerts leave the server at once**, so an attacker cannot erase what was already sent.
- **Silent server alarm:** an optional heartbeat to a service the owner chooses (or their own second machine) warns
  when the server or the watcher stops.
- **Known agent marks** (such as `artex-enrich/*` user agents) are a weak hint only; they are easy to change.
  Behaviour matters more.

### 15c. More traps (all passive, all optional)

- Decoy cloud keys, database login, `.env` in the web folder, SSH key and fake admin page, all different per server.
- A fake unsecured AI service (model API or MCP server) on an unused port: agents look for these.
- A slow SSH trap on a spare port that wastes automated scanners' time.
- One touch of a decoy is an urgent alert, with what was touched, from where and when.
- Section 5a still holds: never attack back. Research on tricking AI attackers with planted text is early, and they
  may learn to spot traps, so Guard does not rely on it.

### 15d. Guard as a target

- Everything from logs, files and requests is hostile input, including text written to instruct an assistant.
- No AI model inside the root helper, and no AI output is ever run as a command.
- `guard check --self` verifies the binary, its settings and its journal have not been changed.

## 16. More features to lead the field

| Feature | Why it helps | Label |
|---|---|---|
| `guard drill`: harmless practice attacks that prove alerts, bans and decoys work | People learn their protection works instead of hoping | Optional |
| Rescue sheet, shown before risky changes: how to get back in through the provider's console | Removes the fear of pressing Fix | Must |
| Before and after report, one page | Proof for a client or boss | Optional |
| "What changed since last week?" | Answers the question owners actually have | Optional |
| Check for a break-in: unknown users, keys, jobs, services, listening programs | Useful on a server that was set up long ago | Optional |
| Rebuild file: `guard.toml` sets a new server up the same way | Recovery after a hack is a rebuild | Advanced |
| Community fix packs: signed, reviewed, declarative (no scripts) | Grows without letting strangers run code as root | Advanced |
| Offline mode | Private and locked-down servers | Advanced |

## 17. Where the additions go in the milestones

The order in section 6 stays. Add:

- **0:** also check that vps-ready can be split into a web process and a root helper, and how it runs commands.
- **1:** labels (Must, Optional, Advanced) in `--json`; `guard doctor`; break-in check.
- **2:** rescue sheet; `guard setup --plan`; `guard-agent` account.
- **3:** web shell watch, silent server alarm, fake AI service decoy, `guard drill`.
- **3a (new, after 3): Web UI.** Done when: it is unreachable from another machine without SSH or the private
  network; a hostile file name and log line show as plain text; requests from another website are refused; the root
  helper refuses anything that is not a known ID; every screen works on a phone and with a keyboard.
- **4:** `AGENTS.md`, skill file, `llms.txt`; an outside security review before calling it safe to use.
- **5:** outbound lock, machine-speed alarm actions, slow SSH trap, community fix packs.

Keep the first release small: milestones 1 to 4 with Must items done well.

## 18. Similar tools

- [AuditXS](https://github.com/digitalxs/AuditXS) (GPL-3.0, Bash): audit, fixes with consent, a local web UI and
  rollback. It had 1 star when checked. So a web UI with undo alone is not new. GPL: do not copy its code.
- What should set Guard apart: changes that cannot lock you out, watching for AI-speed break-ins, safe use by
  assistants, drills that prove it works, and very plain words.
- Only its project page was read. A wider comparison is still to be done.

A web search found no Linux tool called "OwnInternet Guard". That is not a trademark check.

## 19. Our own Rust UI, and existing tools for the rest (2026-12-17)

### 19a. UI decision

Guard has its own small web UI in Rust, as in sections 11 and 12. It is not built on
[Cockpit](https://cockpit-project.org/). Cockpit is lightweight and already handles login, but it is not Rust, and it
is a full admin console with a terminal, so a stolen login gives away far more. Guard's UI only runs known check, fix
and undo IDs.

The cost: we build the split between the web process and the root helper ourselves (section 12b). It is the easiest
part to get wrong, so it stays very small and gets an outside review before anyone relies on it.

### 19b. Existing tools Guard installs and runs

Guard runs these as separate programs. Their code is not copied into Guard, and each is installed only when its add-on
is on. None has been reviewed or tried yet.

| Piece | Tool | What Guard still does |
|---|---|---|
| Web shell watch: new bad files | [Linux Malware Detect](https://github.com/rfxn/linux-malware-detect) (GPL) | Shows its alerts, quarantine with undo |
| Web server starting a shell, machine-speed alarm | [Rustinel](https://github.com/karib0u/rustinel) (Rust, Apache-2.0) | Writes the rules; counts "too many, too fast" if Rustinel cannot |
| `guard drill` | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Picks only tests that are harmless and clean up after themselves |

Still ours to write: the UI and root helper, levels, and `guard mcp`. `guard mcp` is our own because no tool found so
far states the owner approval that section 14 requires. No existing level list was searched for.

### 19c. Before using any of them

Before the milestone that needs it (milestone 3 for alerts and drills, 5 for the machine-speed actions), check each
tool: still maintained, how it is installed and verified, what it runs as, memory use, and whether it can be removed
cleanly. Drop any that fails, and say so here.

## 20. More projects looked at (2026-12-17)

Only their project pages were read, not their code. vps-ready stays the base: it has check, fix, undo and the revert
timer, has no web UI, and is not at version 1.0.

### 20a. Added

- **[safe-anything](https://github.com/erkamyaman/safe-anything)** (Rust, MIT): optional add-on, label Optional. Finds
  leaked secrets and risky AI assistant and MCP setups on the server. Run it with `--offline` unless the owner agrees
  that package names and versions are sent to OSV.dev. It only reports; Guard does not edit the owner's code (section 8).
- **[trapline-ioc](https://github.com/Zikmadol/trapline-ioc)** (IP list, CC BY 4.0): optional add-on, label Advanced,
  **off by default**, for servers that expose AI services. Blocks addresses seen attacking such services. It has 1 star
  and can list shared or innocent addresses, so: show what would be blocked first, never block the owner's own
  addresses, expire entries, undo in one step, and credit the source. Guard only downloads the list; it sends nothing.
- **From [xcplane](https://github.com/ketetefid/xcplane)** (GPL, idea only): `watch` can offer to put a setting back when
  it drifts from `guard.toml`. It asks first; putting it back without asking is off by default. The rest of xcplane
  (proxy and Cloudflare management) is not used.
- **From [auditless](https://github.com/Greg-2600/auditless)** (Python, MIT, ideas): its list of checks and its scoring.

### 20b. Not used

- [zweihander](https://github.com/aangwijaya/zweihander): its page grants no licence to use or copy it yet.
- [deps-watch](https://github.com/webxed/deps-watch): updates libraries inside apps, not servers.
- [linux-server-hardening](https://github.com/sexfrance/linux-server-hardening): what it does is covered by vps-ready.
- [vps-forge](https://github.com/afrivil2644/vps-forge): **do not download anything from it.** Its page asks Windows
  users to run an app from a personal website past the Windows warning. Not confirmed to be malware.

CrowdSec and Cowrie were already in the plan (section 5).

### 20c. Milestones

safe-anything and trapline-ioc go in milestone 5, after the check in section 19c. The drift offer goes with `watch` in
milestone 3.

## 21. Managing add-ons, updates and other gaps (2026-12-17)

### 21a. One way to manage every add-on

The owner never opens the tool behind an add-on. Every add-on has the same card: on or off, working or stopped, what it
does, memory it uses, settings, version, update, remove. Every alert from every tool goes into the one Watch timeline.
Each add-on in the code therefore declares, on top of section 5: status, version, settings, update and its alerts.

### 21b. Updates

- Section 2 stays: Guard never updates itself. The owner presses Update.
- An Updates list shows what is new for Guard and each tool, in plain words, with security fixes first.
- Checking for new versions is **off until the owner turns it on**, because it contacts an outside site. It sends no
  server details.
- Every download is verified (signature or checksum) before it runs. The old version is kept, with one press to go back.
- Linux security updates stay automatic (section 5).

### 21c. Gaps to cover

| Gap | What Guard does |
|---|---|
| Small servers run out of memory | Shows each add-on's measured memory and warns before turning one on |
| Two tools do the same job (fail2ban and CrowdSec) | Allows one, or configures them to work together |
| A tool is already installed | Detects it and keeps the owner's settings |
| A tool stops silently | Shows it on Home and sends an alert |
| Too many alerts | Groups repeats; only urgent ones are sent at once |
| Owner gets banned | Never bans the current login address; one-press unban |
| Removing Guard | `guard uninstall` removes everything and puts settings back |
| Opening from a phone | Needs the private network add-on; the UI says so |

Memory is the biggest unknown: all add-ons together may not fit a 1 GB server. Nothing has been measured.

## 22. Simple to use (2026-12-17)

Where this differs from section 12, follow this.

### 22a. Start: one line, on the owner's own computer

```
ssh -t -L 7420:127.0.0.1:7420 you@your-server sudo guard ui
```

It opens the connection, starts the UI and prints the link to click. The README shows only this and the install step.

### 22b. A full dashboard with a side menu

Easy to use does not mean stripped down. Everything Guard manages is visible and one press away.

| Menu | Holds |
|---|---|
| **Overview** | Server health (CPU, memory, disk, blocked attempts), shield progress, what to fix next, every add-on's state, recent activity |
| **Fixes** | All cards, Must, Optional, Advanced (section 12c) |
| **Monitor** | Graphs over time, running services, open ports, logins |
| **Add-ons** | Every tool: state, memory, settings, restart, remove |
| **Traps** | Decoys and what touched them |
| **Updates** | New versions, security fixes first, go back |
| **History** | What happened and what Guard changed, with undo |
| **Settings** | Alerts, levels, assistant access, language |
| **Emergency** | Always visible in the menu |

On a phone the menu folds away and the Overview stacks in one column.

## 23. Code watch add-on (2026-12-17)

For apps already published on the server: a package that was fine at release can have a flaw announced later.
Label: Optional.

### 23a. What it does

- Finds the lock files of deployed apps (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, Python and
  others). The owner confirms which folders.
- Checks them every day with [OSV-Scanner](https://github.com/google/osv-scanner), including packages reported as
  malicious (confirm how it shows those before relying on it).
- Sends new findings to the Watch timeline, and malicious or actively exploited ones as urgent alerts.

### 23b. Ideas taken from others

| From | Idea |
|---|---|
| [Dependency-Track](https://dependencytrack.org/features) | Keep a list of each app's packages and check it again as new flaws are announced, without rescanning |
| [OSV-Scanner guided remediation](https://google.github.io/osv-scanner-v1/experimental/guided-remediation/) (experimental) | Say which version fixes it |
| [Socket](https://socket.dev/) (freemium) | Warn about suspicious behaviour in a new package, such as install scripts, not only known flaws |
| [Snyk](https://snyk.io/), [Aikido](https://www.aikido.dev/) (freemium) | Order by real risk; "ignore with a reason" and snooze; one plain fix line per finding |

Ideas only. Dependency-Track is not installed: it is too heavy for a small server. No paid service is needed.

### 23c. Screen

A **Code** entry in the side menu when the add-on is on: one row per app, its worst finding, the version that fixes it,
and ignore or snooze. The Overview shows the count.

### 23d. Limits

- Guard never edits code or upgrades packages (section 8). It shows the command the owner can run.
- Only flaws already reported are found, and bugs in the owner's own code are not. A code scanner such as
  [Semgrep](https://github.com/semgrep/semgrep) could be a later add-on.
- Checking online sends package names and versions to OSV.dev. Offline mode downloads the database instead.
- Never run a package manager or install script inside the owner's app to check it: read the files only.
- Only code on the server is seen. For code on GitHub, turn on Dependabot alerts.

Milestone 5. Check OSV-Scanner first, as in section 19c.

### 22c. First run

1. "What is this server for?" (website, apps, personal).
2. Guard checks, changing nothing.
3. "Fix the must-dos" shows one list of what will change and what might break. One press, then confirm from a new login.

That is Shield 1. Everything else waits on Home until the owner wants it.

### 22d. Plain words

- Lead with the outcome, not the tool: "Block password guessing", not "fail2ban". The tool name is under Details.
- Every card says three things: what is wrong, what Fix does, what might break.
- One main button per screen.
- No score out of 100 without its meaning: show "3 things to fix" first.
- Test: a person who has never managed a server finishes the first run without help. If not, change the screen.

## 24. Ideas taken from AiSOC (2026-12-18)

AiSOC (github.com/beenuar/AiSOC, AGPL) is a large company security centre: Docker, Kafka, Postgres and a local model. It does not fit a single small server, so nothing is copied. Only these ideas are kept, all without AI and all light. Ideas that need a model (autonomy levels, scoring alerts by AI, scrubbing prompts) were left out on purpose.

1. **Read it back after a fix.** After Apply, run only the checks for what was changed and say "confirmed" or "did not take effect" per item. Never report "done" because a command exited 0. When nothing was changed (preview, nothing to do) the word is "simulated", not "done".
2. **Tamper-evident history.** Each line of the add-on and fix history carries a hash of the line before it. `guard history verify` says "unbroken" or names the first line that was altered or removed. Detects edits after a break-in; cannot stop root from rewriting the whole file, and the page says so.
3. **Audit-log watch (Optional).** Watch `/var/log/audit/audit.log` with no extra program when auditd is installed: remember the read position (written safely), start over after log rotation, ignore half-written lines, cap what is read per round. Alert on programs run from `/tmp`, `/dev/shm` or a web user's folder. Sits beside the web-shell watch.
4. **Proven-to-fire counts.** On the Traps page show "checks that exist" and "checks proven to fire in the drill" as two numbers, never added together. `guard drill` is the proof.
5. **Docs checked against code.** Already done for command names (agent_docs test); extend it to the counts quoted in the README (number of checks, add-ons, helper operations).
6. **Signed decoys (Advanced).** Fake credentials get a short signature, so a real hit on a decoy can be told from someone merely guessing the same text.

Order: 1, 2, 4 and 5 first (small, no new add-on), then 3, then 6.

Status (2026-12-19): all six are in. Item 5 is now a test that fails when a helper operation or add-on is missing from the docs. Item 6 is done by deriving every decoy secret from a root-only seed (`decoys::decoy_secrets`), so a key presented to the trap that matches one is a stolen decoy and a guessed one never matches.

# Status and test results (2026-12-21)

Version 0.9.3 (local commits, not yet tagged). Everything below was built and tested only in Linux containers and QEMU VMs, never on the Windows PC.

**Built since the first plan:** the web page (every screen listed in `docs/ui.md`), the root helper with a fixed operation list, add-ons (36 items in the list, each with code behind it), alerts, decoys and the drill, Website check (only sites in this server's own web server config, no third parties), Leaked-key scan (TruffleHog, a separate AGPL program, run without a network), one-click self-update with checksum check, the Private SSH page, and an offline mode that every network feature respects.

**Tested:**
- Unit and docs tests: 216 unit tests, the `agent_docs` tests that keep README, `docs/ui.md` and the skill file in step with the code, clippy with warnings denied, rustfmt.
- Safe fixes (milestone 2) on Debian 12, Debian 13 and Ubuntu 22.04 in VMs: apply, read back, undo.
- Website check and Leaked-key scan in a Debian 12 container (planted key found, no secret text in the output, outside folders refused, offline mode respected).
- The web page, opened in a real browser against a local test server, page by page.
- Private SSH, two VMs and a real WireGuard tunnel, Debian 12 and Ubuntu 24.04: refused from the public address, auto-revert when not confirmed, confirm from a new login through the tunnel, second apply changes nothing, undo reopens public SSH. Details: `docs/design.md`.
- A one-time full run on the owner's own VPS, then Guard was removed.

**Not proven:** a real Tailscale join; Private SSH on Debian 13 and Ubuntu 22.04/26.04; the Private SSH page clicked through on a real server; step 1 handles one device (more are added in a terminal); no outside security review yet (milestone 4).

**Lessons from the tests:** a check that greps for a word can match a note, so assert on the plan's shape; `guard offline on` needed to create its folder; a custom-profile apply must not read back the Personal set; format with rustfmt before every commit.
