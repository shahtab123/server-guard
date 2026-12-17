# Guard web page (`guard ui`)

Our own small Rust page. No JavaScript framework, no CDN, no outside fonts. One tiny script (`app.js`) runs the countdown; everything else works without it.

## How to open it

```
sudo guard ui
```

From an SSH login. It prints two things: an `ssh -N -L 7420:127.0.0.1:7420 user@server` line to run on your own computer, and a link with a one-time code. The page listens on `127.0.0.1` only.

## Two processes (PLAN 12b)

| Process | Runs as | Can do |
|---|---|---|
| Root helper (inside `guard ui`) | root | Only `check`, `history`, `undo --last`, `plan <module>`, `apply <module> <plan hash>`. Anything else is refused. Modules must be in the Personal profile list. |
| Web process (`guard ui-web`, hidden) | `nobody`, no groups, no new privileges, no capabilities (started with `setpriv`) | Serves pages and talks to the helper over `/run/guard-ui.sock` (owned by `nobody`, mode 0600, plus a per-run token). |

The helper re-runs the same `guard` binary. There is no second apply engine.

## Safety rules in the web process

- `Host` must be `127.0.0.1:PORT` or `localhost:PORT` (else 421).
- Every POST needs an `Origin` equal to the page's own origin, `Sec-Fetch-Site: same-origin` when sent, and a CSRF token from the session (else 403).
- One-time login code. It stops working after first use; five wrong tries stop the process.
- Session cookie is `HttpOnly; SameSite=Strict`, one hour.
- `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'`, plus `nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, `no-store`. (`no-referrer` was tried first and real browsers then send `Origin: null` on form posts, so every button was refused. Found by clicking in a real browser, not by curl.)
- Every piece of text from the server is HTML-escaped; host-derived text was already cleaned (control characters removed, 120 characters per item).
- Requests: only `GET` and `POST`, headers limited to 8 KB, body to 8 KB, no `Transfer-Encoding`, duplicate headers refused, 16 connections at most.

## What the screens do

Overview (shield level 0 to 3, "N things to fix", score with its meaning, one main button), Fixes (Must / Optional / Advanced cards, plain explanation, what might break, Review and fix), Review (exact plan, rescue sheet, Apply), Monitor (what the last check saw; live alerts come later), History, Settings, Emergency (rescue sheet, Undo last change). Add-ons, Traps and Updates are marked "coming later".

## Confirming a change

The page never confirms anything. After a fix that touches SSH or the firewall it shows a live countdown and says: open a **new** SSH window and run `sudo guard confirm`. If nobody confirms, the engine's timer puts everything back.

## Tests

- Unit tests (`cargo test -p guard --lib ui`): wrong Host, missing or foreign Origin, cross-site fetch, missing CSRF, one-time code and lockout, hostile text shown as plain text, helper refuses unknown IDs and changed plans, the UI offers no confirm route.
- One VM case (`GUARD_ONLY=ui test/guard-m2-fast.sh <guard-bin> ubuntu-24.04`): starts `guard ui`, checks the web process runs as `nobody`, loads every screen with curl, runs a real check, one fix (`kernel.sysctl`) and one undo, and compares `/etc/sysctl.d` before and after.
