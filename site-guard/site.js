(() => {
  const TOOLS = [
    ["Safe login","must","Turns off passwords and root for SSH, so only keys get in.","built into Guard"],
    ["Firewall","must","Blocks every incoming port you did not allow. Your SSH port stays open.","built into Guard"],
    ["Automatic security updates","must","Installs Linux security updates by itself.","built into Guard"],
    ["Admin account","must","Sets up a normal admin user so you do not log in as root.","built into Guard"],
    ["Block password guessing","must","Bans addresses that fail to log in again and again.","built into Guard"],
    ["Close open databases and admin panels","must","Closes database and admin ports the internet can reach. Check from your own computer with guard outside.","built into Guard"],
    ["Fix flaws being attacked right now","must","Flags installed software with a flaw attackers are using this week (CISA KEV list).","CISA KEV"],
    ["Protect secrets and .env files","must","Finds passwords and keys other users can read and locks them to their owner. You see the list first, and can put it back.","built into Guard"],
    ["Encrypted backups","must","Backs up to a folder on this machine, encrypted, and proves every week that a file can really be restored.","add-on: restic"],
    ["Hardened network settings","optional","Safer kernel network settings against spoofing and redirects.","built into Guard"],
    ["Tighten scheduled jobs and SSH key lists","optional","Finds cron files and authorized_keys lists other users can edit, and removes that right.","built into Guard"],
    ["Alerts to your phone","optional","A new login, a new open port, a full disk or high CPU, sent to ntfy, Telegram or a webhook.","ntfy, Telegram, webhook"],
    ["Fake-secret decoys","optional","Fake keys and files that raise an alarm the moment someone touches them.","built into Guard"],
    ["Web shell watch","optional","Warns when a web server starts a shell, or a script appears in an upload folder.","built into Guard"],
    ["Secret and AI-setup scan","optional","Finds leaked keys and risky AI assistant setups, then tightens permissions with an undo.","built into Guard"],
    ["Code watch","optional","Warns when a package your project uses gets a known vulnerability. Off until you pick folders.","OSV"],
    ["Practice attacks (guard drill)","optional","Harmless tests that prove your decoys and alerts really work.","built into Guard"],
    ["Easy HTTPS for your app","optional","Your site on a real https address, certificate renewed by itself.","add-on: Caddy"],
    ["File change check","optional","A snapshot of your system files, so a hidden change cannot go unseen. It only reports.","add-on: AIDE"],
    ["Web firewall (Apache)","optional","Recognises common web attacks such as SQL injection. Starts in detect-only mode; nothing is blocked until you choose.","add-on: ModSecurity"],
    ["Hide SSH behind a private network","advanced","Closes SSH to the internet so only your private network can reach it.","WireGuard, Tailscale"],
    ["Hardware or passkey SSH keys","advanced","Your login key lives on a physical device and cannot be copied. Guard checks whether any key is hardware-backed.","FIDO2"],
    ["Lock outgoing traffic","advanced","Only ordinary ports may connect out, which stops many hacks from phoning home.","built into Guard"],
    ["Machine-speed alarm","advanced","Warns when a service account starts many shell or download commands in minutes, far faster than a person.","built into Guard"],
    ["Trap services","advanced","A fake open AI model server that only scanners and attackers touch.","built into Guard"],
    ["Block who uses the trap","advanced","Refuses new connections for 24 hours from an address that really used a trap. Never blocks your own session.","built into Guard"],
    ["Container watch","advanced","Alerts when a container appears that was not there before, or a name starts using another image.","built into Guard"],
    ["Shared attacker blocklist","advanced","Blocks addresses other servers already caught attacking.","add-on: CrowdSec"],
    ["Temporary access keys","advanced","SSH keys that expire by themselves, and a list of who can log in.","built into Guard"],
    ["Rebuild file (guard.toml)","advanced","Writes a file that sets up a fresh server like this one. Recovery after a hack is a rebuild.","built into Guard"],
    ["Compliance reports","advanced","Results grouped by area with matching SOC 2 and ISO 27001 names. A guide, not an audit.","CIS, SOC 2, ISO 27001"],
    ["Many servers from one file","advanced","One table for many servers, worst first. Guard holds no key to any other server.","built into Guard"],
    ["Emergency button","advanced","Saves evidence, then drops every incoming connection except yours.","built into Guard"],
    ["Tamper-evident history","advanced","Each history line carries a hash of the line before it, so an edit shows.","built into Guard"],
  ];
  const LABEL = { must: "Must", optional: "Optional", advanced: "Advanced" };
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const grid = document.getElementById("grid");
  const ORDER = [["must", "Must", "Leaving it open is a clear risk"], ["optional", "Optional", "Worth it on most servers"], ["advanced", "Advanced", "For people who know what they change"]];
  grid.innerHTML = ORDER.map(([l, name, sub]) => {
    const items = TOOLS.filter((t) => t[1] === l);
    return `<section class="tc ${l}" data-l="${l}"><header><b>${name}</b><span>${items.length}</span><small>${sub}</small></header>${items.map(([n, , d, s]) => `<details class="tl" data-s="${esc((n + " " + d + " " + s).toLowerCase())}"><summary>${esc(n)}</summary><p>${esc(d)}</p><span class="src">${esc(s)}</span></details>`).join("")}</section>`;
  }).join("");
  document.getElementById("count").textContent = TOOLS.length;

  let level = "all", text = "";
  function apply() {
    let shown = 0;
    grid.querySelectorAll(".tc").forEach((c) => {
      const lv = level === "all" || c.dataset.l === level; let n = 0;
      c.querySelectorAll(".tl").forEach((t) => { const ok = lv && (!text || t.dataset.s.includes(text)); t.classList.toggle("hide", !ok); if (ok) { n++; if (text) t.open = true; } else t.open = false; });
      if (!text) c.querySelectorAll(".tl").forEach((t) => { t.open = false; });
      c.classList.toggle("hide", !n); shown += n;
    });
    grid.classList.toggle("one", level !== "all");
    document.getElementById("none").style.display = shown ? "none" : "block";
  }
  document.querySelectorAll(".tchip").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tchip").forEach((x) => x.setAttribute("aria-pressed", x === b));
    level = b.dataset.f; apply();
  }));
  document.getElementById("q").addEventListener("input", (e) => { text = e.target.value.trim().toLowerCase(); apply(); });

  // install terminal
  const STEPS = [
    { t: "build", plain: "git clone https://github.com/shahtab123/server-guard guard && cd guard\nrustup target add x86_64-unknown-linux-musl\ncargo build --release -p guard --target x86_64-unknown-linux-musl",
      html: "<b>$</b> git clone https://github.com/shahtab123/server-guard guard &amp;&amp; cd guard\n<b>$</b> rustup target add x86_64-unknown-linux-musl\n<b>$</b> cargo build --release -p guard --target x86_64-unknown-linux-musl" },
    { t: "install", plain: "sudo install -m 0755 target/x86_64-unknown-linux-musl/release/guard /usr/local/bin/guard",
      html: "<i># copy the program to the server first, then:</i>\n<b>$</b> sudo install -m 0755 target/x86_64-unknown-linux-musl/release/guard /usr/local/bin/guard" },
    { t: "check", plain: "guard check\nsudo guard ui",
      html: "<b>$</b> guard check        <i># read-only, any user</i>\n<b>$</b> sudo guard ui      <i># prints a one-time link, listens on 127.0.0.1:7420</i>" },
    { t: "open the page", plain: "ssh -L 7420:127.0.0.1:7420 you@server",
      html: "<i># run this on your own computer,</i>\n<i># then open the link Guard printed</i>\n<b>$</b> ssh -L 7420:127.0.0.1:7420 you@server" },
    { t: "terminal only", plain: "guard plan\nsudo guard apply\nsudo guard confirm\nsudo guard undo --last\nsudo guard watch",
      html: "<b>$</b> guard plan              <i># what would change; nothing is written</i>\n<b>$</b> sudo guard apply        <i># shows the plan, asks, applies</i>\n<b>$</b> sudo guard confirm      <i># from a NEW SSH login, to keep SSH/firewall changes</i>\n<b>$</b> sudo guard undo --last  <i># restore the previous state</i>\n<b>$</b> sudo guard watch        <i># alerts</i>" },
  ];
  let cur = 0;
  const code = document.getElementById("code"), tt = document.getElementById("tt");
  function show(i) {
    cur = i; code.innerHTML = STEPS[i].html; tt.textContent = STEPS[i].t;
    document.querySelectorAll(".ixs").forEach((b, k) => { b.setAttribute("aria-selected", k === i); if (k === i) { document.getElementById("ix-h").textContent = b.dataset.h; document.getElementById("ix-d").textContent = b.dataset.d; document.getElementById("ix-n").textContent = "Step " + (i + 1) + " of 5"; } });
  }
  document.querySelectorAll(".ixs").forEach((b) => b.addEventListener("click", () => show(+b.dataset.t)));
  show(0);

  async function copy(btn, txt) {
    try { await navigator.clipboard.writeText(txt); btn.textContent = "Copied"; } catch { btn.textContent = "Select it"; }
    setTimeout(() => (btn.textContent = "Copy"), 1500);
  }
  document.getElementById("cp").addEventListener("click", (e) => copy(e.currentTarget, STEPS[cur].plain));
  document.getElementById("cp2").addEventListener("click", (e) => copy(e.currentTarget, document.getElementById("prompt").textContent));

  const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), { threshold: 0.1 });
  document.querySelectorAll("[data-r]").forEach((el) => io.observe(el));
})();

// hero example card: click rows to pick, Fix applies, Undo reverts
(() => {
  const win = document.getElementById("win"); if (!win) return;
  const rows = [...win.querySelectorAll(".find")], go = document.getElementById("go"), undo = document.getElementById("undo");
  const fg = document.getElementById("rfg"), grade = document.getElementById("grade"), title = document.getElementById("wtitle"), sub = document.getElementById("wsub");
  const picked = () => rows.filter((r) => r.getAttribute("aria-pressed") === "true").length;
  const grades = ["C", "B", "B", "A"];
  function paint(done) {
    const n = picked();
    go.textContent = done ? "Fixed" : n ? "Fix " + n + " selected" : "Pick something to fix"; go.disabled = done || !n;
    if (done) { fg.style.strokeDashoffset = "20"; grade.textContent = "A"; title.textContent = "All clear"; sub.textContent = "Backup saved. You can undo this."; return; }
    fg.style.strokeDashoffset = String(150 - n * 30 + (n === 3 ? 0 : 0)); grade.textContent = "C"; title.textContent = "3 problems found"; sub.textContent = n ? "Plan ready. Nothing changes until you press Fix." : "Pick what to fix. Nothing changes yet.";
  }
  rows.forEach((r) => r.addEventListener("click", () => { if (win.classList.contains("done")) return; r.setAttribute("aria-pressed", r.getAttribute("aria-pressed") === "true" ? "false" : "true"); paint(false); }));
  go.addEventListener("click", () => { if (!picked()) return; win.classList.add("done"); undo.disabled = false; go.disabled = true; go.textContent = "Fixed"; rows.forEach((r) => r.setAttribute("aria-pressed", "true")); paint(true); });
  undo.addEventListener("click", () => { win.classList.remove("done"); undo.disabled = true; go.disabled = false; paint(false); });
  paint(false);
})();

// mobile menu
(() => {
  const b = document.querySelector(".burger"), l = document.getElementById("links"); if (!b || !l) return;
  const set = (o) => { l.classList.toggle("open", o); b.setAttribute("aria-expanded", String(o)); };
  b.addEventListener("click", () => set(!l.classList.contains("open")));
  l.addEventListener("click", (e) => { if (e.target.closest("a")) set(false); });
})();

// highlight the nav link of the section on screen
(() => {
  const links = [...document.querySelectorAll(".links a")]; if (!links.length || !("IntersectionObserver" in window)) return;
  const map = new Map(); links.forEach((a) => { const s = document.querySelector(a.getAttribute("href")); if (s) map.set(s, a); });
  const io = new IntersectionObserver((en) => en.forEach((e) => { if (e.isIntersecting) { links.forEach((a) => a.classList.remove("on")); map.get(e.target).classList.add("on"); } }), { rootMargin: "-40% 0px -55% 0px" });
  map.forEach((_, s) => io.observe(s));
})();

// What it does: tab viewer
(() => {
  const tabs = [...document.querySelectorAll(".wf-tabs button")], panes = [...document.querySelectorAll(".wf-pane")], t = document.getElementById("wf-t");
  if (!tabs.length) return;
  const names = ["guard check", "guard fix --plan", "guard undo", "guard watch", "guard drill", "guard outside"];
  const pick = (i) => { tabs.forEach((b, k) => b.setAttribute("aria-selected", String(k === i))); panes.forEach((p, k) => { p.hidden = k !== i; }); t.textContent = names[i]; };
  tabs.forEach((b, i) => { b.addEventListener("click", () => pick(i)); b.addEventListener("keydown", (e) => { if (e.key === "ArrowDown" || e.key === "ArrowRight") { e.preventDefault(); const n = (i + 1) % tabs.length; pick(n); tabs[n].focus(); } if (e.key === "ArrowUp" || e.key === "ArrowLeft") { e.preventDefault(); const n = (i + tabs.length - 1) % tabs.length; pick(n); tabs[n].focus(); } }); });
})();
