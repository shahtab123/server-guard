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
  const grid = document.getElementById("tools");
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  grid.innerHTML = TOOLS.map(([n, l, d, s]) => `<article class="tool" data-l="${l}"><span class="badge ${l}">${LABEL[l]}</span><h3>${esc(n)}</h3><p>${esc(d)}</p><span class="src">${esc(s)}</span></article>`).join("");
  document.getElementById("count").textContent = TOOLS.length;

  document.querySelectorAll(".chip").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach((x) => x.setAttribute("aria-pressed", x === b));
    const f = b.dataset.f;
    grid.querySelectorAll(".tool").forEach((t) => t.classList.toggle("hide", f !== "all" && t.dataset.l !== f));
  }));

  document.querySelectorAll(".copy").forEach((b) => b.addEventListener("click", async () => {
    const txt = b.closest(".cmd").dataset.copy;
    try { await navigator.clipboard.writeText(txt); b.textContent = "Copied"; } catch { b.textContent = "Select it"; }
    setTimeout(() => (b.textContent = "Copy"), 1500);
  }));

  const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), { threshold: 0.12 });
  document.querySelectorAll("[data-r]").forEach((el) => io.observe(el));
})();
