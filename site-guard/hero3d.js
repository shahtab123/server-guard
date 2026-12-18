import * as THREE from "three";
import { RoomEnvironment } from "./vendor/RoomEnvironment.js";
import { RoundedBoxGeometry } from "./vendor/RoundedBoxGeometry.js";

const cv = document.getElementById("scene");
const stage = document.getElementById("stage");
const hero = document.getElementById("hero");
const scEl = document.getElementById("sc"), stEl = document.getElementById("st");
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;

let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas: cv, antialias: true, alpha: true }); }
catch { document.documentElement.classList.add("nogl"); }

if (renderer) {
  const C = { cream: 0xfbfcf5 };
  const IDLE = new THREE.Color(0xc9d1bd), OK = new THREE.Color(0x55b02c), BAD = new THREE.Color(0xe8902f);
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  renderer.setClearColor(0x000000, 0);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  const scene = new THREE.Scene();
  const pm = new THREE.PMREMGenerator(renderer);
  scene.environment = pm.fromScene(new RoomEnvironment(), 0.04).texture; scene.environmentIntensity = 0.55;
  const camera = new THREE.PerspectiveCamera(27, 1, 0.1, 80);
  const key = new THREE.DirectionalLight(0xfff1dc, 1.5); key.position.set(5, 8, 6); scene.add(key);

  const group = new THREE.Group(); scene.add(group);
  const tilt = new THREE.Group(); group.add(tilt);

  // five server units, bottom to top. Units 1, 3 and 4 have a problem in this example.
  const UNITS = [
    { name: "Firewall is on", bad: false },
    { name: "Password login is on", bad: true, fixed: "Key-only login" },
    { name: "Automatic updates on", bad: false },
    { name: "Port 6379 open to the internet", bad: true, fixed: "Port closed" },
    { name: "Secret file readable by others", bad: true, fixed: "Locked to its owner" },
  ];
  const slabGeo = new RoundedBoxGeometry(3.5, 0.52, 2.1, 6, 0.12);
  const slabMat = new THREE.MeshPhysicalMaterial({ color: C.cream, roughness: 0.32, clearcoat: 0.8, clearcoatRoughness: 0.18 });
  const darkMat = new THREE.MeshStandardMaterial({ color: 0x8a9a78, roughness: 0.5 });
  const trayMat = new THREE.MeshPhysicalMaterial({ color: 0x3b4d2e, roughness: 0.45, clearcoat: 0.4 });
  const units = UNITS.map((u) => {
    const g = new THREE.Group(); tilt.add(g);
    g.add(new THREE.Mesh(slabGeo, slabMat));
    const panel = new THREE.Mesh(new RoundedBoxGeometry(3.25, 0.38, 0.06, 4, 0.025), new THREE.MeshPhysicalMaterial({ color: 0x1f2a16, roughness: 0.35, clearcoat: 0.6 })); panel.position.set(0, 0.0, 1.07); g.add(panel);
    for (let k = 0; k < 7; k++) { const v = new THREE.Mesh(new THREE.BoxGeometry(0.035, 0.24, 0.02), darkMat); v.position.set(-1.45 + k * 0.1, 0.02, 1.1); g.add(v); }
    [-0.25, 0.4].forEach((x) => { const t = new THREE.Mesh(new RoundedBoxGeometry(0.55, 0.26, 0.04, 4, 0.02), trayMat); t.position.set(x, 0.02, 1.1); g.add(t); });
    const barMat = new THREE.MeshStandardMaterial({ color: 0xffffff, emissive: IDLE.clone(), emissiveIntensity: 1.0, roughness: 0.4 });
    const bar = new THREE.Mesh(new RoundedBoxGeometry(2.9, 0.07, 0.03, 3, 0.015), barMat); bar.position.set(0, -0.17, 1.115); g.add(bar);
    const ledMat = new THREE.MeshStandardMaterial({ color: 0xffffff, emissive: IDLE.clone(), emissiveIntensity: 1.6 });
    const led = new THREE.Mesh(new THREE.SphereGeometry(0.075, 20, 20), ledMat); led.position.set(1.4, 0.05, 1.115); g.add(led);
    const anchor = new THREE.Object3D(); anchor.position.set(1.8, 0, 0.6); g.add(anchor);
    return { g, barMat, ledMat, anchor, bad: u.bad, mix: IDLE.clone() };
  });
  units.forEach((u, i) => { u.g.position.y = (i - 2) * 0.82; });

  // scan plane
  const planeMat = new THREE.MeshBasicMaterial({ color: 0x55b02c, transparent: true, opacity: 0.2, side: THREE.DoubleSide, depthWrite: false });
  const plane = new THREE.Mesh(new THREE.BoxGeometry(4.6, 0.02, 3.0), planeMat); tilt.add(plane);
  const edge = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(4.6, 0.02, 3.0)), new THREE.LineBasicMaterial({ color: 0x3f8f22 })); plane.add(edge);

  // floor shadow
  const sc = document.createElement("canvas"); sc.width = sc.height = 128;
  const g2 = sc.getContext("2d"); const gr = g2.createRadialGradient(64, 64, 0, 64, 64, 64);
  gr.addColorStop(0, "rgba(27,36,20,.4)"); gr.addColorStop(1, "rgba(27,36,20,0)"); g2.fillStyle = gr; g2.fillRect(0, 0, 128, 128);
  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(7, 5), new THREE.MeshBasicMaterial({ map: new THREE.CanvasTexture(sc), transparent: true, depthWrite: false }));
  shadow.rotation.x = -Math.PI / 2; shadow.position.y = -2.55; scene.add(shadow);

  // labels
  const labs = UNITS.map(() => {
    const el = document.createElement("div"); el.className = "lab"; el.dataset.s = "ok";
    el.innerHTML = "<i></i><span></span>"; stage.appendChild(el); return el;
  });

  const T = 14, Y0 = -2.0, Y1 = 2.0;
  const smooth = (x) => x * x * (3 - 2 * x);
  let perfT = 0;
  function setState(u, i, s) { // 0 idle, 1 scanned, 2 fixed
    const target = s === 0 ? IDLE : s === 1 ? (u.bad ? BAD : OK) : OK;
    u.mix.lerp(target, 0.18);
    u.barMat.emissive.copy(u.mix); u.ledMat.emissive.copy(u.mix);
    u.ledMat.emissiveIntensity = s === 1 && u.bad ? 1.6 + Math.sin(perfT * 8) * 0.9 : 1.6;
    const el = labs[i];
    el.classList.toggle("on", s > 0);
    el.dataset.s = s === 1 && u.bad ? "issue" : "ok";
    const txt = s === 2 && u.bad ? UNITS[i].fixed : UNITS[i].name;
    const sp = el.lastChild; if (sp.textContent !== txt) sp.textContent = txt;
  }
  function timeline(t) {
    const k = t % T;
    const py = k < 4.2 ? Y0 + (Y1 - Y0) * smooth(k / 4.2) : Y1;
    plane.position.y = py;
    planeMat.opacity = k < 4.6 ? 0.2 : Math.max(0, 0.2 - (k - 4.6) * 0.15);
    edge.visible = k < 5;
    let issues = 0, fixedN = 0, scanned = 0;
    units.forEach((u, i) => {
      const uy = (i - 2) * 0.82;
      let s = 0;
      if (k < 12.5) {
        if (py >= uy - 0.1 && k >= 0.05) { s = 1; scanned++; }
        if (u.bad && k >= 7 + issues * 0.9) s = 2;
      }
      if (u.bad) { if (s === 2) fixedN++; issues++; }
      setState(u, i, s);
    });
    const idle = k < 0.5 || k >= 12.5;
    scEl.textContent = idle ? "—" : String(Math.min(52 + scanned * 2 + fixedN * 11, 95));
    stEl.textContent = idle ? "Ready" : k < 4.4 ? "Scanning…" : k < 7 ? "3 findings" : fixedN < 3 ? "Fixing, undo ready…" : "All clear";
  }

  // layout and input
  let tx = 0, ty = 0, mx = 0, my = 0, drag = false, lastX = 0, dragY = 0, vel = 0, visible = true, t = 0, last = performance.now();
  const v3 = new THREE.Vector3();
  function resize() {
    const w = cv.clientWidth, h = cv.clientHeight;
    renderer.setSize(w, h, false); camera.aspect = w / h;
    const narrow = camera.aspect < 1.1;
    camera.position.set(0, narrow ? 3.2 : 2.6, narrow ? 17 : 13.4); camera.lookAt(0, -0.1, 0);
    camera.updateProjectionMatrix();
  }
  addEventListener("resize", resize); resize();
  addEventListener("pointermove", (e) => { mx = (e.clientX / innerWidth - 0.5) * 2; my = (e.clientY / innerHeight - 0.5) * 2; if (drag) { dragY += (e.clientX - lastX) * 0.01; vel = (e.clientX - lastX) * 0.01; lastX = e.clientX; } }, { passive: true });
  cv.addEventListener("pointerdown", (e) => { drag = true; lastX = e.clientX; cv.setPointerCapture(e.pointerId); cv.style.cursor = "grabbing"; });
  const up = () => { drag = false; cv.style.cursor = "grab"; };
  cv.addEventListener("pointerup", up); cv.addEventListener("pointercancel", up);
  new IntersectionObserver((en) => { visible = en[0].isIntersecting; }).observe(hero);

  function placeLabels() {
    const w = cv.clientWidth, h = cv.clientHeight;
    units.forEach((u, i) => {
      u.anchor.getWorldPosition(v3); v3.project(camera);
      const x = (v3.x * 0.5 + 0.5) * w, y = (-v3.y * 0.5 + 0.5) * h;
      labs[i].style.transform = `translate(${Math.round(x + 34)}px, ${Math.round(y - 18)}px)`;
    });
  }
  function tick() {
    const now = performance.now(), dt = Math.min((now - last) / 1000, 0.05); last = now; t += dt; perfT = t;
    tx += (mx - tx) * 0.05; ty += (my - ty) * 0.05;
    if (!drag) { dragY += vel; vel *= 0.94; }
    group.rotation.y = 0.62 + tx * 0.25 + dragY;
    group.rotation.x = ty * 0.06;
    group.position.y = Math.sin(t * 1.1) * 0.06;
    timeline(t);
    placeLabels();
  }
  function loop() { requestAnimationFrame(loop); if (!visible) return; tick(); renderer.render(scene, camera); }
  if (reduce) { t = 10; for (let i = 0; i < 40; i++) { perfT = t; timeline(t); } tick(); renderer.render(scene, camera); addEventListener("resize", () => { resize(); placeLabels(); renderer.render(scene, camera); }); }
  else loop();
}
