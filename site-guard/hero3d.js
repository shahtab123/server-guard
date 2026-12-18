import * as THREE from "three";
import { RoomEnvironment } from "./vendor/RoomEnvironment.js";
import { RoundedBoxGeometry } from "./vendor/RoundedBoxGeometry.js";

const cv = document.getElementById("scene");
const hero = document.getElementById("hero");
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;

let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas: cv, antialias: true, alpha: true }); }
catch { document.documentElement.classList.add("nogl"); }

if (renderer) {
  const C = { primary: 0x4f7a2e, leaf: 0x9db98a, accent: 0xd98e3b, ink: 0x1b2414, cream: 0xfbfcf5 };
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  renderer.setClearColor(0x000000, 0);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;

  const scene = new THREE.Scene();
  const pm = new THREE.PMREMGenerator(renderer);
  scene.environment = pm.fromScene(new RoomEnvironment(), 0.04).texture; scene.environmentIntensity = 0.55;
  const camera = new THREE.PerspectiveCamera(30, 1, 0.1, 60);
  const key = new THREE.DirectionalLight(0xfff1dc, 1.6); key.position.set(4, 6, 6); scene.add(key);

  const group = new THREE.Group(); scene.add(group);
  const spin = new THREE.Group(); group.add(spin);

  // ---- shield body (extruded, bevelled, glossy)
  function shape(s) {
    const sh = new THREE.Shape();
    sh.moveTo(0, 1.25 * s);
    sh.bezierCurveTo(0.45 * s, 1.05 * s, 0.8 * s, 1.12 * s, 1.05 * s, 1.12 * s);
    sh.lineTo(1.05 * s, 0.15 * s);
    sh.bezierCurveTo(1.05 * s, -0.6 * s, 0.55 * s, -1.0 * s, 0, -1.4 * s);
    sh.bezierCurveTo(-0.55 * s, -1.0 * s, -1.05 * s, -0.6 * s, -1.05 * s, 0.15 * s);
    sh.lineTo(-1.05 * s, 1.12 * s);
    sh.bezierCurveTo(-0.8 * s, 1.12 * s, -0.45 * s, 1.05 * s, 0, 1.25 * s);
    return sh;
  }
  const bodyGeo = new THREE.ExtrudeGeometry(shape(1), { depth: 0.34, bevelEnabled: true, bevelThickness: 0.16, bevelSize: 0.15, bevelSegments: 14, curveSegments: 48 });
  bodyGeo.center();
  const body = new THREE.Mesh(bodyGeo, new THREE.MeshPhysicalMaterial({ color: 0x3a6320, roughness: 0.3, metalness: 0, clearcoat: 1, clearcoatRoughness: 0.12, sheen: 0.4, sheenColor: new THREE.Color(C.leaf) }));
  spin.add(body);

  const plateGeo = new THREE.ExtrudeGeometry(shape(0.74), { depth: 0.05, bevelEnabled: true, bevelThickness: 0.05, bevelSize: 0.05, bevelSegments: 8, curveSegments: 48 });
  plateGeo.center();
  const plate = new THREE.Mesh(plateGeo, new THREE.MeshPhysicalMaterial({ color: C.cream, roughness: 0.4, clearcoat: 0.6, clearcoatRoughness: 0.3 }));
  plate.position.set(0, -0.02, 0.36); spin.add(plate);

  // ---- check mark
  const orangeMat = new THREE.MeshPhysicalMaterial({ color: C.accent, roughness: 0.25, clearcoat: 1, clearcoatRoughness: 0.1 });
  const path = new THREE.CatmullRomCurve3([new THREE.Vector3(-0.4, -0.02, 0), new THREE.Vector3(-0.1, -0.33, 0), new THREE.Vector3(0.45, 0.28, 0)], false, "catmullrom", 0.05);
  const check = new THREE.Mesh(new THREE.TubeGeometry(path, 48, 0.1, 20), orangeMat);
  check.position.set(0, -0.02, 0.5); spin.add(check);
  [path.getPoint(0), path.getPoint(1)].forEach((p) => { const c = new THREE.Mesh(new THREE.SphereGeometry(0.1, 20, 20), orangeMat); c.position.set(p.x, p.y - 0.02, 0.5); spin.add(c); });

  // ---- floating blocks and beads
  const mats = [C.cream, C.leaf, C.accent, C.primary, C.cream].map((c) => new THREE.MeshPhysicalMaterial({ color: c, roughness: 0.3, clearcoat: 0.7, clearcoatRoughness: 0.2 }));
  const floaters = [];
  [[0.34, 2.15, 0.2, 0.5], [0.26, 2.7, -0.5, 0.35], [0.42, 2.45, 2.1, 0.28], [0.22, 1.95, 3.6, 0.6], [0.3, 3.0, 4.6, 0.32], [0.2, 2.3, 5.5, 0.45]].forEach(([s, r, ph, sp], i) => {
    const m = new THREE.Mesh(new RoundedBoxGeometry(s, s, s, 6, s * 0.28), mats[i % mats.length]);
    group.add(m); floaters.push({ m, r, ph, sp, y: (i % 2 ? 1 : -1) * (0.25 + i * 0.12), kind: "box" });
  });
  [[0.12, 1.7, 1.0, 0.7], [0.09, 2.9, 2.8, 0.5], [0.14, 2.0, 4.1, 0.55]].forEach(([s, r, ph, sp], i) => {
    const m = new THREE.Mesh(new THREE.SphereGeometry(s, 24, 24), new THREE.MeshPhysicalMaterial({ color: i === 1 ? C.primary : C.accent, roughness: 0.2, clearcoat: 1 }));
    group.add(m); floaters.push({ m, r, ph, sp, y: 0.9 - i * 0.7, kind: "bead" });
  });
  const ring = new THREE.Mesh(new THREE.TorusGeometry(2.05, 0.018, 12, 200), new THREE.MeshBasicMaterial({ color: C.ink, transparent: true, opacity: 0.18 }));
  ring.rotation.x = Math.PI / 2.25; group.add(ring);

  // ---- soft floor shadow
  const sc = document.createElement("canvas"); sc.width = sc.height = 128;
  const g = sc.getContext("2d"); const gr = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  gr.addColorStop(0, "rgba(27,36,20,.42)"); gr.addColorStop(1, "rgba(27,36,20,0)"); g.fillStyle = gr; g.fillRect(0, 0, 128, 128);
  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(4.4, 4.4), new THREE.MeshBasicMaterial({ map: new THREE.CanvasTexture(sc), transparent: true, depthWrite: false }));
  shadow.rotation.x = -Math.PI / 2; shadow.position.y = -2.35; scene.add(shadow);

  // ---- layout, input, loop
  let tx = 0, ty = 0, mx = 0, my = 0, drag = false, lastX = 0, dragY = 0, vel = 0, visible = true, t = 0, last = performance.now();
  function resize() {
    const w = cv.clientWidth, h = cv.clientHeight;
    renderer.setSize(w, h, false); camera.aspect = w / h;
    camera.position.set(0, 0.5, camera.aspect < 0.9 ? 12.5 : 8.6); camera.lookAt(0, -0.1, 0);
    camera.updateProjectionMatrix(); if (reduce) renderer.render(scene, camera);
  }
  addEventListener("resize", resize); resize();
  addEventListener("pointermove", (e) => { mx = (e.clientX / innerWidth - 0.5) * 2; my = (e.clientY / innerHeight - 0.5) * 2; if (drag) { dragY += (e.clientX - lastX) * 0.012; vel = (e.clientX - lastX) * 0.012; lastX = e.clientX; } }, { passive: true });
  cv.addEventListener("pointerdown", (e) => { drag = true; lastX = e.clientX; cv.setPointerCapture(e.pointerId); cv.style.cursor = "grabbing"; });
  const up = () => { drag = false; cv.style.cursor = "grab"; };
  cv.addEventListener("pointerup", up); cv.addEventListener("pointercancel", up);
  new IntersectionObserver((en) => { visible = en[0].isIntersecting; }).observe(hero);

  function tick() {
    const now = performance.now(), dt = Math.min((now - last) / 1000, 0.05); last = now; t += dt;
    tx += (mx - tx) * 0.05; ty += (my - ty) * 0.05;
    if (!drag) { dragY += vel; vel *= 0.94; }
    const bob = Math.sin(t * 1.3) * 0.12;
    group.position.y = bob;
    spin.rotation.y = Math.sin(t * 0.5) * 0.35 + tx * 0.5 + dragY;
    spin.rotation.x = ty * 0.22 - 0.05;
    spin.rotation.z = Math.sin(t * 0.7) * 0.03;
    floaters.forEach((f) => {
      const a = t * f.sp + f.ph;
      f.m.position.set(Math.cos(a) * f.r * 0.8, f.y + Math.sin(t * 0.9 + f.ph) * 0.18, Math.sin(a) * f.r * 0.55);
      if (f.kind === "box") { f.m.rotation.x = t * 0.5 + f.ph; f.m.rotation.y = t * 0.35; }
    });
    ring.rotation.z = t * 0.1;
    shadow.scale.setScalar(1 - bob * 0.6); shadow.material.opacity = 0.9 - bob * 0.8;
  }
  function loop() { requestAnimationFrame(loop); if (!visible) return; tick(); renderer.render(scene, camera); }
  if (reduce) { tick(); renderer.render(scene, camera); } else loop();
}
