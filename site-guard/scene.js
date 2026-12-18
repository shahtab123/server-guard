import * as THREE from "./vendor/three.module.js";

const cv = document.getElementById("scene");
const hero = document.getElementById("hero");
const counter = document.getElementById("blocked");
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;

let renderer;
try {
  renderer = new THREE.WebGLRenderer({ canvas: cv, antialias: true, alpha: true, powerPreference: "high-performance" });
} catch {
  document.documentElement.classList.add("nogl");
}

if (renderer) {
  const P = { primary: 0x4f7a2e, leaf: 0x9db98a, accent: 0xd98e3b, deep: 0x1b2414, cream: 0xf2f4e8 };
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.15;
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
  const root = new THREE.Group();
  scene.add(root);

  scene.add(new THREE.AmbientLight(0xcfe0c0, 0.55));
  const key = new THREE.DirectionalLight(P.accent, 2.6); key.position.set(6, 5, 4); scene.add(key);
  const fill = new THREE.DirectionalLight(P.leaf, 1.4); fill.position.set(-6, 2, -3); scene.add(fill);
  const coreLight = new THREE.PointLight(P.primary, 40, 12); root.add(coreLight);

  // ---- core: faceted crystal + inner spark + wire cage
  const core = new THREE.Mesh(
    new THREE.IcosahedronGeometry(1.05, 1),
    new THREE.MeshStandardMaterial({ color: P.primary, flatShading: true, metalness: 0.35, roughness: 0.3, emissive: 0x1d3a0e, emissiveIntensity: 0.9 })
  );
  root.add(core);
  const spark = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), new THREE.MeshStandardMaterial({ color: P.accent, emissive: P.accent, emissiveIntensity: 1.6, flatShading: true }));
  root.add(spark);
  const cage = new THREE.LineSegments(new THREE.WireframeGeometry(new THREE.IcosahedronGeometry(1.55, 1)), new THREE.LineBasicMaterial({ color: P.leaf, transparent: true, opacity: 0.55 }));
  root.add(cage);

  // ---- shield: fresnel sphere with a lat/long grid and ripples where attacks land
  const hits = Array.from({ length: 8 }, () => new THREE.Vector4(0, 0, 1, -100));
  const shieldMat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, side: THREE.FrontSide,
    uniforms: { time: { value: 0 }, hits: { value: hits }, cA: { value: new THREE.Color(P.leaf) }, cB: { value: new THREE.Color(P.accent) } },
    vertexShader: `varying vec3 vPos;varying vec3 vN;varying vec3 vV;varying vec2 vUv;
      void main(){vPos=position;vUv=uv;vN=normalize(normalMatrix*normal);vec4 mv=modelViewMatrix*vec4(position,1.0);vV=-mv.xyz;gl_Position=projectionMatrix*mv;}`,
    fragmentShader: `varying vec3 vPos;varying vec3 vN;varying vec3 vV;varying vec2 vUv;
      uniform float time;uniform vec4 hits[8];uniform vec3 cA;uniform vec3 cB;
      void main(){
        vec3 n=normalize(vN);vec3 v=normalize(vV);
        float f=pow(1.0-abs(dot(n,v)),2.4);
        vec2 g=abs(fract(vUv*vec2(40.0,20.0))-0.5);
        float lines=smoothstep(0.46,0.5,max(g.x,g.y));
        vec3 d=normalize(vPos);float rip=0.0;
        for(int i=0;i<8;i++){vec4 h=hits[i];float age=time-h.w;
          if(age>0.0&&age<2.6){float ang=acos(clamp(dot(d,h.xyz),-1.0,1.0));
            rip+=exp(-pow((ang-age*1.5)*8.0,2.0))*(1.0-age/2.6)+exp(-ang*5.0)*exp(-age*3.5)*1.4;}}
        rip=clamp(rip,0.0,1.6);
        vec3 col=mix(cA,cB,clamp(rip,0.0,1.0));
        float a=f*0.5+lines*(0.10+f*0.5)+rip*0.8;
        gl_FragColor=vec4(col*(1.0+rip),clamp(a,0.0,1.0));}`
  });
  const shield = new THREE.Mesh(new THREE.SphereGeometry(2.35, 72, 48), shieldMat);
  root.add(shield);

  // ---- orbit rings with satellites
  const rings = [];
  [[3.15, 0.3, 0.2, 0.22], [3.45, 1.2, -0.5, -0.16], [3.8, -0.7, 0.9, 0.1]].forEach(([r, rx, rz, sp], i) => {
    const g = new THREE.Group(); g.rotation.set(rx, 0, rz);
    g.add(new THREE.Mesh(new THREE.TorusGeometry(r, 0.012, 8, 220), new THREE.MeshBasicMaterial({ color: i === 1 ? P.accent : P.leaf, transparent: true, opacity: 0.55 })));
    for (let k = 0; k < 4 - (i === 2 ? 1 : 0); k++) {
      const a = (k / 4) * Math.PI * 2 + i;
      const s = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.16, 0.16), new THREE.MeshStandardMaterial({ color: P.cream, emissive: i === 1 ? P.accent : P.leaf, emissiveIntensity: 0.9, metalness: 0.4, roughness: 0.3 }));
      s.position.set(Math.cos(a) * r, Math.sin(a) * r, 0); g.add(s);
    }
    rings.push({ g, sp }); root.add(g);
  });

  // ---- server towers on a platform, linked to the core with data pulses
  const platform = new THREE.Group(); platform.position.y = -3.3; root.add(platform);
  const lineMat = new THREE.LineBasicMaterial({ color: P.leaf, transparent: true, opacity: 0.3 });
  [2.2, 3.6, 5.0, 6.4].forEach((r) => {
    const pts = []; for (let i = 0; i <= 128; i++) { const a = (i / 128) * Math.PI * 2; pts.push(new THREE.Vector3(Math.cos(a) * r, 0, Math.sin(a) * r)); }
    platform.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), lineMat));
  });
  for (let i = 0; i < 24; i++) { const a = (i / 24) * Math.PI * 2; platform.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(Math.cos(a) * 2.2, 0, Math.sin(a) * 2.2), new THREE.Vector3(Math.cos(a) * 6.4, 0, Math.sin(a) * 6.4)]), lineMat)); }
  const pulses = [];
  const towerMat = new THREE.MeshStandardMaterial({ color: 0x2c3d1d, metalness: 0.5, roughness: 0.4 });
  const edgeMat = new THREE.LineBasicMaterial({ color: P.leaf, transparent: true, opacity: 0.8 });
  const ledMat = new THREE.MeshBasicMaterial({ color: P.accent });
  for (let i = 0; i < 7; i++) {
    const a = (i / 7) * Math.PI * 2 + 0.3, r = 4.3;
    const t = new THREE.Group(); t.position.set(Math.cos(a) * r, 0, Math.sin(a) * r);
    const h = 0.7 + (i % 3) * 0.35;
    const body = new THREE.Mesh(new THREE.BoxGeometry(0.5, h, 0.5), towerMat); body.position.y = h / 2; t.add(body);
    const e = new THREE.LineSegments(new THREE.EdgesGeometry(body.geometry), edgeMat); e.position.copy(body.position); t.add(e);
    for (let k = 0; k < Math.floor(h / 0.22); k++) { const led = new THREE.Mesh(new THREE.BoxGeometry(0.34, 0.03, 0.02), ledMat); led.position.set(0, 0.14 + k * 0.22, 0.26); t.add(led); }
    t.lookAt(0, 0, 0); platform.add(t);
    const from = new THREE.Vector3(t.position.x, platform.position.y + h + 0.1, t.position.z);
    const lk = new THREE.Line(new THREE.BufferGeometry().setFromPoints([from, new THREE.Vector3(0, 0, 0)]), new THREE.LineBasicMaterial({ color: P.leaf, transparent: true, opacity: 0.22 }));
    root.add(lk);
    const p = new THREE.Mesh(new THREE.SphereGeometry(0.06, 10, 10), new THREE.MeshBasicMaterial({ color: P.cream }));
    root.add(p); pulses.push({ p, from, off: i / 7 });
  }

  // ---- attack streaks: they fly in, hit the shield, ripple, and bounce away
  const Z = new THREE.Vector3(0, 0, 1);
  const packets = [];
  const streakGeo = new THREE.CylinderGeometry(0.012, 0.035, 0.55, 6, 1); streakGeo.rotateX(Math.PI / 2);
  let blocked = 0, hitIdx = 0, time = 0;
  function spawn(p, initial) {
    const d = new THREE.Vector3(Math.random() - 0.5, (Math.random() - 0.35) * 0.9, Math.random() - 0.5).normalize();
    p.pos.copy(d).multiplyScalar(initial ? 3 + Math.random() * 8 : 9 + Math.random() * 3);
    p.dir.copy(d).negate(); p.out = false; p.life = 1; p.speed = 2.2 + Math.random() * 2.2;
    p.mesh.material.color.setHex(P.accent); p.mesh.scale.set(1, 1, 1);
  }
  for (let i = 0; i < 26; i++) {
    const mesh = new THREE.Mesh(streakGeo, new THREE.MeshBasicMaterial({ color: P.accent, transparent: true }));
    root.add(mesh);
    const p = { mesh, pos: new THREE.Vector3(), dir: new THREE.Vector3(), out: false, life: 1, speed: 3 };
    spawn(p, true); packets.push(p);
  }

  // ---- dust
  const N = 1100, pos = new Float32Array(N * 3);
  for (let i = 0; i < N; i++) { const r = 5 + Math.random() * 12, a = Math.random() * 6.283, b = Math.acos(2 * Math.random() - 1); pos[i * 3] = r * Math.sin(b) * Math.cos(a); pos[i * 3 + 1] = r * Math.cos(b) * 0.7; pos[i * 3 + 2] = r * Math.sin(b) * Math.sin(a); }
  const dustGeo = new THREE.BufferGeometry(); dustGeo.setAttribute("position", new THREE.BufferAttribute(pos, 3));
  const dust = new THREE.Points(dustGeo, new THREE.PointsMaterial({ color: P.leaf, size: 0.035, transparent: true, opacity: 0.55, sizeAttenuation: true, depthWrite: false }));
  scene.add(dust);

  // ---- layout, input, loop
  let mx = 0, my = 0, tx = 0, ty = 0, scrollP = 0, visible = true;
  function resize() {
    const w = cv.clientWidth, h = cv.clientHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    const wide = camera.aspect > 1.15;
    camera.position.set(0, wide ? 0.4 : 0.2, wide ? 11.5 : 17);
    root.position.x = wide ? 2.6 : 0; root.position.y = wide ? 0.2 : -4.2;
    camera.lookAt(0, 0, 0); camera.updateProjectionMatrix();
  }
  addEventListener("resize", resize); resize();
  addEventListener("pointermove", (e) => { mx = (e.clientX / innerWidth - 0.5) * 2; my = (e.clientY / innerHeight - 0.5) * 2; }, { passive: true });
  addEventListener("scroll", () => { scrollP = Math.min(1, scrollY / (hero.offsetHeight * 0.9)); }, { passive: true });
  new IntersectionObserver((en) => { visible = en[0].isIntersecting; }).observe(hero);

  let last = performance.now();
  function tick() {
    const nowT = performance.now(); const dt = Math.min((nowT - last) / 1000, 0.05); last = nowT; time += dt;
    shieldMat.uniforms.time.value = time;
    tx += (mx - tx) * 0.05; ty += (my - ty) * 0.05;
    root.rotation.y = time * 0.12 + tx * 0.5 - scrollP * 1.2;
    root.rotation.x = ty * 0.18 + scrollP * 0.3;
    core.rotation.y = time * 0.4; core.rotation.x = time * 0.23;
    spark.rotation.y = -time * 0.9; spark.rotation.z = time * 0.6;
    const pulse = 1 + Math.sin(time * 2.1) * 0.04; core.scale.setScalar(pulse);
    cage.rotation.y = -time * 0.18; cage.rotation.z = time * 0.07;
    rings.forEach((r, i) => { r.g.rotation.z += r.sp * dt; r.g.rotation.y += (i === 1 ? 0.05 : -0.03) * dt; });
    platform.rotation.y = time * 0.05;
    dust.rotation.y = time * 0.01;
    pulses.forEach((o) => { const u = (time * 0.35 + o.off) % 1; o.p.position.lerpVectors(o.from, new THREE.Vector3(0, 0, 0), u); o.p.scale.setScalar(Math.sin(u * Math.PI) + 0.2); });
    packets.forEach((p) => {
      p.pos.addScaledVector(p.dir, p.speed * (p.out ? 1.5 : 1) * dt);
      const r = p.pos.length();
      if (!p.out && r <= 2.38) {
        const d = p.pos.clone().normalize(); hits[hitIdx].set(d.x, d.y, d.z, time); hitIdx = (hitIdx + 1) % 8;
        blocked++; if (counter) counter.textContent = blocked.toLocaleString("en-US");
        p.out = true; p.dir.copy(d).add(new THREE.Vector3((Math.random() - 0.5) * 0.9, (Math.random() - 0.5) * 0.9, (Math.random() - 0.5) * 0.9)).normalize();
        p.mesh.material.color.setHex(P.leaf);
      }
      if (p.out) { p.life -= dt * 0.9; p.mesh.material.opacity = Math.max(p.life, 0); if (p.life <= 0) spawn(p, false); } else p.mesh.material.opacity = 1;
      p.mesh.position.copy(p.pos); p.mesh.quaternion.setFromUnitVectors(Z, p.dir);
    });
    camera.position.z += ((((camera.aspect > 1.15) ? 11.5 : 17) + scrollP * 5) - camera.position.z) * 0.08;
    cv.style.opacity = String(1 - scrollP * 0.9);
  }
  function loop() { requestAnimationFrame(loop); if (!visible) return; tick(); renderer.render(scene, camera); }
  if (reduce) { for (let i = 0; i < 40; i++) tick(); renderer.render(scene, camera); addEventListener("resize", () => renderer.render(scene, camera)); }
  else loop();
}
