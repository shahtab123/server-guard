/* Halftone 3D hero: a ray-marched arch drawn as a grid of dots. No libraries. */
(() => {
  const cv = document.getElementById("halftone");
  if (!cv) return;
  const ctx = cv.getContext("2d");
  const css = getComputedStyle(document.documentElement);
  const col = (n) => css.getPropertyValue(n).trim();
  const C = { accent: col("--accent"), leaf: col("--leaf"), primary: col("--primary"), deep: col("--deep"), dust: col("--dust") };
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;

  let W = 0, H = 0, dpr = 1, cell = 12, cols = 0, rows = 0;
  let mx = 0, my = 0, tx = 0, ty = 0, t0 = performance.now(), visible = true;
  const sparks = [];

  function size() {
    dpr = Math.min(devicePixelRatio || 1, 2);
    W = cv.clientWidth; H = cv.clientHeight;
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    cell = W < 520 ? 9 : W < 1000 ? 11 : 13;
    cols = Math.ceil(W / cell) + 1; rows = Math.ceil(H / cell) + 1;
    sparks.length = 0;
    const n = W < 520 ? 14 : 26;
    for (let i = 0; i < n; i++) sparks.push({ x: Math.random(), y: Math.random(), r: 1.5 + Math.random() * 4, s: Math.random() < 0.3, c: Math.random() < 0.5 ? C.accent : C.primary, p: Math.random() * 6.28, v: 0.15 + Math.random() * 0.3 });
  }

  // signed distance to an arch: a torus cut by a plane, thick ribbon
  function sdf(x, y, z, ca, sa, cb, sb) {
    // rotate around Y then X
    let X = x * ca + z * sa, Z = -x * sa + z * ca, Y = y;
    const Y2 = Y * cb - Z * sb, Z2 = Y * sb + Z * cb;
    Y = Y2; Z = Z2;
    const q = Math.hypot(X, Y) - 1.05;
    const d = Math.hypot(q, Z) - 0.34; // torus
    return Math.max(d, -Y); // keep the upper half: an arch
  }

  function frame(now) {
    if (!visible && !reduce) { requestAnimationFrame(frame); return; }
    const t = (now - t0) / 1000;
    tx += (mx - tx) * 0.06; ty += (my - ty) * 0.06;
    const ay = (reduce ? 0.5 : t * 0.35) + tx * 0.7, ax = 0.35 + ty * 0.4;
    const ca = Math.cos(ay), sa = Math.sin(ay), cb = Math.cos(ax), sb = Math.sin(ax);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const scale = Math.min(W, H * 1.5) / 3.1; // pixels per unit
    const cx = W / 2, cy = H * 0.62;
    const L = [-0.5, -0.7, -0.5]; // light dir (towards light)
    const ll = Math.hypot(...L); L[0] /= ll; L[1] /= ll; L[2] /= ll;

    for (let j = 0; j < rows; j++) {
      for (let i = 0; i < cols; i++) {
        const px = i * cell + (j % 2 ? cell / 2 : 0), py = j * cell;
        const x = (px - cx) / scale, y = -(py - cy) / scale;
        // ortho ray along +z from z=-2.2
        let z = -2.2, hit = false;
        for (let k = 0; k < 34; k++) {
          const d = sdf(x, y, z, ca, sa, cb, sb);
          if (d < 0.004) { hit = true; break; }
          z += d;
          if (z > 2.2) break;
        }
        if (!hit) continue;
        const e = 0.01;
        const nx = sdf(x + e, y, z, ca, sa, cb, sb) - sdf(x - e, y, z, ca, sa, cb, sb);
        const ny = sdf(x, y + e, z, ca, sa, cb, sb) - sdf(x, y - e, z, ca, sa, cb, sb);
        const nz = sdf(x, y, z + e, ca, sa, cb, sb) - sdf(x, y, z - e, ca, sa, cb, sb);
        const nl = Math.hypot(nx, ny, nz) || 1;
        const lum = 0.5 + 0.5 * ((nx * L[0] + ny * L[1] + nz * L[2]) / nl);
        const r = cell * 0.64 * Math.pow(lum, 0.75);
        if (r < 0.5) continue;
        ctx.fillStyle = lum > 0.78 ? C.accent : lum > 0.56 ? C.leaf : lum > 0.34 ? C.primary : C.deep;
        ctx.beginPath(); ctx.arc(px, py, r, 0, 6.2832); ctx.fill();
      }
    }
    // floating sparks
    for (const s of sparks) {
      const x = s.x * W, y = ((s.y + (reduce ? 0 : Math.sin(t * s.v + s.p) * 0.015)) * H);
      ctx.fillStyle = s.c;
      ctx.beginPath(); ctx.arc(x, y, s.r, 0, 6.2832); ctx.fill();
      if (s.s) for (let k = 0; k < 4; k++) { const a = k * 1.5708; ctx.beginPath(); ctx.arc(x + Math.cos(a) * (s.r + 6), y + Math.sin(a) * (s.r + 6), 1.5, 0, 6.2832); ctx.fill(); }
    }
    if (!reduce) requestAnimationFrame(frame);
  }

  addEventListener("pointermove", (e) => {
    const r = cv.getBoundingClientRect();
    mx = ((e.clientX - r.left) / r.width - 0.5) * 2; my = ((e.clientY - r.top) / r.height - 0.5) * 2;
  }, { passive: true });
  new IntersectionObserver((en) => { visible = en[0].isIntersecting; }).observe(cv);
  addEventListener("resize", () => { size(); if (reduce) frame(performance.now()); });
  size(); requestAnimationFrame(frame);
})();
