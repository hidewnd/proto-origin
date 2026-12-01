// 本地零依赖三维动态视觉引擎（Canvas 2D）：
// - hero / banner: 呼吸动态点云地形坐标
// - helix: 主工作区斜向三维动态点云双螺旋图
// - orbital: 空态卡片三维协议晶格星环（与封面地形截然不同）
// 全部模式自动跟随 body.dark 切换黑夜终端 / 白天黄白工业配色。

const TERRAIN_PRESETS = {
  hero: {
    cols: 62,
    rows: 40,
    spanX: 38,
    spanZ: 28,
    camY: 5.8,
    camZ: -6.4,
    fovScale: 1.15,
    cyRatio: 0.26,
    pitch: 0.06,
    amp: 5.2,
    speed: 0.36,
    beacons: 2,
  },
  banner: {
    cols: 58,
    rows: 22,
    spanX: 36,
    spanZ: 20,
    camY: 4.5,
    camZ: -5.7,
    fovScale: 1.2,
    cyRatio: 0.24,
    pitch: 0.06,
    amp: 4.3,
    speed: 0.4,
    beacons: 2,
  },
};

function hash2(ix, iz) {
  const n = Math.sin(ix * 127.1 + iz * 311.7) * 43758.5453123;
  return n - Math.floor(n);
}

function smoothNoise(x, z) {
  const ix = Math.floor(x);
  const iz = Math.floor(z);
  const fx = x - ix;
  const fz = z - iz;
  const ux = fx * fx * (3 - 2 * fx);
  const uz = fz * fz * (3 - 2 * fz);
  const a = hash2(ix, iz);
  const b = hash2(ix + 1, iz);
  const c = hash2(ix, iz + 1);
  const d = hash2(ix + 1, iz + 1);
  return a + (b - a) * ux + (c - a) * uz + (a - b - c + d) * ux * uz;
}

function sampleElevation(wx, wz, mode, t) {
  const s1 = smoothNoise(wx * 0.21 + 3.1, wz * 0.21 - 1.7);
  const ridge1 = 1 - Math.abs(s1 * 2 - 1);
  const s2 = smoothNoise(wx * 0.46 - 5.4, wz * 0.46 + 4.2);
  const ridge2 = 1 - Math.abs(s2 * 2 - 1);
  const detail = smoothNoise(wx * 0.98 + 1.3, wz * 0.98 + 8.6);

  let h = ridge1 * ridge1 * 0.66 + ridge2 * 0.25 + detail * 0.09;

  if (mode === "hero") {
    const dx = (wx + 1.5) / 12.0;
    const dz = (wz - 11.5) / 11.0;
    const mound = Math.exp(-(dx * dx + dz * dz)) * 0.44;
    const valley = Math.exp(-(((wx - 9) / 7) ** 2 + ((wz - 8) / 8) ** 2)) * 0.22;
    h = h + mound - valley;
  } else {
    const dx = (wx - 2.0) / 10.5;
    const dz = (wz - 8.5) / 6.2;
    h = h * 0.84 + Math.exp(-(dx * dx + dz * dz)) * 0.36;
  }

  const radialDist = Math.hypot(wx * 0.8, wz - 10.5);
  const breath = 1 + 0.14 * Math.sin(t * 1.15 - radialDist * 0.28);
  const pulse = 0.03 * Math.sin(t * 0.8 + wx * 0.35 + wz * 0.25);
  return Math.max(0.02, h * breath + pulse);
}

class TerrainInstance {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    const m = canvas.dataset.terrain;
    this.mode = ["hero", "banner", "helix", "orbital"].includes(m) ? m : "orbital";
    this.width = 0;
    this.height = 0;
    this.dpr = 1;
    this.raf = 0;
    this.disposed = false;
    this.startTime = performance.now();

    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(canvas);
    this.onVisibility = () => {
      if (document.hidden) {
        this.stopLoop();
      } else if (!this.prefersReduced()) {
        this.startLoop();
      }
    };
    document.addEventListener("visibilitychange", this.onVisibility);

    this.resize();
    this.draw(0);
    if (!this.prefersReduced()) this.startLoop();
  }

  isDark() {
    return document.body.classList.contains("dark");
  }

  prefersReduced() {
    return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  }

  resize() {
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(1, Math.floor(rect.width));
    const h = Math.max(1, Math.floor(rect.height));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (w === this.width && h === this.height && dpr === this.dpr) return;
    this.width = w;
    this.height = h;
    this.dpr = dpr;
    this.canvas.width = Math.floor(w * dpr);
    this.canvas.height = Math.floor(h * dpr);
    if (this.prefersReduced()) this.draw(0);
  }

  startLoop() {
    if (this.raf || this.disposed) return;
    const tick = (now) => {
      if (this.disposed || document.hidden) {
        this.raf = 0;
        return;
      }
      const elapsed = (now - this.startTime) * 0.001;
      this.draw(elapsed);
      this.raf = requestAnimationFrame(tick);
    };
    this.raf = requestAnimationFrame(tick);
  }

  stopLoop() {
    if (this.raf) {
      cancelAnimationFrame(this.raf);
      this.raf = 0;
    }
  }

  dispose() {
    this.disposed = true;
    this.stopLoop();
    this.resizeObserver.disconnect();
    document.removeEventListener("visibilitychange", this.onVisibility);
  }

  project(vx, wy, vz, cx, cy, focal, camY, camZ, sinP, cosP) {
    const relY = wy - camY;
    const relZ = vz - camZ;
    const ry = relY * cosP + relZ * sinP;
    const rz = -relY * sinP + relZ * cosP;
    if (rz <= 0.6) return null;
    return {
      x: cx + (vx / rz) * focal,
      y: cy - (ry / rz) * focal,
      z: rz,
    };
  }

  draw(t) {
    const { ctx, width: w, height: h, dpr, mode } = this;
    if (!ctx || w < 8 || h < 8) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const dark = this.isDark();

    if (mode === "helix") {
      this.drawHelix(ctx, w, h, t, dark);
    } else if (mode === "orbital") {
      this.drawOrbital(ctx, w, h, t, dark);
    } else {
      this.drawTerrain(ctx, w, h, t, dark);
    }
  }

  // 模式 A：主工作区斜向动态三维点云双螺旋图
  drawHelix(ctx, w, h, t, dark) {
    // 纯正金属灰底色（深色钛钢灰 / 白天黄白建筑灰）
    ctx.fillStyle = dark ? "#16181c" : "#f4f3ef";
    ctx.fillRect(0, 0, w, h);

    // 轻量金属光泽渐变（纯中性冷金属灰，不带任何绿/黄底晕）
    const diagGrad = ctx.createRadialGradient(
      w * 0.54,
      h * 0.46,
      20,
      w * 0.54,
      h * 0.46,
      Math.max(w, h) * 0.72,
    );
    if (dark) {
      diagGrad.addColorStop(0, "#23262e");
      diagGrad.addColorStop(0.5, "#191c22");
      diagGrad.addColorStop(1, "#121418");
    } else {
      diagGrad.addColorStop(0, "rgba(255, 216, 0, 0.14)");
      diagGrad.addColorStop(0.55, "rgba(255, 255, 255, 0.25)");
      diagGrad.addColorStop(1, "rgba(220, 218, 210, 0.35)");
    }
    ctx.fillStyle = diagGrad;
    ctx.fillRect(0, 0, w, h);

    // 科幻三维动态点状云场（替代单调规则矩阵十字，覆盖顶部及四周全部留白区）
    const cloudNodes = [];
    const cloudCount = 196;
    for (let i = 0; i < cloudCount; i++) {
      const seedX = hash2(i * 1.37 + 2.1, 13.7);
      const seedY = hash2(i * 2.13 + 7.9, 29.3);
      const seedZ = hash2(i * 0.91 + 4.3, 53.1); // 0 远景 → 1 近景
      const wavePhase = i * 0.43 + t * (0.28 + seedZ * 0.22);
      const driftX = (t * (0.008 + seedZ * 0.014) + seedX) % 1;
      const x = driftX * w + Math.sin(wavePhase * 0.7) * (6 + seedZ * 10);
      const bandOffset = Math.sin(driftX * Math.PI * 2.2 + t * 0.35 + seedZ * 4.0) * (14 + seedZ * 18);
      const y = ((seedY * (h + 40) - 20) + bandOffset + h) % h;
      const pulse = 0.65 + 0.35 * Math.sin(t * (1.2 + seedZ * 0.8) + i * 0.71);
      const isAccent = seedZ > 0.76 || i % 11 === 0;
      cloudNodes.push({ x, y, z: seedZ, pulse, isAccent });

      if (isAccent && seedZ > 0.66) {
        const size = 1.6 + seedZ * 1.9;
        const alpha = (dark ? 0.38 : 0.46) * (0.55 + seedZ * 0.45) * pulse;
        ctx.fillStyle = dark
          ? `rgba(255, 216, 0, ${alpha.toFixed(2)})`
          : `rgba(218, 162, 0, ${alpha.toFixed(2)})`;
        ctx.fillRect(x - size * 0.5, y - size * 0.5, size, size);
        // 近景高亮节点微光晕
        ctx.fillStyle = dark
          ? `rgba(255, 216, 0, ${(alpha * 0.22).toFixed(2)})`
          : `rgba(255, 216, 0, ${(alpha * 0.28).toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(x, y, size * 2.1, 0, Math.PI * 2);
        ctx.fill();
      } else {
        const radiusDot = 0.7 + seedZ * 1.1;
        const alpha = (dark ? 0.16 + seedZ * 0.24 : 0.12 + seedZ * 0.2) * pulse;
        ctx.fillStyle = dark
          ? `rgba(212, 220, 232, ${alpha.toFixed(2)})`
          : `rgba(42, 46, 54, ${alpha.toFixed(2)})`;
        if (seedZ > 0.55) {
          ctx.fillRect(x - radiusDot, y - radiusDot, radiusDot * 2, radiusDot * 2);
        } else {
          ctx.beginPath();
          ctx.arc(x, y, radiusDot, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    // 近景科幻拓扑微连线（仅连接少量邻近高亮点，增强空间星云网格质感）
    const linkCandidates = cloudNodes.filter((n) => n.z > 0.68);
    const maxDist = Math.min(w, h) * 0.14;
    ctx.lineWidth = 0.75;
    for (let i = 0; i < linkCandidates.length; i++) {
      const a = linkCandidates[i];
      for (let j = i + 1; j < linkCandidates.length; j++) {
        const b = linkCandidates[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dist = Math.hypot(dx, dy);
        if (dist > maxDist || dist < 14) continue;
        const fade = (1 - dist / maxDist) * (a.isAccent || b.isAccent ? 0.16 : 0.09);
        ctx.strokeStyle = dark
          ? (a.isAccent && b.isAccent ? `rgba(255, 216, 0, ${fade.toFixed(3)})` : `rgba(196, 206, 222, ${fade.toFixed(3)})`)
          : (a.isAccent && b.isAccent ? `rgba(205, 152, 0, ${(fade * 1.25).toFixed(3)})` : `rgba(40, 44, 52, ${fade.toFixed(3)})`);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
    }

    // 斜向双螺旋中心轴线（左下 → 右上约 -27°）
    const cx = w * 0.54;
    const cy = h * 0.52;
    const angle = -0.46;
    const cosA = Math.cos(angle);
    const sinA = Math.sin(angle);
    const length = Math.hypot(w, h) * 0.92;
    const radius = Math.min(w, h) * 0.175;
    const count = 88;
    const fov = 720;

    // 螺旋中心虚线轴轨
    ctx.save();
    ctx.strokeStyle = dark ? "rgba(255, 216, 0, 0.09)" : "rgba(25, 25, 25, 0.08)";
    ctx.setLineDash([4, 9]);
    ctx.beginPath();
    ctx.moveTo(cx - cosA * length * 0.5, cy - sinA * length * 0.5);
    ctx.lineTo(cx + cosA * length * 0.5, cy + sinA * length * 0.5);
    ctx.stroke();
    ctx.restore();

    const particles = [];
    for (let i = 0; i < count; i++) {
      const u = i / (count - 1) - 0.5;
      const along = u * length;
      const breath = 1 + 0.14 * Math.sin(t * 1.1 - i * 0.16);
      const r = radius * breath;
      const theta = u * Math.PI * 5.2 - t * 0.72;

      const ax = Math.cos(theta) * r;
      const az = Math.sin(theta) * r;
      const bx = Math.cos(theta + Math.PI) * r;
      const bz = Math.sin(theta + Math.PI) * r;

      const toScreen = (lx, ly, lz, kind) => {
        const sx = cx + lx * cosA - ly * sinA;
        const sy = cy + lx * sinA + ly * cosA;
        const scale = fov / (fov + lz + 220);
        return {
          x: cx + (sx - cx) * scale,
          y: cy + (sy - cy) * scale,
          z: lz,
          scale,
          kind,
          edgeFade: 1 - Math.pow(Math.abs(u) * 2, 2.2),
        };
      };

      const pA = toScreen(along, ax, az, "A");
      const pB = toScreen(along, bx, bz, "B");
      particles.push(pA, pB);

      // 每隔 3 组渲染连接双螺旋的横档微点云
      if (i % 3 === 0) {
        const rungs = 5;
        for (let k = 1; k < rungs; k++) {
          const frac = k / rungs;
          const mx = ax + (bx - ax) * frac;
          const mz = az + (bz - az) * frac;
          particles.push(toScreen(along, mx, mz, "rung"));
        }
      }
    }

    // 漂浮斜向点云微尘
    for (let j = 0; j < 26; j++) {
      const seed = hash2(j * 3.1, 7.7);
      const u = ((seed + t * 0.022) % 1) - 0.5;
      const offset = (hash2(j, 19.3) - 0.5) * radius * 3.1;
      const pz = (hash2(j, 41.1) - 0.5) * 180;
      const lx = u * length;
      const sx = cx + lx * cosA - offset * sinA;
      const sy = cy + lx * sinA + offset * cosA;
      const scale = fov / (fov + pz + 220);
      particles.push({
        x: cx + (sx - cx) * scale,
        y: cy + (sy - cy) * scale,
        z: pz,
        scale,
        kind: "dust",
        edgeFade: 0.75,
      });
    }

    // 由远及近排序绘制
    particles.sort((a, b) => b.z - a.z);
    for (const p of particles) {
      if (p.x < -10 || p.x > w + 10 || p.y < -10 || p.y > h + 10) continue;
      const depthAlpha = Math.max(0.14, Math.min(1, (p.scale - 0.55) * 1.65)) * p.edgeFade;
      if (depthAlpha <= 0.04) continue;

      if (p.kind === "A") {
        const sz = (2.1 + p.scale * 1.45);
        ctx.fillStyle = dark
          ? `rgba(255, 216, 0, ${(0.56 * depthAlpha).toFixed(2)})`
          : `rgba(224, 172, 0, ${(0.72 * depthAlpha).toFixed(2)})`;
        ctx.fillRect(p.x - sz * 0.5, p.y - sz * 0.5, sz, sz);
        if (p.z < -radius * 0.45) {
          ctx.fillStyle = dark
            ? `rgba(255, 216, 0, ${(0.14 * depthAlpha).toFixed(2)})`
            : `rgba(255, 216, 0, ${(0.22 * depthAlpha).toFixed(2)})`;
          ctx.beginPath();
          ctx.arc(p.x, p.y, sz * 1.9, 0, Math.PI * 2);
          ctx.fill();
        }
      } else if (p.kind === "B") {
        const sz = (1.8 + p.scale * 1.25);
        ctx.fillStyle = dark
          ? `rgba(196, 204, 216, ${(0.44 * depthAlpha).toFixed(2)})`
          : `rgba(28, 32, 38, ${(0.42 * depthAlpha).toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, sz * 0.55, 0, Math.PI * 2);
        ctx.fill();
      } else if (p.kind === "rung") {
        ctx.fillStyle = dark
          ? `rgba(170, 178, 190, ${(0.22 * depthAlpha).toFixed(2)})`
          : `rgba(92, 98, 108, ${(0.22 * depthAlpha).toFixed(2)})`;
        ctx.fillRect(p.x - 0.8, p.y - 0.8, 1.6, 1.6);
      } else {
        ctx.fillStyle = dark
          ? `rgba(225, 230, 238, ${(0.24 * depthAlpha).toFixed(2)})`
          : `rgba(200, 155, 0, ${(0.28 * depthAlpha).toFixed(2)})`;
        ctx.fillRect(p.x - 0.9, p.y - 0.9, 1.8, 1.8);
      }
    }
  }

  // 模式 B：空态卡片左侧专属 3D 协议晶格星环（完全区别于登录封面地形）
  drawOrbital(ctx, w, h, t, dark) {
    ctx.fillStyle = dark ? "#14161a" : "#f7f6f2";
    ctx.fillRect(0, 0, w, h);

    const cx = w * 0.5;
    const cy = h * 0.48;
    const unit = Math.min(w, h);
    const fov = 420;

    // 中心呼吸能量晕
    const halo = ctx.createRadialGradient(cx, cy, 4, cx, cy, unit * 0.56);
    if (dark) {
      halo.addColorStop(0, "rgba(255, 216, 0, 0.2)");
      halo.addColorStop(0.45, "rgba(196, 206, 220, 0.08)");
      halo.addColorStop(1, "rgba(20, 22, 26, 0)");
    } else {
      halo.addColorStop(0, "rgba(255, 216, 0, 0.34)");
      halo.addColorStop(0.55, "rgba(255, 216, 0, 0.08)");
      halo.addColorStop(1, "rgba(247, 246, 242, 0)");
    }
    ctx.fillStyle = halo;
    ctx.fillRect(0, 0, w, h);

    // 投影辅助（绕 Y 和 X 旋转）
    const project3 = (x, y, z) => {
      const s = fov / (fov + z + 180);
      return { x: cx + x * s, y: cy + y * s, z, s };
    };

    const rotPoint = (x, y, z, rx, ry, rz) => {
      // Y
      let x1 = x * Math.cos(ry) + z * Math.sin(ry);
      let z1 = -x * Math.sin(ry) + z * Math.cos(ry);
      // X
      let y2 = y * Math.cos(rx) - z1 * Math.sin(rx);
      let z2 = y * Math.sin(rx) + z1 * Math.cos(rx);
      // Z
      let x3 = x1 * Math.cos(rz) - y2 * Math.sin(rz);
      let y3 = x1 * Math.sin(rz) + y2 * Math.cos(rz);
      return [x3, y3, z2];
    };

    // 1. 双倾斜点云星环
    const dots = [];
    const ringR1 = unit * 0.38;
    const ringR2 = unit * 0.3;
    for (let i = 0; i < 84; i++) {
      const a = (i / 84) * Math.PI * 2 + t * 0.45;
      const breath = 1 + 0.05 * Math.sin(t * 1.4 + i * 0.3);
      const p1 = rotPoint(Math.cos(a) * ringR1 * breath, Math.sin(a) * ringR1 * breath, 0, 1.12, 0.25, -0.34);
      dots.push({ ...project3(...p1), group: i % 14 === 0 ? "beacon" : "ring1" });

      const b = (i / 84) * Math.PI * 2 - t * 0.58;
      const p2 = rotPoint(Math.cos(b) * ringR2, Math.sin(b) * ringR2, 0, 0.85, -0.4, 0.52);
      dots.push({ ...project3(...p2), group: i % 21 === 0 ? "beacon" : "ring2" });
    }

    // 2. 中心旋转多面体协议源石晶格
    const cryScale = unit * 0.19 * (1 + 0.04 * Math.sin(t * 1.5));
    const vertsRaw = [
      [0, -1.35, 0],
      [0.82, -0.25, 0],
      [0, -0.25, 0.82],
      [-0.82, -0.25, 0],
      [0, -0.25, -0.82],
      [0.62, 0.65, 0],
      [0, 0.65, 0.62],
      [-0.62, 0.65, 0],
      [0, 0.65, -0.62],
      [0, 1.35, 0],
    ];
    const edges = [
      [0, 1], [0, 2], [0, 3], [0, 4],
      [1, 2], [2, 3], [3, 4], [4, 1],
      [1, 5], [2, 6], [3, 7], [4, 8],
      [5, 6], [6, 7], [7, 8], [8, 5],
      [9, 5], [9, 6], [9, 7], [9, 8],
    ];
    const cryRot = t * 0.55;
    const verts = vertsRaw.map(([x, y, z]) =>
      project3(...rotPoint(x * cryScale, y * cryScale, z * cryScale, 0.24, cryRot, -0.14)),
    );

    // 绘制后台点云
    dots.sort((a, b) => b.z - a.z);
    for (const d of dots) {
      if (d.z < 0) continue;
      const a = Math.max(0.18, Math.min(0.85, d.s * 0.55));
      ctx.fillStyle =
        d.group === "beacon"
          ? dark ? `rgba(255, 216, 0, ${a.toFixed(2)})` : `rgba(215, 165, 0, ${a.toFixed(2)})`
          : d.group === "ring1"
            ? dark ? `rgba(255, 216, 0, ${(a * 0.65).toFixed(2)})` : `rgba(25, 25, 25, ${(a * 0.48).toFixed(2)})`
            : dark ? `rgba(196, 206, 220, ${(a * 0.6).toFixed(2)})` : `rgba(180, 145, 0, ${(a * 0.55).toFixed(2)})`;
      ctx.fillRect(d.x - 1, d.y - 1, 2, 2);
    }

    // 绘制协议源石晶格棱边
    ctx.strokeStyle = dark ? "rgba(255, 216, 0, 0.72)" : "rgba(25, 25, 25, 0.76)";
    ctx.lineWidth = 1.2;
    for (const [i, j] of edges) {
      ctx.beginPath();
      ctx.moveTo(verts[i].x, verts[i].y);
      ctx.lineTo(verts[j].x, verts[j].y);
      ctx.stroke();
    }

    // 顶点节点高亮
    for (const v of verts) {
      ctx.fillStyle = dark ? "#ffd800" : "#e5b800";
      ctx.fillRect(v.x - 2, v.y - 2, 4, 4);
    }

    // 前景星环点云
    for (const d of dots) {
      if (d.z >= 0) continue;
      const a = Math.max(0.42, Math.min(0.98, d.s * 0.85));
      if (d.group === "beacon") {
        ctx.fillStyle = dark ? "#ffd800" : "#191919";
        ctx.fillRect(d.x - 2, d.y - 2, 4, 4);
      } else {
        ctx.fillStyle =
          d.group === "ring1"
            ? dark ? `rgba(255, 216, 0, ${a.toFixed(2)})` : `rgba(214, 162, 0, ${a.toFixed(2)})`
            : dark ? `rgba(205, 214, 226, ${a.toFixed(2)})` : `rgba(28, 32, 38, ${(a * 0.72).toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(d.x, d.y, 1.5, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  // 模式 C：登录封面与备份横幅 3D 呼吸点云地形（支持白天黄白模式）
  drawTerrain(ctx, w, h, t, dark) {
    const preset = TERRAIN_PRESETS[this.mode] || TERRAIN_PRESETS.hero;

    if (dark) {
      const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
      bgGrad.addColorStop(0, "#121418");
      bgGrad.addColorStop(0.5, "#16191f");
      bgGrad.addColorStop(1, "#101216");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);
    } else {
      const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
      bgGrad.addColorStop(0, "#f7f6f2");
      bgGrad.addColorStop(0.55, "#f0efe9");
      bgGrad.addColorStop(1, "#e7e5dd");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);
    }

    const glowX = this.mode === "hero" ? w * 0.46 : w * 0.52;
    const glowY = h * 0.24;
    const breathGlow = (dark ? 0.14 : 0.22) + 0.04 * Math.sin(t * 1.15);
    const orbGlow = ctx.createRadialGradient(glowX, glowY, 10, glowX, glowY, Math.max(w, h) * 0.68);
    orbGlow.addColorStop(0, `rgba(255, 216, 0, ${breathGlow.toFixed(3)})`);
    orbGlow.addColorStop(0.35, dark ? "rgba(200, 210, 225, 0.065)" : "rgba(255, 255, 255, 0.35)");
    orbGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = orbGlow;
    ctx.fillRect(0, 0, w, h);

    const { cols, rows, spanX, spanZ, camY, camZ, fovScale, cyRatio, pitch, amp, speed } = preset;
    const driftZ = t * speed;
    const swayX = Math.sin(t * 0.24) * 0.6;
    const focal = Math.min(w * 0.85, h * 1.45) * fovScale;
    const cx = w * 0.5;
    const cy = h * cyRatio;
    const sinP = Math.sin(pitch);
    const cosP = Math.cos(pitch);

    // 基准坐标平面（y = 0）
    ctx.save();
    ctx.strokeStyle = dark ? "rgba(148, 174, 198, 0.08)" : "rgba(25, 25, 25, 0.09)";
    ctx.lineWidth = 1;
    for (let c = 0; c <= cols; c += 4) {
      const u = c / cols - 0.5;
      const vx = u * spanX + swayX * 0.25;
      const pFar = this.project(vx, 0, spanZ + 2.2, cx, cy, focal, camY, camZ, sinP, cosP);
      const pNear = this.project(vx, 0, 2.2, cx, cy, focal, camY, camZ, sinP, cosP);
      if (pFar && pNear) {
        ctx.beginPath();
        ctx.moveTo(pFar.x, pFar.y);
        ctx.lineTo(pNear.x, pNear.y);
        ctx.stroke();
      }
    }
    for (let r = 0; r <= rows; r += 4) {
      const v = r / rows;
      const vz = (1 - v) * spanZ + 2.2;
      const pLeft = this.project(-spanX * 0.5 + swayX * 0.25, 0, vz, cx, cy, focal, camY, camZ, sinP, cosP);
      const pRight = this.project(spanX * 0.5 + swayX * 0.25, 0, vz, cx, cy, focal, camY, camZ, sinP, cosP);
      if (pLeft && pRight) {
        ctx.beginPath();
        ctx.moveTo(pLeft.x, pLeft.y);
        ctx.lineTo(pRight.x, pRight.y);
        ctx.stroke();
      }
    }
    ctx.restore();

    const scanCenterX = this.mode === "hero" ? -1.5 : 0.5;
    const scanCenterZ = this.mode === "hero" ? 11.5 : 10.0;
    const maxRadius = Math.max(spanX, spanZ) * 0.65;
    const scanRadius = (t * 4.2) % maxRadius;

    const peakCandidates = [];
    for (let r = 0; r <= rows; r++) {
      const v = r / rows;
      const vz = (1 - v) * spanZ + 2.2;
      const wz = vz + driftZ;
      const depthFog = Math.min(1, Math.max(0.16, 0.18 + v * 0.9));

      for (let c = 0; c <= cols; c++) {
        const u = c / cols - 0.5;
        const vx = u * spanX + swayX * 0.25;
        const wx = u * spanX + swayX;
        const normH = sampleElevation(wx, wz, this.mode, t);
        const wy = normH * amp;

        const pt = this.project(vx, wy, vz, cx, cy, focal, camY, camZ, sinP, cosP);
        if (!pt || pt.x < -12 || pt.x > w + 12 || pt.y < -12 || pt.y > h + 12) continue;

        const radial = Math.hypot(vx - scanCenterX, vz - scanCenterZ);
        const ringDist = Math.abs(radial - scanRadius);
        const scanHit = ringDist < 1.55 ? (1 - ringDist / 1.55) * depthFog : 0;

        if (normH > 0.54 && r % 3 === 0 && c % 3 === 0) {
          const basePt = this.project(vx, 0, vz, cx, cy, focal, camY, camZ, sinP, cosP);
          if (basePt && basePt.y > pt.y + 3) {
            ctx.strokeStyle =
              scanHit > 0.2
                ? dark
                  ? `rgba(255, 216, 0, ${(0.42 * depthFog).toFixed(2)})`
                  : `rgba(210, 155, 0, ${(0.55 * depthFog).toFixed(2)})`
                : dark
                  ? `rgba(140, 185, 200, ${(0.16 * depthFog).toFixed(2)})`
                  : `rgba(25, 25, 25, ${(0.14 * depthFog).toFixed(2)})`;
            ctx.lineWidth = 0.85;
            ctx.beginPath();
            ctx.moveTo(pt.x, pt.y);
            ctx.lineTo(basePt.x, basePt.y);
            ctx.stroke();
          }
        }

        const sizeBase = 1.05 + v * 1.65 + (normH > 0.68 ? 0.65 : 0) + scanHit * 1.15;

        let fill;
        if (dark) {
          if (scanHit > 0.22) {
            fill = `rgba(255, 216, 0, ${(0.52 + scanHit * 0.48).toFixed(2)})`;
          } else if (normH > 0.7) {
            const a = Math.min(0.98, (0.64 + (normH - 0.7) * 1.35) * depthFog);
            fill = normH > 0.84 && (c + r) % 2 === 0 ? `rgba(255, 234, 100, ${a.toFixed(2)})` : `rgba(255, 216, 0, ${a.toFixed(2)})`;
          } else if (normH > 0.44) {
            fill = `rgba(196, 206, 220, ${Math.min(0.84, (0.36 + (normH - 0.44) * 1.2) * depthFog).toFixed(2)})`;
          } else if (normH > 0.24) {
            fill = `rgba(150, 160, 175, ${((0.32 + (normH - 0.24) * 0.8) * depthFog).toFixed(2)})`;
          } else {
            fill = `rgba(108, 118, 132, ${(0.28 * depthFog).toFixed(2)})`;
          }
        } else {
          // 白天黄白工业点云色板
          if (scanHit > 0.22) {
            fill = `rgba(232, 175, 0, ${(0.65 + scanHit * 0.35).toFixed(2)})`;
          } else if (normH > 0.68) {
            const a = Math.min(0.96, (0.72 + (normH - 0.68) * 1.2) * depthFog);
            fill = `rgba(224, 172, 0, ${a.toFixed(2)})`;
          } else if (normH > 0.44) {
            fill = `rgba(38, 42, 48, ${Math.min(0.7, (0.36 + (normH - 0.44) * 1.1) * depthFog).toFixed(2)})`;
          } else {
            fill = `rgba(120, 126, 136, ${(0.34 * depthFog).toFixed(2)})`;
          }
        }

        ctx.fillStyle = fill;
        if (normH > 0.7 && depthFog > 0.48) {
          const s = sizeBase * 1.1;
          ctx.fillRect(pt.x - s * 0.5, pt.y - s * 0.5, s, s);
        } else {
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, sizeBase * 0.58, 0, Math.PI * 2);
          ctx.fill();
        }

        if (r > 4 && r < rows - 4 && c > 4 && c < cols - 4 && normH > 0.76) {
          peakCandidates.push({ normH, sx: pt.x, sy: pt.y, wx, wz });
        }
      }
    }

    peakCandidates.sort((a, b) => b.normH - a.normH);
    const selectedBeacons = [];
    const minX = this.mode === "hero" ? w * 0.42 : 48;
    const maxX = this.mode === "hero" ? w * 0.58 : w - 108;
    const minY = this.mode === "hero" ? h * 0.42 : 44;
    for (const cand of peakCandidates) {
      if (cand.sx < minX || cand.sx > maxX || cand.sy < minY || cand.sy > h - 32) continue;
      if (selectedBeacons.some((b) => Math.abs(b.sx - cand.sx) < w * 0.28)) continue;
      selectedBeacons.push(cand);
      if (selectedBeacons.length >= preset.beacons) break;
    }

    ctx.save();
    ctx.font = '600 9px "SFMono-Regular", Consolas, ui-monospace, monospace';
    selectedBeacons.forEach((b, idx) => {
      const stemH = this.mode === "banner" ? 16 : 24;
      const topY = Math.max(14, b.sy - stemH);
      const elev = Math.round(b.normH * 460 + 120);
      const coordX = (b.wx + 40).toFixed(1);
      const coordY = (b.wz % 100).toFixed(1);

      ctx.strokeStyle = dark ? "rgba(255, 216, 0, 0.58)" : "rgba(25, 25, 25, 0.45)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(b.sx, b.sy);
      ctx.lineTo(b.sx, topY + 5);
      ctx.stroke();

      ctx.fillStyle = idx === 0 ? "#ffd800" : dark ? "#48d2a0" : "#191919";
      ctx.beginPath();
      ctx.moveTo(b.sx, topY - 4);
      ctx.lineTo(b.sx + 4, topY);
      ctx.lineTo(b.sx, topY + 4);
      ctx.lineTo(b.sx - 4, topY);
      ctx.closePath();
      ctx.fill();

      const label = this.mode === "banner" ? `+${elev}M` : `${coordX}/${coordY} +${elev}M`;
      ctx.fillStyle = dark ? "rgba(244, 244, 240, 0.78)" : "rgba(25, 25, 25, 0.78)";
      ctx.fillText(label, b.sx + 8, topY + 3);
    });
    ctx.restore();
  }
}

const activeInstances = new Map();

export function redrawStaticTerrains() {
  // 减少动态效果时画布停在首帧，主题改变后需要手动重绘这帧。
  for (const inst of activeInstances.values()) {
    if (inst.prefersReduced()) inst.draw(0);
  }
}

export function unmountTerrains() {
  for (const inst of activeInstances.values()) {
    inst.dispose();
  }
  activeInstances.clear();
}

export function mountTerrains(root = document) {
  const canvases = [...root.querySelectorAll("canvas[data-terrain]")];
  const keep = new Set(canvases);
  for (const [canvas, inst] of activeInstances.entries()) {
    if (!keep.has(canvas) || !canvas.isConnected) {
      inst.dispose();
      activeInstances.delete(canvas);
    }
  }
  for (const canvas of canvases) {
    if (!activeInstances.has(canvas)) {
      activeInstances.set(canvas, new TerrainInstance(canvas));
    }
  }
}
