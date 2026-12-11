// 零依赖离线 QR 码编码器（ISO/IEC 18004 Byte 模式，ECC-M，支持 Version 1–16）。
// 用于在「添加新终端」弹窗将 po1: 配对接入码直接渲染为高对比度矢量 SVG 二维码。

// ECC-M 纠错块表：[总码字数, 每块纠错码字数, 组1块数, 组1数据码字数, 组2块数, 组2数据码字数]
const ECC_M_TABLE = {
  1: [26, 10, 1, 16, 0, 0],
  2: [44, 16, 1, 28, 0, 0],
  3: [70, 26, 1, 44, 0, 0],
  4: [100, 18, 2, 32, 0, 0],
  5: [134, 24, 2, 43, 0, 0],
  6: [172, 16, 4, 27, 0, 0],
  7: [196, 18, 4, 31, 0, 0],
  8: [242, 22, 2, 38, 2, 39],
  9: [292, 22, 3, 36, 2, 37],
  10: [346, 26, 4, 43, 1, 44],
  11: [404, 30, 1, 50, 4, 51],
  12: [466, 22, 6, 36, 2, 37],
  13: [532, 22, 8, 37, 1, 38],
  14: [581, 24, 4, 40, 5, 41],
  15: [655, 24, 5, 41, 5, 42],
  16: [733, 28, 7, 45, 3, 46],
};

// Version 2–16 对齐图案中心坐标
const ALIGN_POS = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
  11: [6, 30, 54],
  12: [6, 32, 58],
  13: [6, 34, 62],
  14: [6, 26, 46, 66],
  15: [6, 26, 48, 70],
  16: [6, 26, 50, 74],
};

// GF(256) 查表（本原多项式 0x11D）
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data, eccLen) {
  const gen = rsGeneratorPoly(eccLen);
  const res = new Uint8Array(eccLen);
  for (const byte of data) {
    const factor = byte ^ res[0];
    res.copyWithin(0, 1);
    res[eccLen - 1] = 0;
    for (let j = 0; j < eccLen; j++) {
      res[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return res;
}

function selectVersion(byteLen) {
  for (let v = 1; v <= 16; v++) {
    const [, , b1, d1, b2, d2] = ECC_M_TABLE[v];
    const dataBytes = b1 * d1 + b2 * d2;
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (headerBits + byteLen * 8 <= dataBytes * 8) {
      return v;
    }
  }
  throw new Error("QR payload exceeds Version 16 capacity");
}

function buildCodewords(bytes, version) {
  const [, eccLen, b1, d1, b2, d2] = ECC_M_TABLE[version];
  const totalDataBytes = b1 * d1 + b2 * d2;
  const bits = [];
  const pushBits = (val, count) => {
    for (let i = count - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Byte mode: 0100
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = totalDataBytes * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
    data.push(val);
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (data.length < totalDataBytes) {
    data.push(padBytes[padIdx % 2]);
    padIdx++;
  }

  // 分块计算 RS 纠错并交错排列
  const blocks = [];
  const eccBlocks = [];
  let offset = 0;
  for (let i = 0; i < b1; i++) {
    const blk = data.slice(offset, offset + d1);
    blocks.push(blk);
    eccBlocks.push(rsComputeEcc(blk, eccLen));
    offset += d1;
  }
  for (let i = 0; i < b2; i++) {
    const blk = data.slice(offset, offset + d2);
    blocks.push(blk);
    eccBlocks.push(rsComputeEcc(blk, eccLen));
    offset += d2;
  }

  const out = [];
  const maxDataLen = Math.max(d1, d2);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of blocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < eccLen; i++) {
    for (const ecc of eccBlocks) out.push(ecc[i]);
  }
  return out;
}

function drawFinder(grid, fn, row, col) {
  for (let r = -1; r <= 7; r++) {
    for (let c = -1; c <= 7; c++) {
      const rr = row + r;
      const cc = col + c;
      if (rr < 0 || rr >= grid.length || cc < 0 || cc >= grid.length) continue;
      const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const isBorder = r === 0 || r === 6 || c === 0 || c === 6;
      const isCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4;
      grid[rr][cc] = inOuter && (isBorder || isCenter) ? 1 : 0;
      fn[rr][cc] = 1;
    }
  }
}

function drawAlignment(grid, fn, cx, cy) {
  for (let r = -2; r <= 2; r++) {
    for (let c = -2; c <= 2; c++) {
      const rr = cx + r;
      const cc = cy + c;
      grid[rr][cc] = Math.abs(r) === 2 || Math.abs(c) === 2 || (r === 0 && c === 0) ? 1 : 0;
      fn[rr][cc] = 1;
    }
  }
}

function bchFormatBits(eccModeBits, mask) {
  const data = (eccModeBits << 3) | mask;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
  }
  return (version << 12) | rem;
}

function applyFormatAndVersion(grid, fn, version, mask) {
  const n = grid.length;
  // ECC-M 对应 00
  const fmt = bchFormatBits(0b00, mask);
  for (let i = 0; i < 15; i++) {
    const bit = (fmt >>> (14 - i)) & 1;
    // 左上角横/竖排（跳过 row=6 / col=6 时序线）
    if (i < 6) grid[8][i] = bit;
    else if (i < 8) grid[8][i + 1] = bit;
    else if (i === 8) grid[7][8] = bit;
    else grid[14 - i][8] = bit;
    // 右上 & 左下（n-8, 8 为固定暗模块）
    if (i < 7) grid[n - 1 - i][8] = bit;
    else grid[8][n - 15 + i] = bit;
  }
  grid[n - 8][8] = 1;
  fn[n - 8][8] = 1;

  if (version >= 7) {
    const ver = bchVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = (ver >>> i) & 1;
      const a = Math.floor(i / 3);
      const b = i % 3;
      grid[a][n - 11 + b] = bit;
      grid[n - 11 + b][a] = bit;
    }
  }
}

function penaltyScore(grid) {
  const n = grid.length;
  let score = 0;

  // Rule 1: 连续 5+ 同色模块
  for (let r = 0; r < n; r++) {
    let runH = 1;
    let runV = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === grid[r][c - 1]) runH++;
      else {
        if (runH >= 5) score += 3 + (runH - 5);
        runH = 1;
      }
      if (grid[c][r] === grid[c - 1][r]) runV++;
      else {
        if (runV >= 5) score += 3 + (runV - 5);
        runV = 1;
      }
    }
    if (runH >= 5) score += 3 + (runH - 5);
    if (runV >= 5) score += 3 + (runV - 5);
  }

  // Rule 2: 2x2 同色块
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }

  // Rule 3: 寻找类 Finder 模式 1011101 + 4 个白格
  const patA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const patB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c <= n - 11; c++) {
      let mhA = true, mhB = true, mvA = true, mvB = true;
      for (let k = 0; k < 11; k++) {
        if (grid[r][c + k] !== patA[k]) mhA = false;
        if (grid[r][c + k] !== patB[k]) mhB = false;
        if (grid[c + k][r] !== patA[k]) mvA = false;
        if (grid[c + k][r] !== patB[k]) mvB = false;
      }
      if (mhA || mhB) score += 40;
      if (mvA || mvB) score += 40;
    }
  }

  // Rule 4: 黑块比例偏离 50%
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) dark += grid[r][c];
  }
  const pct = (dark * 100) / (n * n);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  score += k * 10;

  return score;
}

const MASK_FNS = [
  (r, c) => (r + c) % 2 === 0,
  (r, _) => r % 2 === 0,
  (_, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text));
  const version = selectVersion(bytes.length);
  const n = version * 4 + 17;
  const codewords = buildCodewords(bytes, version);

  const base = Array.from({ length: n }, () => new Uint8Array(n));
  const fn = Array.from({ length: n }, () => new Uint8Array(n));

  drawFinder(base, fn, 0, 0);
  drawFinder(base, fn, 0, n - 7);
  drawFinder(base, fn, n - 7, 0);

  // Timing patterns
  for (let i = 8; i < n - 8; i++) {
    base[6][i] = i % 2 === 0 ? 1 : 0;
    base[i][6] = i % 2 === 0 ? 1 : 0;
    fn[6][i] = 1;
    fn[i][6] = 1;
  }

  // Alignment patterns（仅避开三个角上的 Finder 区，允许压在 row=6 / col=6 时序线上）
  const centers = ALIGN_POS[version];
  for (const r of centers) {
    for (const c of centers) {
      if ((r <= 8 && c <= 8) || (r <= 8 && c >= n - 8) || (r >= n - 8 && c <= 8)) continue;
      drawAlignment(base, fn, r, c);
    }
  }

  // 预留格式与版本信息区，防止数据写入覆盖
  for (let i = 0; i < 9; i++) {
    if (i < n) {
      fn[8][i] = 1;
      fn[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    fn[8][n - 1 - i] = 1;
    fn[n - 1 - i][8] = 1;
  }
  if (version >= 7) {
    for (let a = 0; a < 6; a++) {
      for (let b = 0; b < 3; b++) {
        fn[a][n - 11 + b] = 1;
        fn[n - 11 + b][a] = 1;
      }
    }
  }

  // 蛇形填入数据比特流
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  let up = true;
  for (let col = n - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let step = 0; step < n; step++) {
      const r = up ? n - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (fn[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        base[r][c] = bit;
      }
    }
    up = !up;
  }

  let bestGrid = null;
  let bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const candidate = base.map((row) => new Uint8Array(row));
    const maskFn = MASK_FNS[m];
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (!fn[r][c] && maskFn(r, c)) candidate[r][c] ^= 1;
      }
    }
    applyFormatAndVersion(candidate, fn, version, m);
    const sc = penaltyScore(candidate);
    if (sc < bestScore) {
      bestScore = sc;
      bestGrid = candidate;
    }
  }

  return { size: n, modules: bestGrid };
}

export function renderQrSvg(text, { size = 156, quietZone = 4 } = {}) {
  const { size: n, modules } = encodeQrMatrix(text);
  const full = n + quietZone * 2;
  let path = "";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (modules[r][c]) {
        path += `M${c + quietZone},${r + quietZone}h1v1h-1z`;
      }
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" ` +
    `viewBox="0 0 ${full} ${full}" shape-rendering="crispEdges" role="img" aria-label="QR Code">` +
    `<rect width="${full}" height="${full}" fill="#ffffff"/>` +
    `<path d="${path}" fill="#111214"/></svg>`
  );
}
