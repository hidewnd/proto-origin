// 本地生成全套《明日方舟：终末地》工业几何风格 UI 单色蒙版图标（72x72 RGBA PNG）。
// 供 macOS 与 Windows 共用，摆脱对系统 SF Symbols 的依赖。
import fs from "node:fs";
import path from "node:path";
import { Browser } from "/Users/hidewnd/.agents/skills/design-taste-frontend/scripts/lib/cdp.mjs";

const OUT_DIR = path.resolve("ui/icons");

const wrapSvg = (body) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="72" height="72" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="1.85" stroke-linejoin="miter" stroke-linecap="butt">${body}</svg>`;

const ICONS = {
  // --- 导航与分类 ---
  all: `<polygon points="12,3 20.5,7.5 12,12 3.5,7.5"/><polyline points="3.5,12 12,16.5 20.5,12"/><polyline points="3.5,16.5 12,21 20.5,16.5"/>`,
  uncategorized: `<path d="M3.5 13H8.2L9.8 15.2H14.2L15.8 13H20.5V19.5H3.5V13Z"/><path d="M4.5 13L6.2 5.5H17.8L19.5 13"/><line x1="9" y1="9" x2="15" y2="9"/>`,
  trash: `<path d="M4.5 6.5H19.5"/><path d="M9.5 6.5V4.2H14.5V6.5"/><path d="M6.2 6.5L7.4 19.8H16.6L17.8 6.5"/><line x1="10" y1="10.2" x2="10" y2="16.2"/><line x1="14" y1="10.2" x2="14" y2="16.2"/>`,
  folder: `<path d="M3 5.5H9.6L11.6 8H21V18.8H3V5.5Z"/><line x1="6.5" y1="12" x2="11" y2="12"/>`,
  sync: `<path d="M3.25 4.75H17.25L20.75 8.25V15.5H3.25V4.75Z"/><path d="M12 15.5V19.25M8 19.25H16"/><path d="M6.25 7.75H9.5"/>`,
  mcp: `<polygon points="12,3.4 14.3,5.7 12,8 9.7,5.7"/><polygon points="5.5,15 7.8,17.3 5.5,19.6 3.2,17.3"/><polygon points="18.5,15 20.8,17.3 18.5,19.6 16.2,17.3"/><line x1="10.6" y1="7.2" x2="6.6" y2="15.3"/><line x1="13.4" y1="7.2" x2="17.4" y2="15.3"/><line x1="7.8" y1="17.3" x2="16.2" y2="17.3"/>`,
  backup: `<path d="M4.5 12A7.5 7.5 0 1 0 7.2 6.2"/><polyline points="4.2,3.8 4.2,8.2 8.6,8.2"/><polygon points="12,10.2 13.8,12 12,13.8 10.2,12" fill="#000" stroke="none"/>`,
  settings: `<polygon points="10.2,3.4 13.8,3.4 14.8,6.2 17.5,7.3 20.1,6.1 21.6,8.7 19.6,10.8 19.6,13.2 21.6,15.3 20.1,17.9 17.5,16.7 14.8,17.8 13.8,20.6 10.2,20.6 9.2,17.8 6.5,16.7 3.9,17.9 2.4,15.3 4.4,13.2 4.4,10.8 2.4,8.7 3.9,6.1 6.5,7.3 9.2,6.2"/><polygon points="12,9.2 14.5,10.6 14.5,13.4 12,14.8 9.5,13.4 9.5,10.6"/>`,
  about: `<polygon points="7.5,3.5 16.5,3.5 20.5,7.5 20.5,16.5 16.5,20.5 7.5,20.5 3.5,16.5 3.5,7.5"/><line x1="12" y1="10.8" x2="12" y2="16.8"/><polygon points="12,6.6 13.3,7.9 12,9.2 10.7,7.9" fill="#000" stroke="none"/>`,

  // --- 操作与控件 ---
  plus: `<line x1="12" y1="4.5" x2="12" y2="19.5"/><line x1="4.5" y1="12" x2="19.5" y2="12"/>`,
  lock: `<path d="M5.2 10.5H16.3L18.8 13V20.2H5.2V10.5Z"/><path d="M8.2 10.5V7.5L10.2 4.5H13.8L15.8 7.5V10.5"/><line x1="12" y1="14" x2="12" y2="17"/>`,
  search: `<polygon points="8.2,4 13.2,4 16.5,7.3 16.5,12.3 13.2,15.6 8.2,15.6 4.9,12.3 4.9,7.3"/><line x1="15.1" y1="14.2" x2="20" y2="19.1" stroke-width="2.2"/><line x1="9.2" y1="9.8" x2="12.2" y2="9.8" stroke-width="1.4"/>`,
  right: `<polyline points="9,5.5 15.5,12 9,18.5"/>`,
  down: `<polyline points="5.5,9 12,15.5 18.5,9"/>`,
  eye: `<polygon points="2.5,12 7.2,6.2 16.8,6.2 21.5,12 16.8,17.8 7.2,17.8"/><polygon points="12,9 15,12 12,15 9,12"/>`,
  "eye-off": `<polyline points="4.5,8.2 7.2,6.2 16.8,6.2 21.5,12 19,15.1"/><polyline points="15.8,17.8 7.2,17.8 2.5,12 4.8,9.2"/><line x1="3.8" y1="4.2" x2="20.2" y2="20.2"/>`,
  copy: `<path d="M8.5 4H17L19.8 6.8V16.2H8.5V4Z"/><path d="M5.2 8.2V20H15.2"/>`,
  edit: `<polygon points="4.5,16.2 15.2,5.5 18.5,8.8 7.8,19.5 4.2,19.8"/><line x1="13" y1="7.7" x2="16.3" y2="11"/><line x1="12" y1="19.8" x2="20" y2="19.8"/>`,
  safe: `<path d="M4 4.2H17.2L20 7V19.8H4V4.2Z"/><polygon points="12,9.2 14.5,11.7 12,14.2 9.5,11.7"/><line x1="12" y1="14.2" x2="12" y2="16.5"/>`,

  // --- 品牌与主题 ---
  crystal: `<polygon points="12,2.2 18.5,8.2 16.6,17.2 12,21.8 7.4,17.2 5.5,8.2"/><polyline points="12,2.2 12,11.8 8.8,16.2"/><polyline points="12,11.8 15.2,16.2"/><line x1="5.5" y1="8.2" x2="12" y2="11.8"/><line x1="18.5" y1="8.2" x2="12" y2="11.8"/>`,
  "theme-system": `<path d="M3.25 4.75H17.25L20.75 8.25V15.5H3.25V4.75Z"/><path d="M12 15.5V19.25M8 19.25H16"/><path d="M6.25 7.75H9.25" stroke-width="1.6"/>`,
  "theme-light": `<polygon points="10.4,8.2 13.6,8.2 15.8,10.4 15.8,13.6 13.6,15.8 10.4,15.8 8.2,13.6 8.2,10.4"/><path d="M12 2.75V5.35M12 18.65V21.25M2.75 12H5.35M18.65 12H21.25M5.46 5.46L7.3 7.3M16.7 16.7L18.54 18.54M18.54 5.46L16.7 7.3M7.3 16.7L5.46 18.54"/>`,
  "theme-dark": `<path d="M18.8 14.35A7.35 7.35 0 0 1 9.65 5.2A7.55 7.55 0 1 0 18.8 14.35Z" stroke-linejoin="round"/><polygon points="17.5,5.2 18.6,6.3 17.5,7.4 16.4,6.3" fill="#000" stroke="none"/>`,

  // --- 凭据模板 ---
  login: `<polygon points="12,4.2 15.5,7.7 12,11.2 8.5,7.7"/><path d="M4.8 19.8L7.4 14.5H16.6L19.2 19.8Z"/>`,
  totp: `<path d="M12 3.2L19.2 6V12.5C19.2 16.6 16.1 19.6 12 21C7.9 19.6 4.8 16.6 4.8 12.5V6L12 3.2Z"/><polyline points="8.6,12 11.1,14.5 15.6,9.5"/>`,
  recovery: `<path d="M3.2 7.5H18.4L20.8 9.9V16.5H3.2V7.5Z"/><polygon points="7.5,10.8 8.7,12 7.5,13.2 6.3,12" fill="#000" stroke="none"/><polygon points="12,10.8 13.2,12 12,13.2 10.8,12" fill="#000" stroke="none"/><polygon points="16.5,10.8 17.7,12 16.5,13.2 15.3,12" fill="#000" stroke="none"/>`,
  token: `<polyline points="8,7.2 3.5,12 8,16.8"/><polyline points="16,7.2 20.5,12 16,16.8"/><line x1="13.8" y1="5.5" x2="10.2" y2="18.5"/>`,
  app: `<rect x="4" y="4" width="6.5" height="6.5"/><polygon points="13.5,4 18,4 20,6 20,10.5 13.5,10.5"/><rect x="4" y="13.5" width="6.5" height="6.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5"/>`,
  rsa: `<polygon points="7.2,7.5 10.6,10.9 7.2,14.3 3.8,10.9"/><line x1="10.6" y1="10.9" x2="20.5" y2="10.9"/><line x1="16.5" y1="10.9" x2="16.5" y2="14.8"/><line x1="19.6" y1="10.9" x2="19.6" y2="13.8"/>`,
  database: `<polygon points="4.5,6.2 7.2,4.2 16.8,4.2 19.5,6.2 19.5,17.8 16.8,19.8 7.2,19.8 4.5,17.8"/><line x1="4.5" y1="9.5" x2="19.5" y2="9.5"/><line x1="4.5" y1="14.5" x2="19.5" y2="14.5"/><line x1="8" y1="6.8" x2="10.5" y2="6.8"/>`,
  server: `<path d="M3.8 4.5H18L20.2 6.7V10.8H3.8V4.5Z"/><path d="M3.8 13.5H18L20.2 15.7V19.5H3.8V13.5Z"/><polygon points="7.5,6.6 8.6,7.7 7.5,8.8 6.4,7.7" fill="#000" stroke="none"/><polygon points="7.5,15.4 8.6,16.5 7.5,17.6 6.4,16.5" fill="#000" stroke="none"/><line x1="11.5" y1="7.7" x2="16.5" y2="7.7"/><line x1="11.5" y1="16.5" x2="16.5" y2="16.5"/>`,
  wifi: `<polyline points="3.5,9.5 12,4.8 20.5,9.5"/><polyline points="6.5,13.2 12,9.8 17.5,13.2"/><polygon points="12,15.8 14.2,18 12,20.2 9.8,18" fill="#000" stroke="none"/>`,
  certificate: `<polygon points="8.2,3.6 15.8,3.6 20.4,8.2 20.4,15.8 15.8,20.4 8.2,20.4 3.6,15.8 3.6,8.2"/><polyline points="8.6,12.2 11.1,14.7 15.6,9.6"/>`,
  identity: `<path d="M3 5.2H18.2L21 8V18.8H3V5.2Z"/><polygon points="8.2,9.5 10.2,11.5 8.2,13.5 6.2,11.5"/><line x1="5.8" y1="15.8" x2="10.6" y2="15.8"/><line x1="13" y1="10.2" x2="18" y2="10.2"/><line x1="13" y1="14.2" x2="16.8" y2="14.2"/>`,
  card: `<path d="M3 5.5H18.4L21 8.1V18.5H3V5.5Z"/><line x1="3" y1="10.2" x2="21" y2="10.2"/><line x1="6.2" y1="14.5" x2="10.2" y2="14.5"/>`,
  bank: `<polygon points="12,3.5 20.5,8.2 3.5,8.2"/><line x1="6.2" y1="8.2" x2="6.2" y2="17"/><line x1="12" y1="8.2" x2="12" y2="17"/><line x1="17.8" y1="8.2" x2="17.8" y2="17"/><line x1="3.5" y1="19.5" x2="20.5" y2="19.5"/>`,
  license: `<path d="M3.2 6.2H18.5L20.8 8.5V10.5L19.2 12L20.8 13.5V17.8H3.2V13.5L4.8 12L3.2 10.5V6.2Z"/><polygon points="12,9.5 14.5,12 12,14.5 9.5,12"/>`,
  note: `<path d="M5 3.5H15.2L19 7.3V20.5H5V3.5Z"/><polyline points="14.8,3.5 14.8,7.7 19,7.7"/><line x1="8.2" y1="11.5" x2="15.8" y2="11.5"/><line x1="8.2" y1="15.5" x2="13.5" y2="15.5"/>`,
  custom: `<line x1="4" y1="6.5" x2="20" y2="6.5"/><rect x="8.2" y="4.5" width="3.6" height="4" fill="#000"/><line x1="4" y1="12" x2="20" y2="12"/><rect x="13.2" y="10" width="3.6" height="4" fill="#000"/><line x1="4" y1="17.5" x2="20" y2="17.5"/><rect x="6.5" y="15.5" width="3.6" height="4" fill="#000"/>`,
};

const browser = await Browser.launch({ width: 144, height: 144 });
const page = await browser.newPage({ width: 144, height: 144, dsf: 1 });

try {
  await page.goto("about:blank", { settleMs: 100 });
  for (const [name, body] of Object.entries(ICONS)) {
    const svg = wrapSvg(body);
    const dataUrl = await page.eval(async (markup) => {
      const img = new Image();
      const url = URL.createObjectURL(new Blob([markup], { type: "image/svg+xml" }));
      await new Promise((resolve, reject) => {
        img.onload = resolve;
        img.onerror = reject;
        img.src = url;
      });
      const canvas = document.createElement("canvas");
      canvas.width = 72;
      canvas.height = 72;
      const ctx = canvas.getContext("2d");
      ctx.clearRect(0, 0, 72, 72);
      ctx.drawImage(img, 0, 0, 72, 72);
      URL.revokeObjectURL(url);
      return canvas.toDataURL("image/png");
    }, svg);
    const b64 = dataUrl.replace(/^data:image\/png;base64,/, "");
    fs.writeFileSync(path.join(OUT_DIR, `${name}.png`), Buffer.from(b64, "base64"));
  }
  console.log(`Generated ${Object.keys(ICONS).length} Endfield UI icons in ${OUT_DIR}`);
} finally {
  await browser.close();
  process.exit(0);
}
