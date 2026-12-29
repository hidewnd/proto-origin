import { approvalPresenter } from "./approvals.js";
import { mountBrowserImport } from "./browser-import.js";
import { renderConnections, clearConnections } from "./connections.js";
import { TemplateLibrary, groups } from "./template-library.js";
import { mountTerrains, redrawStaticTerrains, unmountTerrains } from "./terrain.js";
import { initControls, closeSelectMenu } from "./controls.js";

const app = document.querySelector("#app");
const REPO_URL = "https://github.com/hidewnd/proto-origin";
const systemDark = matchMedia("(prefers-color-scheme: dark)");
const themeModes = [
  ["system", "跟随系统", "System"],
  ["light", "浅色", "Light"],
  ["dark", "深色", "Dark"],
];
let library,
  editTemplate = null,
  templateQuery = "";
const isCreating = () => view === "vault" && editing != null && !editing.id;
let sessionEpoch = 0;
let syncFailed = false;
let railExpanded = false;
let expiryTimer;
let status = { preferences: {} },
  view = "welcome",
  category = "all",
  query = "",
  items = [],
  categories = [],
  categoryOrder = [],
  uncategorizedName = null,
  selected = null,
  editing = null,
  dirty = false,
  recovery = "",
  restore = null,
  currentVaultSummary = null,
  renderId = 0;

// 锁定、导航导致的旧会话结果属于生命周期取消，不是用户操作失败。
class LifecycleCanceled extends Error {}

const invoke = async (action, args = {}) => {
  const epoch = sessionEpoch;
  try {
    const result = await window.__TAURI__.core.invoke("dispatch", {
      action,
      args,
    });
    if (epoch !== sessionEpoch) throw new LifecycleCanceled();
    return result;
  } catch (cause) {
    if (epoch !== sessionEpoch) throw new LifecycleCanceled();
    if (cause === "EDIT_CONFLICT")
      throw new Error(t("编辑冲突。其他操作也修改了同一字段，草稿已保留。请先复制要保留的内容，再取消编辑查看最新版本。", "Edit conflict. Your draft is intact. Copy the changes you want to keep, then cancel editing to view the latest version."));
    if (cause === "SSH_KEY_IN_USE")
      throw new Error(t("修改后，服务器将无法通过名称或别名唯一确定 SSH 密钥。请先把服务器的「关联密钥说明」改为对应密钥详情中的条目 ID。", "A server would lose its key reference or match multiple SSH keys. First set its key reference to the item ID shown in the intended key’s details."));
    throw cause;
  }
};

const en = () =>
  status.preferences.language === "en" ||
  (status.preferences.language !== "zh" && navigator.language.startsWith("en"));
const t = (zh, english) => (en() ? english : zh);
const onWindows = () => status.platform === "windows";
const onMac = () => status.platform === "macos";

function touchIdErrorMessage(cause) {
  const reason = String(cause);
  if (reason.includes("TOUCH_ID_CANCELLED"))
    return t("已取消触控 ID 验证，可以重试。", "Touch ID verification was canceled. Try again.");
  if (reason.includes("TOUCH_ID_FAILED"))
    return t("触控 ID 未能识别指纹，请重试。", "Touch ID did not recognize your fingerprint. Try again.");
  if (reason.includes("TOUCH_ID_LOCKOUT"))
    return t("触控 ID 已因多次失败被暂时锁定，请使用主密码或在系统解锁后重试。", "Touch ID is locked after too many attempts. Use your master password or unlock macOS first.");
  if (reason.includes("SCREEN_LOCKED") || reason.includes("TOUCH_ID_SESSION_CHANGED"))
    return t("会话已更改，请解锁 macOS 后重试。", "Your session changed. Unlock your Mac and try again.");
  if (reason.includes("TOUCH_ID_KEY_UNAVAILABLE"))
    return t("无法读取本机指纹解锁材料，请使用主密码解锁并在设置中重新开启。", "Could not read local Touch ID unlock credentials. Unlock with your master password and re-enable Touch ID in Settings.");
  if (reason.includes("TOUCH_ID_UNAVAILABLE") || reason.includes("TOUCH_ID_DISABLED"))
    return t("当前无法使用触控 ID，请检查系统指纹设置或使用主密码解锁。", "Touch ID is currently unavailable. Check System Settings or unlock with your master password.");
  return reason;
}

let touchIdResizeObserver = null;
let touchIdEmbeddedActive = false;
let touchIdStartInFlight = false;
let touchIdEpoch = 0;
let touchIdFrameRaf = 0;
let unlockRefreshInFlight = false;
let unlockRetryTimer = null;

function canUseEmbeddedTouchId() {
  return (
    view === "unlock" &&
    onMac() &&
    status.touch_id_enabled &&
    status.touch_id_available &&
    !document.hidden &&
    !document.querySelector("dialog[open]")
  );
}

function embeddedTouchIdRect() {
  const anchor = app.querySelector(".auth-touchid-anchor");
  if (!anchor) return null;
  const rect = anchor.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;
  return {
    x: rect.left,
    y: rect.top,
    width: rect.width,
    height: rect.height,
    viewportHeight: window.innerHeight,
    dark: document.body.classList.contains("dark"),
  };
}

function setEmbeddedSlotState(active) {
  touchIdEmbeddedActive = active;
  app.querySelector(".auth-touchid-slot")?.classList.toggle("is-native-active", active);
}

function stopEmbeddedTouchId() {
  touchIdEpoch++;
  if (touchIdFrameRaf) {
    cancelAnimationFrame(touchIdFrameRaf);
    touchIdFrameRaf = 0;
  }
  if (touchIdResizeObserver) {
    touchIdResizeObserver.disconnect();
    touchIdResizeObserver = null;
  }
  const shouldStop = touchIdEmbeddedActive || touchIdStartInFlight;
  // 立即清理在途标志，防止在等待原生调用返回期间取消后永久阻塞后续 Touch ID 启动。
  touchIdStartInFlight = false;
  setEmbeddedSlotState(false);
  if (shouldStop && window.__TAURI__) {
    invokeUpdate("touch_id_embed_stop").catch(() => {});
  }
}

function syncEmbeddedTouchIdFrame() {
  if (!touchIdEmbeddedActive || !window.__TAURI__) return;
  if (touchIdFrameRaf) cancelAnimationFrame(touchIdFrameRaf);
  touchIdFrameRaf = requestAnimationFrame(() => {
    touchIdFrameRaf = 0;
    if (!touchIdEmbeddedActive) return;
    const rect = embeddedTouchIdRect();
    if (!rect) return;
    invokeUpdate("touch_id_embed_frame", rect).catch(() => {});
  });
}

async function startEmbeddedTouchId() {
  if (!window.__TAURI__ || !canUseEmbeddedTouchId() || touchIdStartInFlight) {
    if (!canUseEmbeddedTouchId()) stopEmbeddedTouchId();
    return;
  }
  const rect = embeddedTouchIdRect();
  if (!rect) return;
  const epoch = ++touchIdEpoch;
  touchIdStartInFlight = true;
  try {
    const result = await invokeUpdate("touch_id_embed_start", rect);
    if (epoch !== touchIdEpoch || !canUseEmbeddedTouchId()) {
      if (result?.active) invokeUpdate("touch_id_embed_stop").catch(() => {});
      setEmbeddedSlotState(false);
      return;
    }
    const active = Boolean(result?.active);
    setEmbeddedSlotState(active);
    if (active) {
      const slot = app.querySelector(".auth-touchid-slot");
      const pod = app.querySelector(".auth-pod");
      if (typeof ResizeObserver !== "undefined") {
        touchIdResizeObserver?.disconnect();
        touchIdResizeObserver = new ResizeObserver(() => syncEmbeddedTouchIdFrame());
        if (slot) touchIdResizeObserver.observe(slot);
        if (pod) touchIdResizeObserver.observe(pod);
        touchIdResizeObserver.observe(document.body);
      }
      syncEmbeddedTouchIdFrame();
    }
  } catch (e) {
    if (epoch === touchIdEpoch) {
      setEmbeddedSlotState(false);
      const errNode = app.querySelector("#auth-error");
      const reason = String(e);
      if (
        errNode &&
        errNode.isConnected &&
        !reason.includes("TOUCH_ID_DISABLED") &&
        !reason.includes("SCREEN_LOCKED")
      ) {
        errNode.textContent = touchIdErrorMessage(reason);
      }
    }
  } finally {
    if (epoch === touchIdEpoch) touchIdStartInFlight = false;
  }
}
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const icon = (key, cls = "") =>
  `<span class="glyph glyph-${key} ${cls}" style="--glyph:url('icons/${key}.png')" aria-hidden="true"></span>`;
const spectrum = () =>
  `<span class="ef-spectrum" aria-hidden="true"><i></i><i></i><i></i></span>`;
const signalBars = (activeCount = 5) =>
  `<span class="ef-signal-bars" aria-hidden="true">${Array.from({ length: 6 }, (_, i) => `<i class="${i < activeCount ? "on" : ""}"></i>`).join("")}</span>`;
const efScript = (text) =>
  `<span class="ef-script" title="${esc(text)}">${esc(text)}</span>`;
class DeviceStatus extends HTMLElement {
  connectedCallback() {
    this.innerHTML = `
    <span class="ef-device-icon" aria-hidden="true">
      <svg width="13" height="13" viewBox="0 0 16 16" fill="none">
        <path d="M8 1.5L13.5 3.6V7.6C13.5 11.1 11.1 13.7 8 14.7C4.9 13.7 2.5 11.1 2.5 7.6V3.6L8 1.5Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/>
        <rect x="6.5" y="6.8" width="3" height="3.2" rx="0.5" fill="#ffd800"/>
      </svg>
    </span>
    ${signalBars(5)}
    <span class="ef-device-icon ef-device-icon--battery" role="img" hidden>
      <svg aria-hidden="true" width="20" height="12" viewBox="0 0 22 12" fill="none">
        <rect x="1" y="1.5" width="17" height="9" rx="1.5" stroke="currentColor" stroke-opacity="0.65" stroke-width="1.2"/>
        <rect data-level x="3" y="3.5" width="0" height="5" rx="0.6" fill="currentColor"/>
        <rect x="19" y="4" width="2" height="4" rx="0.5" fill="currentColor" fill-opacity="0.55"/>
      </svg>
      <span data-percent></span>
    </span>
    <time class="ef-device-clock"></time>`;
    document.addEventListener("visibilitychange", this.refresh);
    window.addEventListener("focus", this.refresh);
    this.refresh();
  }

  disconnectedCallback() {
    clearTimeout(this.timer);
    document.removeEventListener("visibilitychange", this.refresh);
    window.removeEventListener("focus", this.refresh);
  }

  refresh = async () => {
    clearTimeout(this.timer);
    if (document.hidden) return;
    const now = new Date();
    this.querySelector("time").textContent = now.toLocaleTimeString([], {
      hour: "2-digit", minute: "2-digit", hourCycle: "h23",
    });
    // 对齐系统时间，每个整分钟都刷新；休眠或校时后直接读取当前时间。
    this.timer = setTimeout(this.refresh, 15000 - now.getTime() % 15000);
    if (!window.__TAURI__ || this.reading) return;

    this.reading = true;
    const battery = this.querySelector(".ef-device-icon--battery");
    let percent = null;
    let charging = false;
    try {
      const power = await invoke("battery_status");
      if (!power) {
        battery.hidden = true;
        return;
      }
      ({ percent, charging } = power);
    } catch (cause) {
      if (cause instanceof LifecycleCanceled) return;
      // 读数暂不可用时清除旧电量，下一次刷新会重新读取。
    } finally {
      this.reading = false;
    }
    const value = percent === null ? "—" : `${percent}%`;
    const label = percent === null ? t("电量暂不可用", "Battery level unavailable")
      : t(`电量 ${value}`, `Battery ${value}`) + (charging ? t("，充电中", ", charging") : "");
    battery.querySelector("[data-level]").setAttribute("width", String(13 * (percent ?? 0) / 100));
    battery.querySelector("[data-percent]").textContent = charging ? `${value} ⚡︎` : value;
    battery.title = label;
    battery.setAttribute("aria-label", label);
    battery.hidden = false;
  };
}
customElements.define("device-status", DeviceStatus);

function fieldName(field, template) {
  const definition = library.definition(template, field);
  return definition && (!template.tag || definition.label.includes(field.label))
    ? t(...definition.label)
    : field.label;
}

let toastTimer;
function toast(message) {
  const node = document.querySelector("#toast");
  node.textContent = message;
  node.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (node.style.display = "none"), 3500);
}

function error(e) {
  if (e instanceof LifecycleCanceled) return;
  toast(
    status.unlocked
      ? String(e)
      : t("操作未完成，请重试。", "Could not complete the action. Try again."),
  );
}

function normalizeThemeMode(mode) {
  return themeModes.some(([value]) => value === mode) ? mode : "system";
}

function applyTheme(mode = status.preferences.theme) {
  const effective = normalizeThemeMode(mode);
  const dark =
    effective === "dark" || (effective === "system" && systemDark.matches);
  if (document.body.classList.contains("dark") !== dark) {
    document.body.classList.toggle("dark", dark);
    redrawStaticTerrains();
    syncEmbeddedTouchIdFrame();
  }
  const sw = document.querySelector(".theme-switch");
  if (sw) {
    const index = themeModes.findIndex(([value]) => value === effective);
    const [, zh, english] = themeModes[index];
    sw.dataset.theme = effective;
    sw.style.setProperty("--theme-index", String(index));
    sw.querySelectorAll(".theme-option").forEach((btn, i) => {
      const active = i === index;
      btn.setAttribute("aria-checked", String(active));
      btn.tabIndex = active ? 0 : -1;
    });
    const labelNode = document.querySelector("#theme-mode-label");
    if (labelNode) labelNode.textContent = t(zh, english);
  }
}

async function saveTheme(mode) {
  try {
    await invoke("preferences", { theme: mode });
    status.preferences.theme = mode;
  } finally {
    // 写入失败时，界面也回到上一次已保存的主题。
    applyTheme();
  }
}

function prefs() {
  document.documentElement.lang = en() ? "en" : "zh-CN";
  document.body.classList.toggle("compact", status.preferences.density === "compact");
  document.body.classList.toggle("hide-key-hints", status.preferences.show_shortcut_hints === false);
  applyTheme();
}

function date(value) {
  return value == null
    ? t("未设置", "Not set")
    : new Date(value * 1000).toLocaleString(en() ? "en-US" : "zh-CN");
}

function vaultShortcut(key) {
  if (!onMac()) return { attr: "", hint: "" };
  const symbols = key === "Escape" ? "⎋" : key.replace("Meta+", "⌘");
  return {
    attr: ` aria-keyshortcuts="${key}"`,
    hint: `<kbd class="key-hint" aria-hidden="true">${symbols}</kbd>`,
  };
}

function button(label, action, cls = "", shortcut) {
  return `<button type="button" class="${cls}" data-action="${action}"${shortcut?.attr ?? ""}>${label}${shortcut?.hint ?? ""}</button>`;
}

function input(label, name, type = "text", value = "", extra = "") {
  return `<label>${label}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
}

function localUnlockFields(restoring) {
  const password = input(restoring ? t("新主密码", "New master password") : t("主密码", "Master password"),
    restoring ? "new_password" : "password", "password", "", 'required autocomplete="new-password" minlength="8"');
  const confirm = input(restoring ? t("确认新密码", "Confirm new password") : t("确认主密码", "Confirm password"),
    "confirm", "password", "", 'required autocomplete="new-password"');
  if (!onWindows()) return password + confirm;
  return `<label>${t("本机解锁方式", "Unlock this device with")}<select name="local_auth">
    <option value="hello">Windows Hello (PIN)</option>
    <option value="password">${t("主密码", "Master password")}</option>
  </select></label><p class="muted" data-hello-note>${t("在 Windows 系统弹窗里验证。换机时需要加密备份和恢复密钥。", "Verify in the Windows prompt. To move devices, keep your encrypted backup and recovery key.")}</p>${password}${confirm}`;
}

async function run(fn) {
  try {
    await fn();
  } catch (e) {
    error(e);
  }
}

function modal(title, body, buttons) {
  stopEmbeddedTouchId();
  const d = document.createElement("dialog");
  d.innerHTML = `<div class="dialog-head"><h2>${title}</h2><button type="button" class="dialog-close" aria-label="${esc(t("关闭窗口", "Close dialog"))}" title="${esc(t("关闭", "Close"))}">×</button></div><div class="dialog-body">${body}</div><div class="dialog-foot"><p class="error" role="alert"></p><div class="actions"></div></div>`;
  document.body.append(d);
  const closeBtn = d.querySelector(".dialog-close");
  closeBtn.onclick = () => {
    if (d.dataset.busy === "true") return;
    d.close();
  };
  for (const [label, cls, fn] of buttons) {
    const b = document.createElement("button");
    b.textContent = label;
    b.className = cls;
    b.onclick = async () => {
      b.disabled = true;
      try {
        if ((await fn(d)) !== false) {
          d.close();
          d.remove();
        }
      } catch (e) {
        if (e instanceof LifecycleCanceled) return;
        if (d.isConnected) d.querySelector(".error").textContent = String(e);
      } finally {
        b.disabled = d.dataset.busy === "true" || b.dataset.unavailable === "true";
      }
    };
    d.querySelector(".actions").append(b);
  }
  d.addEventListener("close", () => {
    d.remove();
    if (canUseEmbeddedTouchId()) requestAnimationFrame(() => startEmbeddedTouchId());
  });
  d.showModal();
  return d;
}

const showApproval = approvalPresenter({
  invoke,
  t,
  esc,
  modal,
  error,
  unlocked: () => status.unlocked,
  onPresented: () => invoke("approval_window_hide").catch(() => {}),
});

const updates = {
  available: null,
  dismissed: null,
  checking: false,
  installing: false,
  ready: false,
  requested: false,
  message: "",
  failed: false,
};

// 更新属于应用生命周期，切换或锁定密钥库时仍需接收下载结果。
const invokeUpdate = (action, args = {}) =>
  window.__TAURI__.core.invoke("dispatch", { action, args });

function renderUpdates() {
  const controls = document.querySelector("#update-controls");
  if (controls) {
    controls.innerHTML = `${button(updates.checking ? t("正在检查…", "Checking…") : t("检查更新", "Check for updates"), "update-check", "secondary")}
      ${updates.available ? button(t(`更新至 ${esc(updates.available.version)}`, `Update to ${esc(updates.available.version)}`), "update-open", "primary") : ""}
      <p class="${updates.failed ? "error" : "muted"}" role="status">${esc(updates.message)}</p>`;
    controls.querySelector('[data-action="update-check"]').disabled = updates.checking || updates.installing;
    const install = controls.querySelector('[data-action="update-open"]');
    if (install) install.disabled = updates.installing;
  }
  const notice = document.querySelector("#update-notice");
  if (!notice) return;
  const safeView = ["welcome", "unlock", "password-unlock", "entry-options", "vault", "settings", "backup", "about", "mcp", "sync"].includes(view);
  if (updates.requested && updates.ready && safeView && !document.hidden && !updates.installing &&
      updates.available && !document.querySelector("dialog[open]")) {
    updates.requested = false;
    queueMicrotask(() => run(openUpdate));
  }
  notice.hidden = !updates.ready || document.hidden || !safeView || updates.installing ||
    !updates.available || updates.dismissed === updates.available.version;
  if (notice.hidden) return;
  notice.innerHTML = `<span>${esc(t(`发现新版本 ${updates.available.version}`, `Version ${updates.available.version} is available`))}</span><div class="actions"><button type="button" class="secondary" data-update-open>${t("查看更新", "View update")}</button><button type="button" class="ghost" data-update-later>${t("稍后", "Later")}</button></div>`;
  notice.querySelector("[data-update-open]").onclick = () => run(openUpdate);
  notice.querySelector("[data-update-later]").onclick = () => {
    updates.dismissed = updates.available.version;
    renderUpdates();
  };
}

async function checkUpdates() {
  if (updates.checking || updates.installing) return;
  updates.checking = true;
  updates.message = t("正在连接 GitHub Releases…", "Connecting to GitHub Releases…");
  updates.failed = false;
  renderUpdates();
  try {
    updates.available = await invokeUpdate("update_check");
    updates.dismissed = null;
    updates.message = updates.available
      ? t(`发现新版本 ${updates.available.version}`, `Version ${updates.available.version} is available`)
      : t("当前已是最新版本。", "You are up to date.");
  } catch (cause) {
    updates.failed = true;
    updates.message = t("检查更新失败，请重试。", "Could not check for updates. Try again.") + ` ${String(cause)}`;
  } finally {
    updates.checking = false;
    renderUpdates();
  }
}

async function openUpdate() {
  if (!updates.available || updates.installing || document.querySelector("#update-dialog")) return;
  const previousEditor = editing;
  await leave(async () => {
    const update = updates.available;
    if (!update) return;
    if (previousEditor && !editing) render();
    const dialog = modal(
      esc(t(`更新至 ${update.version}`, `Update to ${update.version}`)),
      `<p class="update-notes">${esc(update.notes || t("此版本未提供更新说明。", "No release notes provided."))}</p><p class="muted">${onWindows()
        ? t("更新将退出并重新启动程序。请先断开 AI 客户端的 MCP 连接，以便更新桥接程序。", "The app will quit and restart. Disconnect MCP in your AI clients so the bridge can be updated.")
        : t("更新完成后将重新启动程序。", "The app will restart after the update.")}</p><p data-update-progress role="status"></p>`,
      [
        [t("稍后", "Later"), "ghost", () => {
          updates.dismissed = update.version;
          renderUpdates();
        }],
        [t("更新并重启", "Update and restart"), "primary", async (node) => {
          if (updates.installing) return false;
          updates.installing = true;
          node.dataset.busy = "true";
          renderUpdates();
          node.querySelectorAll("button").forEach((button) => { button.disabled = true; });
          node.querySelector("[data-update-progress]").textContent = t("正在下载并验证更新，请稍候…", "Downloading and verifying the update. Please wait…");
          try {
            await invokeUpdate("update_install", { version: update.version });
            node.querySelector("[data-update-progress]").textContent = t("更新已就绪，正在重新启动…", "Update ready. Restarting…");
            return false;
          } catch (cause) {
            updates.installing = false;
            delete node.dataset.busy;
            node.querySelector("[data-update-progress]").textContent = "";
            node.querySelectorAll("button").forEach((button) => { button.disabled = false; });
            renderUpdates();
            throw cause;
          }
        }],
      ],
    );
    dialog.id = "update-dialog";
    dialog.addEventListener("cancel", (event) => {
      if (updates.installing) event.preventDefault();
    });
  });
}

async function leave(next) {
  if (!dirty) {
    await next();
    return;
  }
  modal(
    t("保存这次更改？", "Save your changes?"),
    `<p class="muted">${t("离开后，未保存的输入将被清除。", "Unsaved changes will be cleared when you leave.")}</p>`,
    [
      [t("继续编辑", "Keep editing"), "ghost", () => {}],
      [
        t("放弃更改", "Discard"),
        "danger",
        async () => {
          dirty = false;
          editing = null;
          await next();
        },
      ],
      [
        t("保存", "Save"),
        "primary",
        async () => {
          await save();
          await next();
        },
      ],
    ],
  );
}

function resetSensitive() {
  closeContextMenu();
  closeSelectMenu();
  unmountTerrains();
  clearTimeout(expiryTimer);
  clearTimeout(searchTimer);
  clearTimeout(toastTimer);
  clearTimeout(unlockRetryTimer);
  unlockRetryTimer = null;
  stopEmbeddedTouchId();
  const toastNode = document.querySelector("#toast");
  toastNode.textContent = "";
  toastNode.style.display = "none";
  sessionEpoch++;
  renderId++;
  clearConnections();
  document.querySelectorAll("dialog").forEach((d) => {
    // 安装弹窗只含公开版本信息，锁屏后仍需保留忙碌保护和下载错误。
    if (d.id !== "update-dialog" || d.dataset.busy !== "true") d.remove();
  });
  editing = null;
  editTemplate = null;
  templateQuery = "";
  selected = null;
  dirty = false;
  recovery = "";
  restore = null;
  currentVaultSummary = null;
  query = "";
  category = "all";
  syncFailed = false;
  items = [];
  categories = [];
  categoryOrder = [];
  uncategorizedName = null;
  app.replaceChildren();
}

async function refresh() {
  status = await invoke("status");
  prefs();
}

// 锁屏/休眠期间系统生物识别可能暂不可用，唤醒或切回窗口时重新校验解锁状态与模板可用性。
async function refreshUnlockAvailability(retryAfterWake = false) {
  if (
    !window.__TAURI__ ||
    view !== "unlock" ||
    status.unlocked ||
    document.hidden ||
    unlockRefreshInFlight
  ) {
    return;
  }
  const epoch = sessionEpoch;
  const prev = status;
  unlockRefreshInFlight = true;
  let next;
  try {
    next = await invoke("status");
  } catch {
    return;
  } finally {
    unlockRefreshInFlight = false;
  }
  if (epoch !== sessionEpoch || view !== "unlock") return;
  const changed =
    Boolean(prev.unlocked) !== Boolean(next.unlocked) ||
    prev.vault_count !== next.vault_count ||
    prev.current_index !== next.current_index ||
    Boolean(prev.windows_hello) !== Boolean(next.windows_hello) ||
    (prev.preferences?.verify_start !== false) !== (next.preferences?.verify_start !== false) ||
    Boolean(prev.touch_id_enabled) !== Boolean(next.touch_id_enabled) ||
    Boolean(prev.touch_id_available) !== Boolean(next.touch_id_available);
  status = next;
  if (status.unlocked) {
    await home();
    return;
  }
  if (!status.vault_count) {
    view = "welcome";
    render();
    return;
  }
  if (changed) {
    const pwdInput = app.querySelector('#unlock-form input[name="password"]');
    const draft = pwdInput?.value ?? "";
    const selStart = pwdInput?.selectionStart ?? null;
    const selEnd = pwdInput?.selectionEnd ?? null;
    render();
    if (draft) {
      const restored = app.querySelector('#unlock-form input[name="password"]');
      if (restored) {
        restored.value = draft;
        if (selStart !== null && selEnd !== null) {
          try {
            restored.setSelectionRange(selStart, selEnd);
          } catch {}
        }
      }
    }
  } else if (
    !touchIdEmbeddedActive &&
    canUseEmbeddedTouchId() &&
    !app.querySelector("#auth-error")?.textContent
  ) {
    requestAnimationFrame(() => startEmbeddedTouchId());
  }
  // 刚从合盖/睡眠恢复时 macOS LAContext 可能延迟就绪，补做一次有界探测。
  if (
    retryAfterWake &&
    onMac() &&
    status.touch_id_enabled &&
    !status.touch_id_available &&
    view === "unlock" &&
    !document.hidden
  ) {
    clearTimeout(unlockRetryTimer);
    unlockRetryTimer = setTimeout(() => refreshUnlockAvailability(false), 500);
  }
}

async function load() {
  const data = await invoke("list", { category, query });
  const order = data.category_order || [];
  const uncategorized = data.uncategorized_name || null;
  const categoriesChanged =
    uncategorized !== uncategorizedName ||
    order.length !== categoryOrder.length ||
    order.some((id, i) => id !== categoryOrder[i]) ||
    data.categories.length !== categories.length ||
    data.categories.some((c, i) => c.id !== categories[i].id || c.name !== categories[i].name);
  items = data.items;
  categories = data.categories;
  categoryOrder = order;
  uncategorizedName = uncategorized;
  const emptyTrash = app.querySelector('[data-action="trash-empty"]');
  if (emptyTrash) emptyTrash.disabled = !query && items.length === 0;
  scheduleExpiry();
  return categoriesChanged;
}

// 搜索与后台通知都能先读到新分类。保留原有的搜索框、导入菜单和未提交的表单。
async function refreshVaultList() {
  const categoriesChanged = await load();
  if (view !== "vault") return;
  if (categoriesChanged) {
    const strip = app.querySelector(".cat-strip");
    if (strip) {
      const focused = strip.querySelector("[data-cat]:focus")?.dataset.cat;
      const scroll = strip.scrollLeft;
      strip.innerHTML = categoryStripMarkup();
      strip.scrollLeft = scroll;
      if (focused) strip.querySelector(`[data-cat="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
      for (const title of app.querySelectorAll("#category-title, .list-head h2"))
        title.textContent = categoryTitle();
    }
    const back = app.querySelector('[data-action="return-to-list"] > span');
    if (back) back.textContent = "← " + categoryTitle();
    for (const select of document.querySelectorAll('#edit-form select[name="category"], #import-category')) {
      if (select.parentElement.querySelector('[aria-expanded="true"]')) closeSelectMenu();
      select.innerHTML = categoryOptions(select.value, select.id === "import-category");
    }
  }
  if (isCreating()) return;
  for (const count of app.querySelectorAll("#item-count, .list-head .ef-tag"))
    count.textContent = String(items.length).padStart(2, "0");
  const grid = app.querySelector("#grid-pane");
  if (grid) {
    grid.innerHTML = gridPaneMarkup();
    mountTerrains(grid);
  }
  const list = app.querySelector("#items");
  if (list) list.innerHTML = listMarkup();
}

async function home() {
  clearConnections();
  await refresh();
  if (!library && status.unlocked)
    library = new TemplateLibrary(await invoke("item_templates"));
  if (status.unlocked) {
    view = "vault";
    await load();
  } else view = status.vault_count ? "unlock" : "welcome";
  render();
}

function startupNotice() {
  if (!status.notice) return "";
  const notices = {
    "钥匙串未能解锁当前库，请输入主密码": onWindows()
      ? t("Windows 未能自动解锁当前库，请输入主密码。", "Windows could not unlock this vault. Enter your master password.")
      : t("钥匙串未能解锁当前库，请输入主密码。", "Keychain could not unlock this vault. Enter your master password."),
    "本机设置文件损坏，请使用主密码解锁": t(
      "本机设置文件损坏，已恢复默认设置。请使用主密码解锁。",
      "Device settings could not be read and defaults were restored. Unlock with your master password.",
    ),
  };
  return `<p class="notice" role="status">${esc(notices[status.notice] || t("请输入密码继续。", "Enter your password to continue."))}</p>`;
}

const vaultLabel = (index) => `${t("协议库", "Protocol vault")} ${index + 1}`;

function originiumCoreSvg() {
  return `<div class="ef-originium-core" aria-hidden="true">
    <div class="ef-originium-halo"></div>
    <svg viewBox="0 0 160 160" fill="none">
      <!-- 外围协议传送约束环 -->
      <circle cx="80" cy="80" r="74" stroke="currentColor" stroke-opacity="0.18" stroke-width="1"/>
      <circle cx="80" cy="80" r="62" stroke="currentColor" stroke-opacity="0.32" stroke-width="1" stroke-dasharray="3 5"/>
      <path d="M 24 44 A 67 67 0 0 1 136 44" stroke="#ffd800" stroke-width="2.2" stroke-linecap="butt"/>
      <path d="M 132 120 A 67 67 0 0 1 28 120" stroke="#48d2a0" stroke-opacity="0.7" stroke-width="1.5"/>
      <!-- 协议十字方位刻度 -->
      <line x1="80" y1="2" x2="80" y2="12" stroke="#ffd800" stroke-width="1.5"/>
      <line x1="80" y1="148" x2="80" y2="158" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <line x1="2" y1="80" x2="12" y2="80" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <line x1="148" y1="80" x2="158" y2="80" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <!-- 悬浮源石晶屑 -->
      <polygon points="34,58 38,62 34,66 30,62" fill="#ffd800" fill-opacity="0.85"/>
      <polygon points="126,94 130,98 126,102 122,98" fill="#cbff40" fill-opacity="0.75"/>
      <polygon points="118,46 121,49 118,52 115,49" fill="#48d2a0" fill-opacity="0.8"/>
      <!-- 多切面协议源石结晶体 -->
      <polygon points="80,26 108,60 100,114 80,134 60,114 52,60" fill="#14171d" stroke="#f4f4f0" stroke-opacity="0.55" stroke-width="1.2"/>
      <polygon points="80,26 108,60 80,78" fill="#232833" stroke="#ffd800" stroke-opacity="0.6" stroke-width="0.9"/>
      <polygon points="80,26 52,60 80,78" fill="#1a1e26" stroke="#f4f4f0" stroke-opacity="0.35" stroke-width="0.8"/>
      <polygon points="52,60 60,114 80,78" fill="#111419"/>
      <polygon points="108,60 100,114 80,78" fill="#1c2029"/>
      <polygon points="80,78 100,114 80,134 60,114" fill="#0d0f13" stroke="#ffd800" stroke-opacity="0.45" stroke-width="0.9"/>
      <!-- 源石内部能量折线脉络 -->
      <polyline points="80,32 80,78 65,108" stroke="#ffd800" stroke-width="1.8" stroke-linejoin="round"/>
      <polyline points="80,78 96,104 80,128" stroke="#cbff40" stroke-width="1.4" stroke-linejoin="round"/>
      <polygon points="80,68 88,78 80,88 72,78" fill="#ffd800"/>
    </svg>
    <span class="ef-originium-code">${efScript("PO-01")} // ${efScript("ORIGINIUM")}</span>
  </div>`;
}

function themeToggleButton(cls) {
  return `<button type="button" class="theme-toggle ${cls}" data-action="toggle-theme" title="${t("切换浅色或深色主题", "Toggle light or dark theme")}">
    <span class="theme-to-dark">${icon("theme-dark")}<span class="theme-shortcut-label">${t("黑夜模式", "Dark mode")}</span></span>
    <span class="theme-to-light">${icon("theme-light")}<span class="theme-shortcut-label">${t("白天模式", "Light mode")}</span></span>
  </button>`;
}

function authBackdrop() {
  return `<div class="auth-backdrop" aria-hidden="true">
    <canvas class="terrain-canvas" data-terrain="hero"></canvas>
  </div>
  <div class="auth-scrim" aria-hidden="true"></div>
  <div class="auth-grid-overlay" aria-hidden="true"></div>
  <svg class="auth-radar" viewBox="0 0 400 400" fill="none" aria-hidden="true">
    <circle cx="200" cy="200" r="185" stroke="currentColor" stroke-width="1" stroke-dasharray="6 10"/>
    <circle cx="200" cy="200" r="130" stroke="currentColor" stroke-width="1"/>
    <circle cx="200" cy="200" r="72" stroke="#ffd800" stroke-width="1.5" stroke-dasharray="28 14"/>
    <line x1="200" y1="0" x2="200" y2="400" stroke="currentColor" stroke-width="0.75" stroke-opacity="0.4"/>
    <line x1="0" y1="200" x2="400" y2="200" stroke="currentColor" stroke-width="0.75" stroke-opacity="0.4"/>
  </svg>
  <svg class="auth-corner-tl" viewBox="0 0 240 48" fill="none" aria-hidden="true">
    <path d="M0 1H188L204 17H240" stroke="currentColor" stroke-opacity="0.28"/>
    <rect x="0" y="0" width="28" height="3" fill="#ffd800"/>
    <rect x="34" y="0" width="8" height="3" fill="currentColor" fill-opacity="0.35"/>
  </svg>
  <svg class="auth-corner-br" viewBox="0 0 240 48" fill="none" aria-hidden="true">
    <path d="M240 47H52L36 31H0" stroke="currentColor" stroke-opacity="0.28"/>
    <rect x="212" y="45" width="28" height="3" fill="#ffd800"/>
    <rect x="198" y="45" width="8" height="3" fill="currentColor" fill-opacity="0.35"/>
  </svg>
  <div class="ef-hud-rail ef-hud-rail--top">
    <span aria-hidden="true">${efScript("ENDFIELD INDUSTRIES")} // ${efScript("PROTOCOL-ORIGINIUM")}</span>
    <device-status class="ef-device-status"></device-status>
  </div>
  <div class="ef-hud-rail ef-hud-rail--bottom" aria-hidden="true">
    <span></span>
    <span class="ef-hatch-block"></span>
  </div>
  ${themeToggleButton("auth-theme-toggle")}`;
}

function auth(content) {
  const entry = view === "unlock" || view === "welcome";
  if (entry) {
    const stateLabel =
      view === "welcome"
        ? t("协议源石待机 // 未初始化", "PROTOCOL-ORIGINIUM // STANDBY")
        : t("协议源石已封印 // 等待认证", "ORIGINIUM SEALED // AUTH REQUIRED");
    app.innerHTML = `<main class="auth">
      ${authBackdrop()}
      <div class="auth-hud">
        <section class="auth-narrative" aria-hidden="true">
          <div class="ef-spine"></div>
          <div class="auth-narrative-body">
            ${originiumCoreSvg()}
            <div class="auth-kicker"><span class="auth-kicker-dot"></span><span>${stateLabel}</span></div>
            <h1 class="auth-display">// PROTOORIGIN</h1>
            <div class="auth-display-sub">${spectrum()}<span>${t("协议源石 · 本地零知识安全凭证中枢", "PROTOCOL-ORIGINIUM · ZERO-KNOWLEDGE VAULT")}</span></div>
          </div>
        </section>
        <section class="auth-pod auth-entry ef-brackets" aria-label="${t("终端认证", "Terminal authentication")}">
          <div class="auth-pod-head">
            <div class="auth-pod-brand">${icon("crystal")}<div><strong>ProtoOrigin</strong><span class="auth-pod-sub">${efScript("PROTOCOL-ORIGINIUM")}</span></div></div>
          </div>
          ${content}
          <p id="auth-error" class="error" role="alert"></p>
          ${button(t("更多选项", "More options"), "entry-options", "entry-more linkbutton")}
        </section>
      </div>
    </main>`;
    return;
  }
  app.innerHTML = `<main class="auth">
    ${authBackdrop()}
    <section class="auth-content ef-brackets ${view === "join" ? "auth-join" : ""}">
      <div class="auth-entry-brand-row">
        <span class="ef-tag"><span class="ef-tag-arrow">↘</span>PROTOORIGIN // TERMINAL</span>
        <span class="ef-hatch-block ef-hatch-block--ink" aria-hidden="true"></span>
      </div>
      ${content}
      <p id="auth-error" class="error" role="alert"></p>
    </section>
  </main>`;
}

function render(connectionOptions) {
  stopEmbeddedTouchId();
  renderId++;
  prefs();
  const startupPin = onWindows() && !status.windows_hello && status.preferences.verify_start === false;
  if (view === "welcome") {
    auth(
      `<p class="muted">${t("当前终端尚未初始化本地协议库。", "No local protocol vault initialized on this terminal.")}</p>` +
        button(t("初始化协议库", "Initialize protocol vault"), "create", "primary"),
    );
  } else if (view === "unlock" && onWindows() && (status.windows_hello || startupPin)) {
    const action = status.windows_hello ? "unlock_hello" : "unlock_startup_hello";
    auth(`${authVaultBanner()}<form id="unlock-form" class="stack" data-unlock="${action}">
      <button type="submit" class="primary">
        <svg aria-hidden="true" focusable="false" width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
          <circle cx="6" cy="3" r="1.6"/><circle cx="12" cy="3" r="1.6"/><circle cx="18" cy="3" r="1.6"/>
          <circle cx="6" cy="9" r="1.6"/><circle cx="12" cy="9" r="1.6"/><circle cx="18" cy="9" r="1.6"/>
          <circle cx="6" cy="15" r="1.6"/><circle cx="12" cy="15" r="1.6"/><circle cx="18" cy="15" r="1.6"/>
          <circle cx="12" cy="21" r="1.6"/>
        </svg>
        <span>${t("PIN 解锁", "Unlock with PIN")}</span>
      </button>
    </form>`);
  } else if (view === "unlock" || view === "password-unlock") {
    const touchIdUnlock =
      view === "unlock" &&
      onMac() &&
      status.touch_id_enabled &&
      status.touch_id_available;
    auth(`${authVaultBanner()}<form id="unlock-form" class="stack">
      ${input(t("主密码", "Master password"), "password", "password", "", 'required autocomplete="current-password" autofocus')}
      ${status.notice ? `<p class="muted" role="status">${t("本次需要输入密码。", "Enter your password this time.")}</p>` : ""}
      <button class="primary">${t("解锁协议库 ↗", "Unlock vault ↗")}</button>
      ${
        touchIdUnlock
          ? `<button type="button" class="auth-touchid-slot" data-action="retry-touch-id" title="${esc(t("轻触 Mac 触控 ID 即可解锁，点击可重新激活", "Rest finger on Touch ID to unlock, or click to reactivate"))}">
        <span class="auth-touchid-anchor" aria-hidden="true">${icon("fingerprint", "auth-touchid-fallback-icon")}</span>
        <span class="auth-touchid-label">${t("轻触触控 ID 直接解锁", "Rest finger on Touch ID to unlock")}</span>
      </button>`
          : ""
      }
      ${view === "password-unlock" ? button(t("返回", "Back"), "back", "ghost") : ""}
    </form>`);
  } else if (view === "entry-options") {
    auth(`<h1 tabindex="-1">${t("协议库与更多选项", "Vaults & more options")}</h1>
      ${
        status.vault_count > 0
          ? `<div class="entry-vaults">
        <div class="entry-vaults-head">
          <span class="field-label">${t("本机协议库", "Local protocol vaults")}</span>
          <span class="muted">${t(`共 ${status.vault_count} 个`, `${status.vault_count} total`)}</span>
        </div>
        <ul class="entry-vault-list" aria-label="${t("本机协议库列表", "Local protocol vaults")}">
          ${Array.from({ length: status.vault_count }, (_, i) => {
            const current = i === status.current_index;
            const label = vaultLabel(i);
            return `<li class="entry-vault-row ${current ? "is-current" : ""}">
              <span class="entry-vault-name">${icon(current ? "safe" : "lock")}<strong>${esc(label)}</strong>${current ? `<span class="badge ok">${t("当前", "Current")}</span>` : ""}</span>
              <span class="entry-vault-actions">
                ${current ? "" : `<button type="button" class="secondary" data-entry-switch="${i}">${t("切换", "Switch")}</button>`}
                <button type="button" class="ghost danger" data-delete-vault="${i}" aria-label="${esc(t(`删除 ${label}`, `Delete ${label}`))}">${t("删除", "Delete")}</button>
              </span>
            </li>`;
          }).join("")}
        </ul>
      </div>`
          : ""
      }
      <div class="auth-actions">
        ${startupPin ? button(`<span>${t("使用主密码", "Use master password")}</span><span class="ef-tag-arrow">↗</span>`, "password-unlock") : ""}
        ${button(`<span>${t("初始化新协议库", "Initialize new vault")}</span><span class="ef-tag-arrow">↗</span>`, "create")}
        ${button(`<span>${t("从加密备份恢复", "Restore from backup")}</span><span class="ef-tag-arrow">↗</span>`, "restore")}
        ${button(`<span>${t("接入已有协议库", "Join existing vault")}</span><span class="ef-tag-arrow">↗</span>`, "join")}
      </div>
      <div class="auth-options-foot">
        <div class="entry-languages" role="group" aria-label="${t("语言", "Language")}">
          <button type="button" lang="zh-CN" data-action="lang-zh" aria-pressed="${!en()}">简体中文</button>
          <button type="button" lang="en" data-action="lang-en" aria-pressed="${en()}">English</button>
        </div>
        ${button(`← ${t("返回", "Back")}`, "back", "secondary auth-back-btn")}
      </div>${startupNotice()}`);
  } else if (view === "create") {
    auth(
      `<h1>${t("初始化协议库", "Initialize protocol vault")}</h1><p class="muted">${onWindows() ? t("选择当前终端解锁协议库的方式。", "Choose how to unlock this vault on this terminal.") : t("主密码仅用于当前终端。请使用独有且足够长的密码。", "This master password protects this terminal. Choose a unique, long password.")}</p><form id="create-form" class="stack">${localUnlockFields(false)}<button class="primary">${t("生成恢复密钥 →", "Generate recovery key →")}</button>${button(t("取消", "Cancel"), "cancel-setup", "ghost")}</form>`,
    );
  } else if (view === "recovery") {
    auth(
      `<h1>${t("保存你的恢复密钥", "Save your recovery key")}</h1><p class="muted">${t("恢复密钥需与完整备份配合使用。请离线保存，并与备份分开保管。此密钥不会再次显示。", "Keep this key offline and separate from backups. Recovery requires a complete backup. This key will not be shown again.")}</p><div class="recovery-save"><p class="recovery">${esc(recovery)}</p>${button(t("导出凭证", "Export key file"), "recovery-export", "secondary")}</div><p class="muted">${t("凭证文件包含明文恢复密钥，请离线妥善保管。恢复协议库时可直接选择此文件。", "The key file contains your recovery key in plain text. Keep it safely offline. You can select it when restoring your vault.")}</p><form id="recovery-form" class="stack"><button class="primary">${t("已离线保存，完成初始化", "Saved offline · Initialize vault")}</button>${button(t("取消初始化", "Cancel setup"), "cancel-setup", "ghost")}</form>`,
    );
  } else if (view === "restore") {
    auth(
      `<h1>${t("恢复协议库", "Restore protocol vault")}</h1><p class="muted">${t("选择加密备份并校验。恢复将建立独立副本，现有协议库保持完整。", "Choose and verify an encrypted backup. Restore creates a separate copy.")}</p><form id="restore-form" class="stack"><label>${t("解密方式", "Unlock with")}<select name="mode"><option value="password">${t("备份导出时的主密码", "Password at backup time")}</option><option value="recovery">${t("恢复密钥", "Recovery key")}</option><option value="recovery_file">${t("恢复密钥凭证文件", "Recovery key file")}</option></select></label>${input(t("主密码或恢复密钥", "Password or recovery key"), "credential", "password", "", 'required autocomplete="off"')}<p class="muted" data-recovery-file-note hidden>${t("接下来选择 .pokey 恢复凭证，再选择对应的加密备份。", "Next, choose the .pokey recovery key file and its encrypted backup.")}</p><button class="primary">${t("选择文件并校验", "Choose file and verify")}</button>${button(t("返回", "Back"), "back", "ghost")}</form>`,
    );
  } else if (view === "restore-preview") {
    auth(
      `<h1>${t("备份已验证", "Backup verified")}</h1><div class="panel"><p class="field-label">${t("协议库编号", "Vault ID")}</p><p style="overflow-wrap:anywhere">${esc(restore.id)}</p><p class="muted">${t("有效条目", "Active items")}: ${restore.active} · ${t("回收站", "Trash")}: ${restore.trashed}<br>${t("导出于", "Exported")}: ${date(restore.exported_at)}</p></div><form id="restore-finish" class="stack">${restore.recovery ? localUnlockFields(true) : ""}<button class="primary">${t("恢复为独立协议库", "Restore as separate vault")}</button>${button(t("取消", "Cancel"), "back", "ghost")}</form>`,
    );
  } else if (view === "join" && !status.unlocked) {
    auth(
      `<h1>${t("接入已有协议库", "Join an existing vault")}</h1><div id="connection-page"></div>${button(t("返回", "Back"), "back", "ghost")}`,
    );
    advanced("join");
  } else {
    shell();
    if (view === "vault") renderDetail();
    else if (view === "settings") settings();
    else if (view === "backup") backup();
    else if (view === "about") about();
    else if (view === "join") joinPage();
    else advanced(view, connectionOptions);
  }
  bindForms();
  mountTerrains(app);
  if (view === "unlock" || view === "password-unlock")
    app.querySelector("#unlock-form input, #unlock-form .primary")?.focus();
  if (view === "unlock" && canUseEmbeddedTouchId())
    requestAnimationFrame(() => startEmbeddedTouchId());
  scheduleExpiry();
  renderUpdates();
}

function syncFooter() {
  const label = syncFailed
    ? t("同步未完成", "Sync incomplete")
    : t("已解锁", "Unlocked");
  return `<span class="dock-indicator ${syncFailed ? "warning" : ""}" aria-hidden="true"></span><span class="dock-state-label">${label}</span>`;
}

const uncategorizedTitle = () => uncategorizedName || t("未分类", "Uncategorized");

function categoryTitle() {
  if (category === "all") return t("全部条目", "All items");
  if (category === "trash") return t("回收站", "Trash");
  if (category === "uncategorized") return uncategorizedTitle();
  return (
    categories.find((entry) => entry.id === category)?.name ||
    t("分类", "Category")
  );
}

function categoryPill(id, title, glyph, sortable = false) {
  const active = view === "vault" && category === id && !isCreating();
  return `<button type="button" data-cat="${esc(id)}" ${sortable ? 'data-cat-sortable="1"' : ""} class="cat-pill ${active ? "active" : ""}" ${active ? 'aria-current="page"' : ""}>${icon(glyph)}<span>${esc(title)}</span></button>`;
}

function authVaultBanner() {
  if (!(status.vault_count > 1) || status.current_index == null) return "";
  const label = vaultLabel(status.current_index);
  return `<div class="auth-vault-bar">
    <span class="auth-vault-current">${icon("safe")}<strong>${esc(label)}</strong><span class="muted">${status.current_index + 1}/${status.vault_count}</span></span>
    ${button(t("切换 / 管理", "Switch / Manage"), "entry-options", "ghost auth-vault-manage")}
  </div>`;
}

function vaultDock() {
  const multi = status.vault_count > 1;
  const currentLabel = vaultLabel(status.current_index ?? 0);
  const switchLabel = multi
    ? `${currentLabel} · ${t("切换或管理协议库", "Switch or manage vaults")}`
    : `${currentLabel} · ${t("管理协议库", "Manage vaults")}`;
  const lockLabel = t("锁定协议库", "Lock vault");
  const toggleLabel = railExpanded
    ? t("收起导航轨", "Collapse rail")
    : t("展开导航轨", "Expand rail");
  const chooser =
    status.vault_count > 0
      ? `<div class="dock-vault-row">
      <strong class="dock-current" title="${esc(currentLabel)}">${esc(currentLabel)}</strong>
      <button type="button" id="vault-switch" class="dock-switch" aria-controls="vault-choices" aria-expanded="false" aria-label="${esc(switchLabel)}" title="${esc(switchLabel)}"><span>${multi ? t("切换", "Switch") : t("管理", "Manage")}</span>${icon("down")}</button>
    </div>
    <ul id="vault-choices" class="dock-choices" aria-label="${t("协议库管理", "Protocol vaults")}" hidden>
      ${Array.from({ length: status.vault_count }, (_, index) => {
        const current = index === status.current_index;
        const label = vaultLabel(index);
        return `<li><button type="button" class="dock-choice" data-vault-number="${index + 1}" aria-label="${esc(label)}" title="${esc(label)}" ${current ? 'aria-current="true" disabled' : ""}>
          <span class="dock-choice-name">${esc(label)}</span>${current ? '<span class="dock-check" aria-hidden="true">✓</span>' : ""}
        </button></li>`;
      }).join("")}
      <li class="dock-choices-sep" role="separator"></li>
      <li><button type="button" class="dock-choice dock-choice-action" data-action="manage-vaults" aria-label="${t("管理协议库", "Manage vaults")}" title="${t("管理协议库", "Manage vaults")}">
        ${icon("safe")}<span class="dock-choice-name">${t("管理协议库", "Manage vaults")}</span>
      </button></li>
      <li><button type="button" class="dock-choice dock-choice-action" data-action="create" aria-label="${t("新建协议库", "New vault")}" title="${t("新建协议库", "New vault")}">
        ${icon("plus")}<span class="dock-choice-name">${t("新建协议库", "New vault")}</span>
      </button></li>
    </ul>`
      : "";
  return `<footer class="vault-dock">${chooser}
    <div class="dock-status-row">
      <span id="vault-state" class="dock-state" role="status">${syncFooter()}</span>
      <button type="button" class="dock-lock" data-action="lock" aria-label="${lockLabel}" title="${lockLabel}">${icon("lock")}<span>${t("锁定", "Lock")}</span></button>
    </div>
    <div class="dock-tools-row">
      ${themeToggleButton("dock-theme")}
      <button type="button" class="rail-toggle" data-action="toggle-rail" aria-expanded="${railExpanded}" aria-label="${toggleLabel}" title="${toggleLabel}">
        ${icon("right")}<span class="rail-toggle-label">${railExpanded ? t("收起边栏", "Collapse") : t("展开", "Expand")}</span>
      </button>
    </div></footer>`;
}

function setVaultChoicesOpen(open, restoreFocus = true) {
  const trigger = app.querySelector("#vault-switch");
  const choices = app.querySelector("#vault-choices");
  if (!trigger || !choices) return;
  choices.hidden = !open;
  trigger.setAttribute("aria-expanded", String(open));
  if (open) {
    // macOS 鼠标点击按钮后焦点可能还在编辑器，确保 Esc 和方向键由切换菜单接收。
    trigger.focus({ preventScroll: true });
    choices
      .querySelector('[aria-current="true"]')
      ?.scrollIntoView({ block: "nearest" });
  } else if (restoreFocus) trigger.focus();
}

function categoryStripMarkup() {
  const customCat = !["all", "trash", "uncategorized"].includes(category);
  const renamableCat = customCat || category === "uncategorized";
  const byId = new Map(categories.map((c) => [c.id, c]));
  const orderedIds = categoryOrder.length
    ? categoryOrder
    : ["uncategorized", ...categories.map((c) => c.id)];
  const middlePills = orderedIds
    .map((id) => {
      if (id === "uncategorized")
        return categoryPill("uncategorized", uncategorizedTitle(), "uncategorized", true);
      const c = byId.get(id);
      return c ? categoryPill(c.id, c.name, "folder", true) : "";
    })
    .join("");
  return `${categoryPill("all", t("全部", "All"), "all")}
    ${middlePills}
    ${categoryPill("trash", t("回收站", "Trash"), "trash")}
    <button type="button" class="cat-add" data-action="category-new" aria-label="${t("新增分类", "Add category")}" title="${t("新增分类", "Add category")}">${icon("plus")}</button>
    ${renamableCat ? `<span class="cat-manage">${button(t("重命名", "Rename"), "category-rename", "ghost")}${customCat ? button(t("删除", "Delete"), "category-delete", "ghost danger") : ""}</span>` : ""}`;
}

function vaultTopbar() {
  const countText = String(items.length).padStart(2, "0");
  const find = vaultShortcut("Meta+F");
  return `<header class="vault-topbar">
    <div class="topbar-main">
      <div class="topbar-title-group">
        ${spectrum()}
        <div>
          <span class="ef-tag"><span class="ef-tag-arrow">↘</span>${efScript("VAULT")} // <span id="category-title">${esc(categoryTitle())}</span></span>
        </div>
        <span id="item-count" class="item-count" title="${t("条目计数", "Item count")}">${countText}</span>
      </div>
      <div class="topbar-right">
        <div class="searchbox">${icon("search")}<input type="search" id="search" value="${esc(query)}" placeholder="${t("检索凭证...", "Filter items...")}" aria-label="${t("搜索当前分类", "Search this category")}"${find.attr}>${find.hint}</div>
        ${category === "trash"
          ? `<button type="button" class="trash-empty danger" data-action="trash-empty" ${!query && !items.length ? "disabled" : ""}>${icon("trash")}${t("清空回收站", "Empty trash")}</button>`
          : '<div class="browser-import"></div>' + button(icon("plus") + t("新建条目", "New item"), "new", "primary new-entry", vaultShortcut("Meta+N"))}
      </div>
    </div>
    <div class="topbar-cats">
      <nav class="cat-strip" aria-label="${t("协议库分类", "Vault categories")}">
        ${categoryStripMarkup()}
      </nav>
    </div>
  </header>`;
}

function gridPaneMarkup() {
  if (!items.length) {
    return `<div class="empty-showcase ef-brackets">
      <div class="empty-visual">
        <canvas class="terrain-canvas" data-terrain="orbital"></canvas>
        <span class="empty-visual-tag">// PROTOCOL LATTICE · IDLE</span>
      </div>
      <div class="empty-copy">
        <span class="ef-tag"><span class="ef-tag-arrow">↘</span>${query ? "NO MATCH" : "NO RECORDS"}</span>
        <h3>${query ? t("没有匹配的凭据记录", "No matching records") : category === "trash" ? t("回收站为空", "Trash is empty") : t("当前分类暂无凭据", "No items in this view")}</h3>
        <p class="muted">${query ? t("请尝试调整检索关键词或切换其他分类。", "Try another keyword or switch category.") : category === "trash" ? t("移入回收站的条目会显示在这里。", "Items moved to trash will appear here.") : t("所有敏感字段均以零知识加密保存于本机。点击下方按钮建立第一条档案。", "All credentials stay encrypted locally. Create your first entry to begin.")}</p>
        ${category !== "trash" && !query ? button(icon("plus") + t("新建条目", "New item"), "new", "primary", vaultShortcut("Meta+N")) : ""}
      </div>
    </div>`;
  }
  return `<div class="card-grid">
    ${items
      .map((item, idx) => {
        const template = library.forItem(item);
        const state = {
          pending: t("待同步", "Pending"),
          conflict: t("有冲突", "Conflict"),
          synced: t("已同步", "Synced"),
        }[item.sync];
        const isExpired = expired(item);
        const diamondClass =
          item.sync === "conflict"
            ? "danger"
            : isExpired
              ? "warn"
              : item.sync === "synced"
                ? "ok"
                : "";
        const copyLabel = t("复制账号密码", "Copy username and password");
        return `<div class="tactical-card" data-item="${esc(item.id)}">
          <div class="card-head">
            <span class="item-icon">${icon(template.icon)}</span>
            <span class="row" style="gap:7px">
              <span class="ef-diamond ${diamondClass}" aria-hidden="true"></span>
              <span class="card-index">${String(idx + 1).padStart(2, "0")}</span>
            </span>
          </div>
          <div>
            <button type="button" class="card-title">${esc(item.name)}</button>
            <span class="card-type">${esc(t(...template.label))}</span>
          </div>
          <div class="card-foot">
            <span class="expiry-state">${expiryBadge(item)}</span>
            ${state ? `<span class="badge ${item.sync === "conflict" ? "danger" : item.sync === "synced" ? "ok" : ""}">${item.sync === "synced" ? "✓" : item.sync === "pending" ? "◷" : "!"} ${state}</span>` : `<span class="badge">${t("本机加密", "LOCAL")}</span>`}
            ${item.kind === "login" && !item.trashed ? `<button type="button" class="card-copy" data-copy-login title="${copyLabel}" aria-label="${copyLabel} · ${esc(item.name)}">${icon("copy")}${t("复制", "Copy")}</button>` : ""}
          </div>
          <span class="tactical-card-glow" aria-hidden="true"></span>
        </div>`;
      })
      .join("")}
  </div>`;
}

function compactListPane() {
  return `<section class="list-pane" aria-label="${t("条目索引", "Item index")}">
    <div class="list-head">
      <div class="row between">
        <h2>${esc(categoryTitle())}</h2>
        <span class="ef-tag">${String(items.length).padStart(2, "0")}</span>
      </div>
    </div>
    <div class="items" id="items">${listMarkup()}</div>
  </section>`;
}

function templateRows() {
  const words = templateQuery
    .toLocaleLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const filtered = library.entries.filter((entry) => {
    const vocabulary = [
      entry.id,
      ...entry.label,
      entry.keywords,
      ...entry.fields.flatMap((f) => f.label),
    ]
      .join(" ")
      .toLocaleLowerCase();
    return words.every((word) => vocabulary.includes(word));
  });
  if (!filtered.length)
    return `<p class="template-empty" role="status">${t("未检索到匹配的蓝图", "No matching blueprints")}</p>`;
  return groups
    .map(([group, zh, english]) => {
      const matches = filtered.filter((entry) => entry.group === group);
      if (!matches.length) return "";
      return `<section class="template-group" aria-labelledby="group-${group}">
      <h3 id="group-${group}">${t(zh, english)}</h3>
      ${matches
        .map(
          (entry) =>
            `<button type="button" data-template="${entry.id}" aria-pressed="${entry === editTemplate}">
              ${icon(entry.icon)}<span>${esc(t(...entry.label))}</span>${icon("right", "trailing")}
            </button>`,
        )
        .join("")}
    </section>`;
    })
    .join("");
}

function templatePane() {
  const find = vaultShortcut("Meta+F");
  return `<section class="list-pane template-pane" aria-labelledby="template-title">
    <div class="list-head">
      <div class="row between"><h2 id="template-title">${t("条目蓝图", "Blueprints")}</h2><span class="ef-tag">AIC // TPL</span></div>
      <div class="searchbox">${icon("search")}<input type="search" id="template-search" value="${esc(templateQuery)}" autocomplete="off" placeholder="${t("检索蓝图", "Search blueprints")}" aria-label="${t("检索蓝图", "Search blueprints")}"${find.attr}>${find.hint}</div>
    </div><div id="template-list" class="template-list">${templateRows()}</div></section>`;
}

function shell() {
  const railItems = [
    ["vault", "all", t("协议库", "Vault"), "01"],
    ["sync", "sync", t("终端与同步", "Terminals & sync"), "02"],
    ["mcp", "mcp", t("MCP 授权", "MCP access"), "03"],
    ["backup", "backup", t("备份与恢复", "Backups"), "04"],
    ["settings", "settings", t("终端设置", "Settings"), "05"],
    ["about", "about", t("关于", "About"), "06"],
  ];
  const stageMode = isCreating()
    ? "vault-stage--create"
    : selected || editing
      ? "vault-stage--split"
      : "vault-stage--grid";

  const workspaceHtml =
    view === "vault"
      ? `<section class="workspace">
          <canvas class="workspace-bg-canvas" data-terrain="helix" aria-hidden="true"></canvas>
          ${isCreating() ? "" : vaultTopbar()}
          <div class="vault-stage ${stageMode}">
            ${
              isCreating()
                ? `${templatePane()}<section class="detail-pane" id="detail" aria-label="${t("新建条目", "New item")}"></section>`
                : selected || editing
                  ? `${compactListPane()}<section class="detail-pane" id="detail" aria-label="${t("条目详情", "Item details")}"></section>`
                  : `<section class="grid-pane" id="grid-pane" aria-label="${t("条目总览", "Item overview")}">${gridPaneMarkup()}</section>`
            }
          </div>
        </section>`
      : `<section class="page-pane"><canvas class="workspace-bg-canvas" data-terrain="helix" aria-hidden="true"></canvas><div class="page-scroll"><div class="page-content" id="page"></div></div></section>`;

  app.innerHTML = `<main class="shell ${railExpanded ? "rail-expanded" : ""} ${isCreating() ? "creating" : ""}">
    <aside class="tactical-rail" aria-label="${t("主功能导轨", "Main navigation rail")}">
      <div class="rail-brand">
        <div class="rail-emblem">${icon("crystal")}</div>
        <div class="rail-brand-text">
          <strong>ProtoOrigin</strong>
          <small>${t("协议源石", "ENDFIELD VAULT")}</small>
        </div>
      </div>
      <nav class="rail-nav" aria-label="${t("工作区导航", "Workspace navigation")}">
        ${railItems
          .map(([id, glyph, title, code]) => {
            const active = view === id;
            const attr = id === "vault" ? 'data-cat="all"' : `data-page="${id}"`;
            return `<button type="button" ${attr} class="rail-btn ${active ? "active" : ""}" title="${esc(title)}" aria-label="${esc(title)}" ${active ? 'aria-current="page"' : ""}>
              ${icon(glyph)}<span class="rail-nav-label">${esc(title)}</span><span class="rail-nav-code">${code}</span>
            </button>`;
          })
          .join("")}
      </nav>
      ${vaultDock()}
    </aside>
    ${workspaceHtml}
  </main>`;
  const importMenu = app.querySelector(".browser-import");
  if (importMenu) mountBrowserImport(importMenu, {
    t, esc, icon, invoke, modal, run,
    categoryOptions: () => categoryOptions(category, true),
    async onImported({ nextCategory, message }) {
      // 导入不离开正在编辑的条目，刷新分类选项前先收集未保存的表单输入。
      if (!editing) {
        clearTimeout(searchTimer);
        query = "";
        category = nextCategory ?? (category === "all" ? "all" : "uncategorized");
        selected = null;
      }
      await load();
      if (editing) capture();
      render();
      toast(message);
    },
  });
}

function expired(item) {
  return item.expires != null && item.expires * 1000 <= Date.now();
}

function expiryBadge(item) {
  return expired(item)
    ? `<span class="badge warn">! ${t("已过期", "Expired")}</span>`
    : "";
}

function expirationText(item) {
  return item.expires == null
    ? t("未设置到期时间", "No expiration date")
    : `${t("到期时间", "Expires")} ${date(item.expires)} ${expired(item) ? t("· 已过期", "· Expired") : ""}`;
}

function scheduleExpiry() {
  clearTimeout(expiryTimer);
  if (!status.unlocked || view !== "vault") return;
  const now = Date.now();
  const deadlines = [...items, ...(!editing && selected ? [selected] : [])]
    .filter((item) => item.expires != null && item.expires * 1000 > now)
    .map((item) => item.expires * 1000);
  if (!deadlines.length) return;
  // 只在最近到期时更新状态节点，不重建列表或编辑表单，也不续期自动锁定。
  expiryTimer = setTimeout(
    () => {
      for (const node of document.querySelectorAll("[data-item]")) {
        const item = items.find((item) => item.id === node.dataset.item);
        if (item) {
          const target = node.querySelector(".expiry-state");
          if (target) target.innerHTML = expiryBadge(item);
        }
      }
      if (!editing && selected) {
        const node = document.querySelector("#detail-expiration");
        if (node) node.textContent = expirationText(selected);
      }
      scheduleExpiry();
    },
    Math.min(Math.max(0, Math.min(...deadlines) - now), 2147483647),
  );
}

function listMarkup() {
  if (!items.length)
    return `<p class="list-empty">${query ? t("未检索到匹配记录", "No matching records") : t("当前分类暂无记录", "No records yet")}</p>`;
  return items
    .map((item) => {
      const template = library.forItem(item);
      const state = {
        pending: t("待同步", "Pending"),
        conflict: t("有冲突", "Conflict"),
        synced: t("已同步", "Synced"),
      }[item.sync];
      return `<button type="button" class="item ${selected?.id === item.id ? "active" : ""}" data-item="${esc(item.id)}" aria-pressed="${selected?.id === item.id}">
      <span class="item-icon">${icon(template.icon)}</span><span class="item-info">
        <span class="item-name">${esc(item.name)}</span><span class="item-meta">${esc(t(...template.label))}
        <span class="expiry-state">${expiryBadge(item)}</span>${state ? `<span class="sync-label ${item.sync === "conflict" ? "danger" : ""}">${item.sync === "synced" ? "✓" : item.sync === "pending" ? "◷" : "!"} ${state}</span>` : ""}</span></span></button>`;
    })
    .join("");
}

function vaultBreadcrumbs(title) {
  const back = button(`<span>← ${esc(categoryTitle())}</span>`, "return-to-list", "", vaultShortcut("Meta+["));
  return `<div class="breadcrumbs">${back}<i>//</i><strong>${esc(title)}</strong></div>`;
}

function renderDetail() {
  scheduleExpiry();
  const el = document.querySelector("#detail");
  if (!el) return;
  if (editing) {
    editor(el);
    return;
  }
  if (!selected) return;
  const item = selected,
    template = library.forItem(item);
  const cat =
    categories.find((c) => c.id === item.category)?.name ||
    uncategorizedTitle();
  const meta = [
    ["name", t("名称", "Name"), item.name],
    ["alias", t("别名", "Alias"), item.alias],
    ["category", t("分类", "Category"), item.category ? cat : null],
    [
      "expires",
      t("到期时间", "Expires"),
      item.expires == null ? null : date(item.expires),
    ],
    ["notes", t("备注", "Notes"), item.notes],
  ];
  if (template.id === "rsa") meta.unshift(["item_ref", t("密钥条目 ID", "Key item ID"), item.id]);
  el.innerHTML = `<div class="inspect-layout"><div class="inspect-body">
    ${vaultBreadcrumbs(t(...template.label))}
    <div class="entry-hero">
      <div class="hero-icon">${icon(template.icon)}</div>
      <div style="flex:1;min-width:0"><h1 class="detail-title">${esc(item.name)}</h1><p>${item.alias ? esc(item.alias) + " · " : ""}<span id="detail-expiration">${expirationText(item)}</span></p></div>
      ${spectrum()}
    </div>
    <div class="read-fields">${item.fields.map((field) => fieldCard(field, template)).join("")}</div>
    <details class="extra-info read-extra"><summary>${icon("right")}${t("附加信息", "Additional information")}</summary>
      ${meta.map(([id, label, value]) => `<div class="field-card"><div><span class="field-label">${label}</span><p class="field-value">${value ? esc(value) : "—"}</p></div>${value ? copyButton(id, label) : ""}</div>`).join("")}
    </details></div>
    <div class="editor-actions">${
      item.trashed
        ? button(t("彻底移除", "Delete permanently"), "trash-delete", "danger ghost") +
          button(t("恢复条目", "Restore item"), "restore-item", "primary")
        : button(
            icon("trash") + t("移入回收站", "Move to trash"),
            "trash",
            "danger ghost",
          ) +
          button(icon("edit") + t("编辑条目", "Edit item"), "edit", "primary", vaultShortcut("Meta+E"))
    }</div></div>`;
}

function copyButton(id, label) {
  const title = esc(t("复制", "Copy") + " " + label);
  return `<button type="button" class="icon-button" data-copy="${esc(id)}" aria-label="${title}" title="${title}">${icon("copy")}</button>`;
}

function fieldCard(f, template) {
  const present = f.present ?? f.value != null,
    title = fieldName(f, template);
  const secret = f.mode === "secret" && present;
  const reveal = esc(t("显示", "Reveal") + " " + title);
  return `<div class="field-card"><div><span class="field-label">${esc(title)}</span>
    <p class="field-value ${secret ? "masked-value" : ""}" id="value-${esc(f.id)}">${secret ? "••••••••••••" : f.value != null ? esc(f.value) : "—"}</p></div>
    <div class="field-tools">${secret ? `<button type="button" class="icon-button" data-reveal="${esc(f.id)}" title="${reveal}" aria-label="${reveal}" aria-pressed="false">${icon("eye")}</button>` : ""}${present ? copyButton(f.id, title) : ""}</div></div>`;
}

function categoryOptions(value, allowNew = false) {
  const options = categories.map((c) =>
    `<option value="${esc(c.id)}" ${value === c.id ? "selected" : ""}>${esc(c.name)}</option>`,
  );
  if (allowNew) options.push(`<option value="new" ${value === "new" ? "selected" : ""}>${t("新建分类…", "New category…")}</option>`);
  return `<option value="">${esc(uncategorizedTitle())}</option>${options.join("")}`;
}

function editor(el) {
  const item = editing,
    template = editTemplate;
  const saveKey = vaultShortcut("Meta+S");
  const categoryKeys = t(
    "空格展开，↑ ↓ 移动，回车确认，Esc 关闭",
    "Space to open, ↑ ↓ to navigate, Return to select, Esc to close",
  );
  const usedByRule = new Set(template.required.flat());
  const always = new Set(
    template.required.filter((g) => g.length === 1).flat(),
  );
  const fields = item.fields
    .map((field, n) => {
      const role = library.definition(template, field);
      const custom = template.id === "custom" || !role;
      const name = fieldName(field, template);
      const id = "edit-field-" + n;
      const hint = role?.placeholder ? esc(t(...role.placeholder)) : "";
      const isSecret = field.mode === "secret";
      const rows = role?.lines || (field.mode === "multiline" ? 4 : 1);
      const multiline =
        isSecret ||
        field.mode === "multiline" ||
        custom ||
        /[\r\n]/.test(field.value ?? "");
      const attrs = `id="${id}" name="field-${n}" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" placeholder="${hint}" ${role && always.has(role.key) ? "required" : ""}`;
      const css = [
        role?.mono ? "mono" : "",
        isSecret ? "concealed" : "",
        rows === 1 ? "short" : "long",
      ].join(" ");
      const control = multiline
        ? `<textarea ${attrs} class="${css}" rows="${Math.min(5, rows)}">\n${esc(field.value ?? "")}</textarea>`
        : `<input type="text" ${attrs} class="${css}" value="${esc(field.value ?? "")}">`;
      return `<div class="form-row field-editor ${custom ? "custom-row" : ""}" data-field-index="${n}">
      ${
        custom
          ? `<div class="custom-field-settings"><label>${t("字段名称", "Field name")}<input name="label-${n}" value="${esc(field.label)}" autocomplete="off" required></label>
        <label>${t("字段类型", "Field type")}<select name="mode-${n}">${[
          ["secret", t("密值", "Secret")],
          ["text", t("文本", "Text")],
          ["multiline", t("多行文本", "Multiline")],
        ]
          .map(
            ([mode, label]) =>
              `<option value="${mode}" ${field.mode === mode ? "selected" : ""}>${label}</option>`,
          )
          .join("")}</select></label>
        <button type="button" class="icon-button" data-remove-field="${n}" aria-label="${t("移除字段", "Remove field")}">${icon("trash")}</button></div>`
          : ""
      }
      <label class="form-label" for="${id}">${esc(name || t("字段内容", "Field value"))}${role && always.has(role.key) ? '<b class="required" aria-hidden="true">*</b>' : role && !usedByRule.has(role.key) ? `<small>${t("可选", "Optional")}</small>` : ""}</label>
      <div class="control-wrap ${isSecret ? "has-toggle" : ""}">${control}
        ${isSecret ? `<button type="button" data-toggle-input="field-${n}" class="icon-button reveal-toggle" aria-pressed="false" aria-label="${esc(t("显示", "Reveal") + " " + name)}" title="${esc(t("显示", "Reveal") + " " + name)}">${icon("eye")}</button>` : ""}
      </div></div>`;
    })
    .join("");
  el.innerHTML = `<div class="editor-layout">
    <div class="editor-scroll"><div class="editor-inner">
    ${vaultBreadcrumbs(item.id ? t("编辑条目", "Edit item") : t("新建条目", "New item"))}
    <div class="entry-hero">
      <div class="hero-icon">${icon(template.icon)}</div>
      <div style="flex:1;min-width:0"><h1>${esc(t(...template.label))}</h1><p>${esc(t(...template.description))}</p></div>
      ${spectrum()}
    </div>
    <form id="edit-form" class="editor" autocomplete="off">
      <div class="form-row name-row"><label class="form-label" for="edit-name">${t("名称", "Name")}<b class="required" aria-hidden="true">*</b></label><input id="edit-name" name="name" type="text" value="${esc(item.name)}" placeholder="${esc(t("例如：", "e.g. ") + t(...template.nameExample))}" required></div>
      <div id="edit-fields">${fields}</div>
      ${template.id === "custom" ? button(icon("plus") + t("添加字段", "Add field"), "add-field", "add-field") : ""}
      <details class="extra-info" ${item.alias || item.category || item.notes || item.notes_editable || item.expires != null ? "open" : ""}><summary>${icon("right")}${t("附加信息", "Additional information")}</summary>
        <div class="extra-fields">${input(t("别名", "Alias"), "alias", "text", item.alias || "")}
          <label>${t("分类", "Category")}
            <span class="ef-select">
              <select name="category" data-native${onMac() ? ` aria-description="${categoryKeys}"` : ""}>${categoryOptions(item.category)}</select>
              ${icon("down", "ef-select-chevron")}
            </span>
          </label>
          ${input(t("到期时间（本机时区）", "Expiration (local time)"), "expires", "datetime-local", localDate(item.expires))}
          <label class="wide">${t("备注", "Notes")}<textarea name="notes" rows="3">\n${esc(item.notes || "")}</textarea></label>
          <label class="wide note-permission"><input type="checkbox" name="notes_editable" ${item.notes_editable ? "checked" : ""}>
            <span>${t("允许本机受信任客户端编辑或清空这条非敏感备注", "Allow trusted local clients to edit or clear this non-sensitive note")}
              <small>${t("需开启 MCP 元数据和备注整理，不授予读取权限。手动修改或同步变更后需重新勾选。", "Requires MCP metadata and note editing. Grants no read access. Opt in again after manual or synced changes.")}</small>
            </span></label></div>
      </details><p id="edit-error" class="error" role="alert"></p>
    </form></div></div>
    <div class="editor-actions"><span id="draft-state" role="status">${dirty ? t("更改尚未保存", "Unsaved changes") : ""}</span>
      ${button(t("取消", "Cancel"), "cancel-edit", "secondary", vaultShortcut("Escape"))}
      <button type="submit" class="primary" form="edit-form"${saveKey.attr}>${t("保存到本机", "Save locally")}${saveKey.hint}</button>
    </div></div>`;
  bindForms();
}

function localDate(v) {
  if (v == null) return "";
  const d = new Date(v * 1000);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}

function capture() {
  const form = document.querySelector("#edit-form");
  if (!form || !editing) return;
  const data = new FormData(form);
  editing.name = data.get("name");
  editing.alias = data.get("alias") || null;
  editing.category = data.get("category") || null;
  const notes = data.get("notes");
  editing.notes_editable = data.has("notes_editable");
  if (notes !== (editing.notes ?? "").replace(/\r\n?/g, "\n"))
    editing.notes = notes || null;
  const expires = data.get("expires");
  if (expires !== localDate(editing.expires)) {
    editing.expires = expires
      ? Math.floor(new Date(expires).getTime() / 1000)
      : null;
  }
  editing.fields.forEach((field, n) => {
    const value = data.get("field-" + n);
    // textarea 读取时会把 CRLF 规范成 LF，只改标题时仍保留已持有的原文。
    if (
      value !== null &&
      (value !== (field.value ?? "").replace(/\r\n?/g, "\n") ||
        (editing.kind === "custom" && field.value == null))
    ) {
      field.value = editing.kind !== "custom" && value === "" ? null : value;
    }
    if (data.has("label-" + n)) {
      field.label = data.get("label-" + n);
      field.mode = data.get("mode-" + n);
    }
  });
}

async function save() {
  const form = document.querySelector("#edit-form");
  if (!form || !editing) return;
  capture();
  if (!form.reportValidity())
    throw new Error(
      t("请检查表单中标记的字段。", "Check the highlighted fields."),
    );
  for (const group of editTemplate.required) {
    if (
      !group.some((key) =>
        editing.fields.some(
          (f) =>
            library.definition(editTemplate, f)?.key === key &&
            (f.value ?? "").length > 0,
        ),
      )
    ) {
      const names = group.map((key) =>
        t(...editTemplate.fields.find((f) => f.key === key).label),
      );
      const first = editing.fields.findIndex(
        (f) => library.definition(editTemplate, f)?.key === group[0],
      );
      form.elements.namedItem("field-" + first)?.focus();
      const message =
        names.length === 1
          ? t("请填写", "Enter ") + names[0]
          : t("请至少填写一项：", "Provide at least one of ") +
            names.join(t("、", ", "));
      throw new Error(message);
    }
  }
  const result = await invoke("save", { item: editing });
  dirty = false;
  editing = null;
  editTemplate = null;
  templateQuery = "";
  selected = await invoke("detail", { id: result.id });
  await load();
  render();
  toast(t("已保存到本机", "Saved locally"));
}

function startItem() {
  sessionEpoch++;
  templateQuery = "";
  editTemplate = library.byId.get("login");
  editing = library.draft(
    editTemplate,
    ["all", "trash", "uncategorized"].includes(category) ? null : category,
  );
  dirty = false;
  render();
  document.querySelector("#template-search")?.focus();
}

function switchTemplate(id) {
  const next = library.byId.get(id);
  if (!isCreating() || !next || editTemplate === next) return;
  capture();
  const changedFields =
    editing.fields.some(
      (f) =>
        (f.value ?? "") !== "" ||
        (editTemplate.id === "custom" &&
          (f.label !== "" || f.mode !== "secret")),
    ) ||
    (editTemplate.id === "custom" && editing.fields.length !== 1);
  const replace = () => {
    const { name, category, notes, alias, expires } = editing;
    editing = { ...library.draft(next, category), name, notes, alias, expires };
    editTemplate = next;
    document
      .querySelectorAll("[data-template]")
      .forEach((b) =>
        b.setAttribute("aria-pressed", String(b.dataset.template === id)),
      );
    renderDetail();
    document.querySelector("#edit-name")?.focus();
  };
  if (changedFields) {
    modal(
      t("切换条目蓝图？", "Switch item blueprint?"),
      `<p class="muted">${t("名称和附加信息会保留。切换后将清除当前蓝图的字段输入。", "The name and additional information will be kept. Values entered for this blueprint will be cleared.")}</p>`,
      [
        [t("继续编辑", "Keep editing"), "ghost", () => {}],
        [t("切换蓝图", "Switch blueprint"), "primary", replace],
      ],
    );
  } else replace();
}

function preferenceSelect(key, label, options) {
  const choices = options.map(([value, text]) =>
    `<option value="${value}" ${status.preferences[key] === value ? "selected" : ""}>${text}</option>`
  );
  return `<div class="setting-row"><label for="pref-${key}">${label}</label>
    <select id="pref-${key}" data-pref="${key}">${choices.join("")}</select></div>`;
}

function settings() {
  const currentTheme = normalizeThemeMode(status.preferences.theme);
  const activeMode = themeModes.find(([v]) => v === currentTheme) || themeModes[0];
  document.querySelector("#page").innerHTML =
    `<header class="ef-page-head">
      <div class="ef-page-head-main">
        <div class="ef-spine"></div>
        <div>
          <span class="ef-tag"><span class="ef-tag-arrow">↘</span>SYSTEM // PREFERENCES</span>
          <h1>${t("终端设置", "Terminal settings")}</h1>
          <p class="muted">${t("显示偏好与解锁方式仅作用于当前终端。", "Appearance and unlock preferences apply to this terminal only.")}</p>
        </div>
      </div>
      <div class="row">${spectrum()}${signalBars(5)}</div>
    </header>
    <div class="panel settings-panel">
      <div class="settings-section-head">
        <span class="settings-section-code">01</span>
        <h3>${t("界面", "Appearance")}</h3>
      </div>
      ${preferenceSelect("language", t("语言", "Language"), [
        ["system", t("跟随系统", "System")],
        ["zh", "简体中文"],
        ["en", "English"],
      ])}
      <div class="setting-row">
        <div class="setting-copy">
          <span class="setting-title" id="pref-theme-title">${t("主题", "Theme")}</span>
          <span id="theme-mode-label" class="muted">${t(activeMode[1], activeMode[2])}</span>
        </div>
        <div class="theme-switch" role="radiogroup" aria-labelledby="pref-theme-title" data-theme="${currentTheme}" style="--theme-index:${themeModes.indexOf(activeMode)}">
          <span class="theme-thumb" aria-hidden="true"></span>
          ${themeModes
            .map(([mode, zh, english]) => {
              const label = t(zh, english);
              const active = mode === currentTheme;
              return `<button type="button" class="theme-option" role="radio" data-theme-mode="${mode}" aria-checked="${active}" aria-label="${esc(label)}" title="${esc(label)}" tabindex="${active ? 0 : -1}">${icon("theme-" + mode)}</button>`;
            })
            .join("")}
        </div>
      </div>
      ${preferenceSelect("density", t("列表密度", "List density"), [
        ["standard", t("标准", "Standard")],
        ["compact", t("紧凑", "Compact")],
      ])}
      ${onMac() ? `<div class="setting-row">
        <label for="shortcut-hints">${t("显示快捷键提示", "Show keyboard shortcuts")}
          <span class="muted">${t("关闭后隐藏按键符号，快捷键仍可使用。", "Shortcuts still work when their labels are hidden.")}</span>
        </label>
        <input id="shortcut-hints" class="ef-switch" type="checkbox" role="switch" data-pref="show_shortcut_hints" ${status.preferences.show_shortcut_hints ? "checked" : ""}>
      </div>` : ""}
      ${preferenceSelect("grant_minutes", t("新授权默认期限", "Default new grant duration"), [
        [5, t("5 分钟", "5 minutes")],
        [10, t("10 分钟", "10 minutes")],
        [60, t("1 小时", "1 hour")],
        [180, t("3 小时", "3 hours")],
        [1440, t("24 小时", "24 hours")],
        [0, t("无限制", "Unlimited")],
      ])}
    </div>
    <div class="panel settings-panel">
      <div class="settings-section-head">
        <span class="settings-section-code">02</span>
        <h3>${t("安全与解锁", "Security & unlock")}</h3>
      </div>
      <form id="retention-form" class="setting-row">
        <label for="trash-days">${t("回收站保留天数", "Trash retention in days")}<span class="muted">${t("到期条目会在解锁时彻底移除。设为 0 可一直保留。", "Expired items are permanently deleted while unlocked. Enter 0 to keep them indefinitely.")}</span></label>
        <div class="retention-controls"><input id="trash-days" type="number" min="0" max="3650" step="1" required value="${status.preferences.trash_days}"><button class="secondary">${t("保存", "Save")}</button></div>
      </form>
      <div class="setting-row"><label for="idle">${t("自动锁定", "Automatic lock")}<span class="muted">${t("无操作达到指定时间后锁库。同步和 AI 访问不续期。", "Locks after inactivity. Sync and AI access do not extend it.")}</span></label><select id="idle" data-pref="idle_minutes">${[1, 5, 10, 15, 30, 60].map((n) => `<option value="${n}" ${status.preferences.idle_minutes === n ? "selected" : ""}>${n} ${t("分钟", "minutes")}</option>`).join("")}</select></div>
      ${status.windows_hello ? `<div class="setting-row"><div><strong>${t("本机解锁方式", "Local unlock method")}</strong><p class="muted">${t("每次打开或锁定后都通过 Windows Hello 验证。", "Windows Hello verifies you at startup and after locking.")}</p></div><span>Windows Hello (PIN)</span></div>` : `<div class="setting-row"><label for="verify-start">${t("每次启动验证主密码", "Require password on startup")}<span class="muted">${onWindows()
        ? t("关闭后正常启动可自动解锁。锁库后，首页使用 Windows Hello PIN 解锁。", "When disabled, the vault opens automatically on a normal restart. After locking, use your Windows Hello PIN.")
        : t("关闭后使用 macOS 钥匙串。手动锁定或锁屏后仍须输入密码。", "Uses macOS Keychain when disabled. Manual and screen locking still require your password.")}</span></label><input id="verify-start" class="ef-switch" type="checkbox" role="switch" ${status.preferences.verify_start !== false ? "checked" : ""}></div>
      ${
        onMac() && (status.touch_id_available || status.touch_id_enabled)
          ? `<div class="setting-row"><label for="touch-id-toggle"><span class="setting-label-title">${icon("fingerprint")}<span>${t("触控 ID 指纹解锁", "Unlock with Touch ID")}</span></span><span class="muted">${t("开启后，可在锁屏登录界面使用触控 ID 快速解锁当前协议库，主密码仍随时可用。", "Use Touch ID on the lock screen to unlock this vault. Your master password remains available.")}</span></label><input id="touch-id-toggle" class="ef-switch" type="checkbox" role="switch" ${status.touch_id_enabled ? "checked" : ""}></div>`
          : ""
      }
      <div class="setting-row"><div><strong style="font-size:13px">${t("本机主密码", "Local master password")}</strong><p class="muted">${t("修改不影响其他设备。旧备份仍使用导出时的密码。", "Other devices are unaffected. Existing backups retain their original password.")}</p></div>${button(t("修改密码", "Change password"), "change-password", "secondary")}</div>`}
    </div>
    <section id="vault-management" class="panel settings-panel">
      <div class="settings-section-head">
        <span class="settings-section-code">03</span>
        <h3>${t("协议库管理", "Protocol vaults")}</h3>
        <span class="vault-count-pill">${t(`共 ${status.vault_count} 个本地库`, `${status.vault_count} local ${status.vault_count === 1 ? "vault" : "vaults"}`)}</span>
      </div>
      <div class="vault-manage-toolbar">
        <p class="muted">${t("本机支持独立维护多个协议库。切换会先锁定当前库；删除仅移除当前终端本地副本，不影响加密备份、协议中继或其他已同步终端。", "Manage multiple independent vaults on this terminal. Switching locks the current vault; deleting only removes the local copy here.")}</p>
        <div class="vault-manage-quick">
          ${button(icon("plus") + t("初始化新协议库", "Initialize new vault"), "create", "secondary")}
          ${button(icon("backup") + t("从备份恢复", "Restore backup"), "restore", "secondary")}
          ${button(icon("sync") + t("接入已有协议库", "Join existing vault"), "join", "secondary")}
        </div>
      </div>
      <div class="vault-manage-list">
        ${Array.from({ length: status.vault_count }, (_, index) => {
          const current = index === status.current_index;
          const label = vaultLabel(index);
          return `<div class="vault-manage-row ${current ? "is-current" : ""}">
            <div class="vault-manage-info">
              <div class="vault-manage-title">${icon(current ? "safe" : "lock")}<strong>${esc(label)}</strong><span class="badge ${current ? "ok" : ""}">${current ? t("当前使用", "Current") : t("已锁定", "Locked")}</span></div>
              <p class="muted" ${current ? 'id="current-vault-summary"' : ""}>${current ? formatVaultSummary(currentVaultSummary) : t("切换至此库将锁定当前会话；删除仅移除本机数据库与启动凭据。", "Switching locks the current session; deleting removes only this terminal’s local database and startup credentials.")}</p>
            </div>
            <div class="vault-manage-actions">
              ${current ? button(t("导出备份", "Export backup"), "vault-quick-export", "secondary") : `<button type="button" class="secondary" data-switch-vault="${index}">${t("切换至此库", "Switch")}</button>`}
              <button type="button" class="danger" data-delete-vault="${index}">${t("删除", "Delete")}</button>
            </div>
          </div>`;
        }).join("")}
      </div>
    </section>`;
  applyTheme();
  loadCurrentVaultSummary();
  document.querySelector("#retention-form").onsubmit = (event) => {
    event.preventDefault();
    const days = event.currentTarget.querySelector("input").valueAsNumber;
    const saveRetention = async () => {
      await invoke("preferences", { trash_days: days });
      await refresh();
      render();
      toast(t("已保存回收站保留天数", "Trash retention saved"));
    };
    if (days > 0 && (!status.preferences.trash_days || days < status.preferences.trash_days)) {
      modal(t("缩短回收站保留期？", "Shorten trash retention?"),
        `<p>${t(`已在回收站满 ${days} 天的条目将被彻底移除。此操作无法撤销。`, `Items in trash for at least ${days} days will be permanently deleted. This cannot be undone.`)}</p>`,
        [[t("取消", "Cancel"), "ghost", () => {}], [t("保存并应用", "Save and apply"), "danger", saveRetention]]);
    } else run(saveRetention);
  };
}

async function about() {
  const page = document.querySelector("#page");
  page.innerHTML = `<header class="ef-page-head"><div class="ef-page-head-main"><div class="ef-spine"></div><h1>${t("关于", "About")}</h1></div></header>
    <section class="panel about-project">
      <div class="about-brand"><span class="rail-emblem">${icon("crystal")}</span><div><h2>ProtoOrigin</h2><p>${t("协议源石 · 离线零知识协议凭证库", "Offline zero-knowledge protocol vault")}</p></div></div>
      <p>${t("本地加密保管密钥与凭据，支持自建中继端到端同步，以及面向 AI 的 MCP 细粒度授权与安全转发。", "Encrypted local storage for keys and credentials, with end-to-end sync via a self-hosted relay and fine-grained, secret-isolated MCP access for AI.")}</p>
      <dl class="about-meta">
        <div><dt>${t("程序版本", "Version")}</dt><dd>${esc(status.version)}</dd></div>
        <div><dt>${t("当前平台", "Platform")}</dt><dd>${onWindows() ? "Windows" : "macOS"}</dd></div>
        <div class="about-meta-repo"><dt>${t("开源仓库", "Open-source repository")}</dt><dd class="about-repo"><a class="about-link" href="${REPO_URL}" target="_blank" rel="noopener noreferrer">${REPO_URL}</a><button type="button" class="icon-button about-copy" data-action="copy-repo" title="${t("复制仓库地址", "Copy repository URL")}" aria-label="${t("复制仓库地址", "Copy repository URL")}">${icon("copy")}</button></dd></div>
      </dl>
      <div id="update-controls" class="update-controls"></div>
    </section>
    <section class="panel"><h2>${t("操作日志", "Activity log")}</h2><p class="muted">${t("显示当前协议库在这台终端上最近的 200 条操作。", "Shows the 200 most recent operations for this vault on this terminal.")}</p><div id="operation-log" aria-live="polite">${t("正在读取…", "Loading…")}</div></section>`;
  renderUpdates();
  const log = page.querySelector("#operation-log");
  const names = {
    create_finish: ["初始化协议库", "Initialized vault"], backup_restore: ["恢复备份", "Restored backup"],
    unlock: ["解锁协议库", "Unlocked vault"], lock: ["锁定协议库", "Locked vault"],
    save: ["保存条目", "Saved item"], trash: ["移入回收站", "Moved item to trash"],
    browser_import: ["导入浏览器密码", "Imported browser passwords"],
    file_import: ["导入本地凭据文件", "Imported local credentials"],
    trash_restore: ["恢复回收站条目", "Restored item from trash"], trash_delete: ["彻底移除条目", "Permanently deleted item"],
    trash_empty: ["清空回收站", "Emptied trash"], trash_expire: ["清理超过保留期的条目", "Deleted items past retention"],
    category_save: ["保存分类", "Saved category"], category_delete: ["删除分类", "Deleted category"],
    import_local_files: ["MCP 导入本地文件", "MCP imported local files"],
    save_category: ["MCP 整理分类", "MCP saved category"],
    update_item_metadata: ["MCP 整理条目元数据", "MCP updated item metadata"],
    change_password: ["修改主密码", "Changed master password"], preferences: ["更新终端设置", "Updated terminal settings"],
    mcp_client_add: ["添加受信任客户端", "Added trusted client"],
    mcp_client_remove: ["撤销客户端信任", "Revoked client trust"],
    mcp_client_restore: ["恢复内置客户端信任", "Restored built-in client trust"],
    mcp_policy_save: ["更新 MCP 字段与转发策略", "Updated MCP policy"],
    mcp_sync_allow: ["允许授权码访问同步条目", "Allowed a grant to access synced items"],
    mcp_sync_exclude: ["排除同步条目的授权", "Excluded synced items from grants"],
    mcp_pause: ["暂停 MCP 授权", "Paused MCP grant"], mcp_resume: ["恢复 MCP 授权", "Resumed MCP grant"],
    mcp_issue: ["签发 MCP 授权", "Issued MCP grant"], mcp_revoke: ["吊销 MCP 授权", "Revoked MCP grant"],
    mcp_delete: ["删除失效 MCP 授权记录", "Deleted inactive MCP grant"], mcp_prune: ["清理失效 MCP 授权记录", "Pruned inactive MCP grants"],
    audit_clear: ["清除 MCP 访问记录", "Cleared MCP access history"], auto_unlock: ["修改启动验证设置", "Changed startup unlock setting"],
    touch_id: ["修改触控 ID 解锁设置", "Changed Touch ID unlock setting"],
    backup_export: ["导出加密备份", "Exported encrypted backup"],
  };
  try {
    const rows = await invoke("operation_log");
    if (!log.isConnected) return;
    log.innerHTML = rows.length
      ? `<ol class="operation-list">${rows.map(({ at, action }) => `<li><span>${esc(names[action] ? t(...names[action]) : action)}</span><time>${esc(date(at))}</time></li>`).join("")}</ol>`
      : `<p class="muted">${t("当前库还没有操作记录。", "No operations recorded for this vault yet.")}</p>`;
  } catch (e) {
    if (log.isConnected && !(e instanceof LifecycleCanceled)) log.textContent = String(e);
  }
}

function backup() {
  document.querySelector("#page").innerHTML =
    `<header class="ef-page-head">
      <div class="ef-page-head-main">
        <div class="ef-spine"></div>
        <div>
          <span class="ef-tag"><span class="ef-tag-arrow">↘</span>BACKUP // SNAPSHOT</span>
          <h1>${t("备份与恢复", "Backups & recovery")}</h1>
          <p class="muted">${t("把可恢复的加密副本保存在你选择的位置。", "Keep a recoverable, encrypted copy in a location you choose.")}</p>
        </div>
      </div>
      <div class="row">${spectrum()}${signalBars(5)}</div>
    </header>
    <div class="backup-banner">
      <canvas class="terrain-canvas" data-terrain="banner"></canvas>
      <div class="backup-banner-text">
        <strong>// ENCRYPTED ARCHIVE PROTOCOL</strong>
        <span>${t("完整快照包括分类、条目与回收站；设备绑定与 MCP 授权记录不包含在内。", "Snapshot includes categories, items & trash; device bindings and MCP grants excluded.")}</span>
      </div>
    </div>
    <div class="panel"><div class="row between"><div><h2>${t("导出加密备份", "Export encrypted backup")}</h2><p class="muted">${t("包含当前库的分类、条目及回收站。设备绑定、MCP 授权和访问记录不会导出。", "Includes categories, items and trash. Device bindings, MCP grants and audit history are excluded.")}</p></div><span class="item-icon" aria-hidden="true">↥</span></div>${button(t("选择保存位置并导出", "Choose destination & export"), "export", "primary")}<p id="export-result" class="muted" role="status"></p></div><div class="panel"><h2>${t("从备份恢复", "Restore a backup")}</h2><p class="muted">${status.windows_hello ? t("此库用完整备份和恢复密钥换机。在新设备上重新选择解锁方式。", "Move this vault with its encrypted backup and recovery key. Choose a new local unlock method on the other device.") : t("需要完整备份，以及导出时的主密码或匹配的恢复密钥。恢复创建独立副本，不覆盖现有库。", "Requires a complete backup and its original password or matching recovery key. Restore creates a separate copy.")}</p>${button(t("选择并校验备份", "Choose and verify backup"), "restore", "secondary")}</div><p class="notice" style="margin-top:20px">${t("恢复密钥不能单独还原条目。请将恢复材料与备份分开保管，并定期导出最新副本。", "A recovery key alone cannot restore items. Store it separately and export fresh backups regularly.")}</p>`;
}

function formatVaultSummary(summary) {
  if (!summary) return t("正在读取当前库摘要…", "Loading vault summary…");
  const syncText = summary.sync_bound
    ? summary.sync_pending > 0
      ? t(`已绑定同步（待同步 ${summary.sync_pending}）`, `Sync bound (${summary.sync_pending} pending)`)
      : t("已绑定同步", "Sync bound")
    : t("仅本机存储", "Local only");
  return t(
    `有效条目 ${summary.active} · 回收站 ${summary.trashed} · 分类 ${summary.categories} · ${syncText}`,
    `${summary.active} active · ${summary.trashed} in trash · ${summary.categories} categories · ${syncText}`,
  );
}

async function loadCurrentVaultSummary() {
  const id = renderId;
  const epoch = sessionEpoch;
  try {
    const summary = await invoke("vault_summary");
    if (id !== renderId || epoch !== sessionEpoch) return;
    currentVaultSummary = summary;
    const node = document.querySelector("#current-vault-summary");
    if (node?.isConnected) node.textContent = formatVaultSummary(summary);
  } catch (e) {
    if (e instanceof LifecycleCanceled) return;
    const node = document.querySelector("#current-vault-summary");
    if (node?.isConnected)
      node.textContent = t("当前已解锁。", "Currently unlocked.");
  }
}

function joinPage() {
  document.querySelector("#page").innerHTML =
    `<header class="ef-page-head">
      <div class="ef-page-head-main">
        <div class="ef-spine"></div>
        <div>
          <span class="ef-tag"><span class="ef-tag-arrow">↘</span>VAULT // JOIN</span>
          <h1>${t("接入已有协议库", "Join an existing vault")}</h1>
          <p class="muted">${t("使用其他已授权终端生成的接入码加入同步组，可选择新建独立库或核对当前库差异。", "Use a pairing code from an authorized terminal to join as a separate vault or reconcile with this vault.")}</p>
        </div>
      </div>
      <div class="row"><button type="button" class="secondary" data-page="settings">← ${t("返回设置", "Back to settings")}</button></div>
    </header>
    <div id="connection-page"></div>`;
  advanced("join");
}

async function switchToVault(index) {
  if (!status.unlocked) {
    if (index !== status.current_index) await invoke("select", { index });
    await home();
    return;
  }
  await leave(async () => {
    resetSensitive();
    try {
      await invoke("select", { index });
    } finally {
      await home();
    }
  });
}

async function confirmDeleteVault(index) {
  const isCurrentUnlocked = Boolean(status.unlocked && index === status.current_index);
  const label = vaultLabel(index);
  let summary = isCurrentUnlocked ? currentVaultSummary : null;
  if (isCurrentUnlocked && !summary) {
    try {
      summary = await invoke("vault_summary");
      currentVaultSummary = summary;
    } catch (e) {
      if (e instanceof LifecycleCanceled) return;
    }
  }

  let detailsHtml = "";
  if (isCurrentUnlocked) {
    const syncNotice = summary?.sync_bound
      ? summary.sync_pending > 0
        ? `<p class="vault-delete-warn">${t(`当前库还有 ${summary.sync_pending} 项本地修改尚未同步到中继，删除后这些未同步修改将会丢失。远程中继和其他已同步设备上的数据不会被删除。`, `This vault has ${summary.sync_pending} unsynced local changes that will be lost. Data on the remote relay and other synced devices will not be deleted.`)}</p>`
        : `<p class="muted">${t("当前库已绑定同步。删除仅移除当前终端本地副本，不会删除远程协议中继或其他已同步设备上的数据。", "This vault is bound to sync. Deleting only removes this terminal’s local copy and does not affect the relay or other synced devices.")}</p>`
      : `<p class="vault-delete-warn">${t("该协议库当前仅保存在本机。若未提前导出加密备份，删除后所有凭据与回收站内容将永久丢失且无法找回。", "This vault is stored only on this terminal. Without an encrypted backup, all items and trash contents will be permanently lost.")}</p>`;
    detailsHtml = `
      ${summary ? `<div class="vault-delete-stats">${esc(formatVaultSummary(summary))}</div>` : ""}
      ${syncNotice}
      <div class="vault-delete-backup">
        <button type="button" class="secondary" data-delete-export>${t("先导出加密备份", "Export encrypted backup first")}</button>
        <span class="muted" data-delete-export-state role="status"></span>
      </div>`;
  } else {
    detailsHtml = `<p class="muted">${t("该协议库当前处于锁定状态，无法预览库内条目数量。删除将彻底移除当前终端上的本地数据库文件及本机自动解锁凭据，且无法撤销。", "This vault is currently locked, so its contents cannot be previewed. Deleting permanently removes its local database file and startup unlock credentials from this terminal.")}</p>
      <p class="muted">${t("已导出的加密备份、远程协议中继以及其他已同步设备不受影响。", "Exported backups, remote relays, and other synced terminals are not affected.")}</p>`;
  }

  const stateTag = isCurrentUnlocked
    ? `<span class="badge ok">${t("当前已解锁", "Unlocked")}</span>`
    : index === status.current_index
      ? `<span class="badge">${t("当前已锁定", "Locked · current")}</span>`
      : `<span class="badge">${t("已锁定", "Locked")}</span>`;

  const body = `<div class="vault-delete-target">${icon(isCurrentUnlocked ? "safe" : "lock")}<strong>${esc(label)}</strong>${stateTag}</div>
    ${detailsHtml}
    <label class="vault-delete-confirm">
      <input type="checkbox" data-delete-confirm>
      <span>${t("我已知晓此操作将彻底删除该协议库的本机数据且无法恢复", "I understand this permanently deletes this vault’s local data and cannot be undone")}</span>
    </label>`;

  const dialog = modal(
    t(`删除「${label}」？`, `Delete “${label}”?`),
    body,
    [
      [t("取消", "Cancel"), "ghost", () => {}],
      [
        t("彻底删除协议库", "Delete vault permanently"),
        "danger",
        async () => {
          const result = await invoke("vault_delete", { index });
          if (result.was_unlocked) {
            resetSensitive();
            await home();
            toast(t(`已删除「${label}」`, `Deleted “${label}”`));
          } else if (status.unlocked) {
            await refresh();
            render();
            toast(t(`已删除「${label}」`, `Deleted “${label}”`));
          } else {
            await refresh();
            if (!status.vault_count) view = "welcome";
            render();
            toast(t(`已删除「${label}」`, `Deleted “${label}”`));
          }
        },
      ],
    ],
  );

  const confirmBox = dialog.querySelector("[data-delete-confirm]");
  const deleteBtn = dialog.querySelector(".actions .danger");
  if (confirmBox && deleteBtn) {
    deleteBtn.disabled = true;
    confirmBox.addEventListener("change", () => {
      deleteBtn.disabled = !confirmBox.checked;
    });
  }
  const exportBtn = dialog.querySelector("[data-delete-export]");
  const exportState = dialog.querySelector("[data-delete-export-state]");
  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      exportBtn.disabled = true;
      const errNode = dialog.querySelector(".error");
      if (errNode) errNode.textContent = "";
      try {
        const saved = await invoke("backup_export");
        if (saved && exportState?.isConnected) {
          exportState.textContent = t("✓ 已导出加密备份", "✓ Backup exported");
        }
      } catch (e) {
        if (!(e instanceof LifecycleCanceled) && errNode?.isConnected) {
          errNode.textContent = String(e);
        }
      } finally {
        if (exportBtn.isConnected) exportBtn.disabled = false;
      }
    });
  }
}

async function advanced(page, options) {
  const id = renderId;
  const epoch = sessionEpoch;
  const el = document.querySelector(
    page === "join" ? "#connection-page" : "#page",
  );
  try {
    await renderConnections(
      {
        el,
        invoke,
        t,
        escape: esc,
        fieldLabel: (item, field) => fieldName(field, library.forItem(item)),
        templates: library.entries,
        showApproval,
        templateGroups: groups,
        toast: (message) => {
          if (id === renderId && epoch === sessionEpoch) toast(message);
        },
        status,
        refresh: async () => {
          await home();
        },
      },
      page,
      options,
    );
  } catch (e) {
    if (e instanceof LifecycleCanceled) return;
    if (id === renderId && el?.isConnected)
      el.innerHTML = `<p class="error" role="alert">${esc(String(e))}</p>`;
  }
}

const actions = {
  "update-check": checkUpdates,
  "update-open": openUpdate,
  "copy-repo": async () => {
    await navigator.clipboard.writeText(REPO_URL);
    toast(t("已复制开源仓库地址", "Repository URL copied"));
  },
  "toggle-theme": () =>
    saveTheme(document.body.classList.contains("dark") ? "light" : "dark"),
  "toggle-rail": async () => {
    railExpanded = !railExpanded;
    const shellNode = app.querySelector(".shell");
    const toggleBtn = app.querySelector(".rail-toggle");
    if (shellNode) shellNode.classList.toggle("rail-expanded", railExpanded);
    if (toggleBtn) {
      toggleBtn.setAttribute("aria-expanded", String(railExpanded));
      const label = toggleBtn.querySelector(".rail-toggle-label");
      if (label)
        label.textContent = railExpanded
          ? t("收起边栏", "Collapse")
          : t("展开", "Expand");
    }
  },
  "password-unlock": () => {
    view = "password-unlock";
    render();
  },
  "retry-touch-id": async () => {
    const errNode = app.querySelector("#auth-error");
    if (errNode) errNode.textContent = "";
    if (!touchIdStartInFlight) {
      setEmbeddedSlotState(false);
      await startEmbeddedTouchId();
    }
  },
  "entry-options": async () => {
    view = "entry-options";
    render();
    app.querySelector("h1")?.focus();
  },
  create: async () => {
    await leave(async () => {
      resetSensitive();
      view = "create";
      render();
    });
  },
  restore: async () => {
    await leave(async () => {
      resetSensitive();
      view = "restore";
      render();
    });
  },
  "manage-vaults": async () => {
    setVaultChoicesOpen(false, false);
    await leave(async () => {
      sessionEpoch++;
      clearConnections();
      view = "settings";
      editing = null;
      selected = null;
      render();
      requestAnimationFrame(() =>
        document
          .querySelector("#vault-management")
          ?.scrollIntoView({ behavior: "smooth", block: "start" }),
      );
    });
  },
  "vault-quick-export": async () => {
    const result = await invoke("backup_export");
    if (result) toast(t("加密备份已导出", "Encrypted backup exported"));
  },
  join: async () => {
    await leave(async () => {
      clearConnections();
      view = "join";
      render();
    });
  },
  back: async () => {
    if (view === "restore-preview") await invoke("cancel_setup");
    resetSensitive();
    await home();
  },
  "recovery-export": async () => {
    const result = await invoke("recovery_export");
    if (result) toast(t("恢复密钥凭证已保存", "Recovery key file saved"));
  },
  "cancel-setup": async () => {
    await invoke("cancel_setup");
    resetSensitive();
    await home();
  },
  lock: async () => {
    resetSensitive();
    await invoke("lock");
    await home();
  },
  new: async () => leave(startItem),
  "return-to-list": async () =>
    leave(() => {
      sessionEpoch++;
      editing = null;
      editTemplate = null;
      selected = null;
      templateQuery = "";
      dirty = false;
      render();
      document.querySelector("#search")?.focus();
    }),
  edit: async () => {
    editing = library.editDraft(
      await invoke("detail", { id: selected.id, edit: true }),
    );
    editTemplate = library.forItem(editing);
    dirty = false;
    renderDetail();
  },
  "cancel-edit": async () =>
    leave(async () => {
      editing = null;
      editTemplate = null;
      templateQuery = "";
      dirty = false;
      if (selected) {
        selected = items.some((item) => item.id === selected.id)
          ? await invoke("detail", { id: selected.id })
          : null;
      }
      render();
    }),
  "add-field": async () => {
    capture();
    editing.fields.push({
      id: crypto.randomUUID(),
      label: "",
      mode: "secret",
      value: "",
    });
    dirty = true;
    renderDetail();
  },
  "category-new": async () => leave(async () => categoryModal()),
  "category-rename": async () =>
    leave(async () =>
      categoryModal(
        category === "uncategorized"
          ? { id: "uncategorized", name: uncategorizedName || "" }
          : categories.find((c) => c.id === category),
      ),
    ),
  "category-delete": async () =>
    leave(async () => {
      const cat = categories.find((c) => c.id === category);
      if (cat) confirmDeleteCategory(cat);
    }),
  trash: async () => confirmTrashItem(selected.id, selected.name),
  "trash-delete": () => confirmPermanentDelete(selected),
  "trash-empty": () => confirmPermanentDelete(),
  "restore-item": async () => {
    await invoke("trash", { id: selected.id, trashed: false });
    selected = null;
    await load();
    render();
    toast(t("条目已恢复", "Item restored"));
  },
  export: async () => {
    const result = await invoke("backup_export");
    if (result)
      document.querySelector("#export-result").textContent =
        t("导出完成：", "Exported: ") +
        date(result.exported_at) +
        " · " +
        result.path;
  },
  "change-password": async () =>
    modal(
      t("修改本机主密码", "Change local master password"),
      `<form class="stack">${input(t("当前主密码", "Current password"), "old_password", "password", "", 'required autocomplete="current-password"')}${input(t("新主密码", "New password"), "new_password", "password", "", 'required minlength="8" autocomplete="new-password"')}${input(t("确认新密码", "Confirm new password"), "confirm", "password", "", 'required autocomplete="new-password"')}<p class="muted">${t("更换主密码不会吊销第三方凭据。怀疑凭据泄露时，请在颁发方更换。", "Changing this password does not revoke third-party credentials. Rotate those with their issuer if compromised.")}</p></form>`,
      [
        [t("取消", "Cancel"), "ghost", () => {}],
        [
          t("修改密码", "Change password"),
          "primary",
          async (d) => {
            const f = d.querySelector("form");
            if (!f.reportValidity()) return false;
            await invoke(
              "change_password",
              Object.fromEntries(new FormData(f)),
            );
            toast(t("密码已修改", "Password updated"));
          },
        ],
      ],
    ),
  "lang-zh": async () => {
    await invoke("preferences", { language: "zh" });
    await refresh();
    render();
  },
  "lang-en": async () => {
    await invoke("preferences", { language: "en" });
    await refresh();
    render();
  },
};

function confirmDeleteCategory(cat) {
  modal(
    t("删除分类？", "Delete category?"),
    `<p class="muted">${t(`「${cat.name}」中的条目会移到「${uncategorizedTitle()}」。条目内容会保留。`, `Items in “${cat.name}” will move to ${uncategorizedTitle()}.`)}</p>`,
    [
      [t("取消", "Cancel"), "ghost", () => {}],
      [
        t("删除分类", "Delete category"),
        "danger",
        async () => {
          await invoke("category_delete", { id: cat.id });
          if (category === cat.id) {
            category = "all";
            selected = null;
          }
          await load();
          render();
        },
      ],
    ],
  );
}

function categoryModal(c) {
  const isUncategorized = c?.id === "uncategorized";
  const buttons = [
    [t("取消", "Cancel"), "ghost", () => {}],
    ...(isUncategorized && uncategorizedName
      ? [
          [
            t("恢复默认", "Reset default"),
            "secondary",
            async () => {
              await invoke("category_save", { id: "uncategorized", name: "" });
              await load();
              render();
            },
          ],
        ]
      : []),
    [
      t("保存", "Save"),
      "primary",
      async (d) => {
        const name = d.querySelector("input");
        if (!name.reportValidity()) return false;
        await invoke("category_save", {
          ...(c ? { id: c.id } : {}),
          name: name.value,
        });
        await load();
        render();
      },
    ],
  ];
  modal(
    c ? t("重命名分类", "Rename category") : t("新增分类", "New category"),
    input(
      t("分类名称", "Category name"),
      "name",
      "text",
      isUncategorized ? uncategorizedTitle() : c?.name || "",
      'required maxlength="100"',
    ),
    buttons,
  );
}

app.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const itemId = b.closest("[data-item]")?.dataset.item;
  run(async () => {
    if (b.dataset.action) {
      await actions[b.dataset.action]?.();
    } else if (b.dataset.themeMode) {
      if (b.dataset.skipClick === "1") {
        delete b.dataset.skipClick;
        return;
      }
      await saveTheme(b.dataset.themeMode);
    } else if (b.id === "vault-switch") {
      setVaultChoicesOpen(b.getAttribute("aria-expanded") === "false");
    } else if (b.dataset.vaultNumber) {
      const index = Number(b.dataset.vaultNumber) - 1;
      setVaultChoicesOpen(false, false);
      await switchToVault(index);
    } else if (b.dataset.switchVault != null) {
      await switchToVault(Number(b.dataset.switchVault));
    } else if (b.dataset.entrySwitch != null) {
      await switchToVault(Number(b.dataset.entrySwitch));
    } else if (b.dataset.deleteVault != null) {
      const index = Number(b.dataset.deleteVault);
      await leave(async () => confirmDeleteVault(index));
    } else if (b.dataset.template) {
      switchTemplate(b.dataset.template);
    } else if (b.dataset.cat) {
      if (b.dataset.skipClick === "1") {
        delete b.dataset.skipClick;
        return;
      }
      await leave(async () => {
        sessionEpoch++;
        clearConnections();
        category = b.dataset.cat;
        view = "vault";
        selected = null;
        editing = null;
        query = "";
        await load();
        render();
      });
    } else if (b.dataset.page) {
      await leave(async () => {
        sessionEpoch++;
        clearConnections();
        view = b.dataset.page;
        editing = null;
        selected = null;
        render(b.dataset.tab ? { tab: b.dataset.tab } : undefined);
      });
    } else if (b.dataset.copyLogin != null) {
      await invoke("copy_login", { id: itemId });
      toast(
        t("已复制账号密码，30 秒后清除", "Username and password copied. Clears in 30 seconds."),
      );
    } else if (itemId) {
      await leave(async () => {
        const wasGrid = !document.querySelector("#items");
        sessionEpoch++;
        editing = null;
        selected = await invoke("detail", { id: itemId });
        if (wasGrid) {
          render();
        } else {
          renderDetail();
          document.querySelector("#items").innerHTML = listMarkup();
        }
      });
    } else if (b.dataset.copy) {
      await invoke("copy", { id: selected.id, field: b.dataset.copy });
      toast(
        t(
          "已复制；密值将在 30 秒后按需清理",
          "Copied; secret clipboard clears after 30 seconds",
        ),
      );
    } else if (b.dataset.reveal) {
      const id = b.dataset.reveal,
        node = document.getElementById("value-" + id);
      if (b.dataset.shown) {
        node.textContent = "••••••••••••";
        delete b.dataset.shown;
        setRevealButton(
          b,
          false,
          fieldName(
            selected.fields.find((f) => f.id === id),
            library.forItem(selected),
          ),
        );
      } else {
        const current = selected.id;
        const result = await invoke("reveal", { id: current, field: id });
        if (current !== selected?.id || !node.isConnected) return;
        node.textContent = result ?? "—";
        b.dataset.shown = "true";
        setRevealButton(
          b,
          true,
          fieldName(
            selected.fields.find((f) => f.id === id),
            library.forItem(selected),
          ),
        );
      }
    } else if (b.dataset.removeField) {
      capture();
      editing.fields.splice(Number(b.dataset.removeField), 1);
      dirty = true;
      renderDetail();
    } else if (b.dataset.toggleInput) {
      const node = document.querySelector(`[name="${b.dataset.toggleInput}"]`);
      const shown = b.getAttribute("aria-pressed") !== "true";
      node.classList.toggle("concealed", !shown);
      const n = Number(node.name.slice(6));
      setRevealButton(b, shown, fieldName(editing.fields[n], editTemplate));
    }
  });
});

function setRevealButton(button, shown, label) {
  const action = shown ? t("遮盖", "Hide") : t("显示", "Reveal");
  button.setAttribute("aria-pressed", String(shown));
  button.setAttribute("aria-label", action + " " + label);
  button.title = action + " " + label;
  button.innerHTML = icon(shown ? "eye-off" : "eye");
}

app.addEventListener("keydown", (event) => {
  if (event.target.closest(".theme-switch")) {
    const sw = event.target.closest(".theme-switch");
    const opts = [...sw.querySelectorAll(".theme-option")];
    const current = opts.indexOf(document.activeElement);
    if (["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"].includes(event.key) && opts.length) {
      event.preventDefault();
      const step = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : -1;
      const next = opts[(Math.max(0, current) + step + opts.length) % opts.length];
      next.focus();
      run(() => saveTheme(next.dataset.themeMode));
    }
    return;
  }
  if (event.target.closest("#vault-switch, #vault-choices")) {
    const list = app.querySelector("#vault-choices");
    if (event.key === "Escape" && !list.hidden) {
      event.preventDefault();
      setVaultChoicesOpen(false);
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (list.hidden) setVaultChoicesOpen(true);
      const choices = [...list.querySelectorAll("button:enabled")];
      const position = choices.indexOf(event.target);
      const next =
        event.key === "ArrowDown"
          ? choices[position + 1] || choices[0]
          : choices[position - 1] || choices[choices.length - 1];
      next.focus();
    }
    return;
  }
  if ((view === "entry-options" || view === "password-unlock") && event.key === "Escape") {
    event.preventDefault();
    run(actions.back);
    return;
  }
  if (!isCreating()) return;
  const input = event.target.id === "template-search";
  const option = event.target.closest("[data-template]");
  if (!input && !option) return;
  const choices = [...app.querySelectorAll("[data-template]")];
  if (input && event.key === "Escape" && templateQuery) {
    event.preventDefault();
    templateQuery = "";
    event.target.value = "";
    document.querySelector("#template-list").innerHTML = templateRows();
    return;
  }
  if (input && event.key === "Enter" && choices.length) {
    event.preventDefault();
    if (choices[0].dataset.template === editTemplate.id)
      document.querySelector("#edit-name")?.focus();
    else switchTemplate(choices[0].dataset.template);
    return;
  }
  if (
    !choices.length ||
    !["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key) ||
    (input && ["Home", "End"].includes(event.key))
  )
    return;
  event.preventDefault();
  const pos = choices.indexOf(option);
  let target;
  if (event.key === "Home") target = 0;
  else if (event.key === "End") target = choices.length - 1;
  else if (event.key === "ArrowDown")
    target = Math.min(pos + 1, choices.length - 1);
  else target = pos === -1 ? choices.length - 1 : Math.max(0, pos - 1);
  choices[target].focus();
});

let themeDrag = null;
let catDrag = null;
app.addEventListener("pointerdown", (e) => {
  if (e.button !== 0) return;
  const pill = e.target.closest('.cat-pill[data-cat-sortable="1"]');
  if (pill && status.unlocked && view === "vault" && !isCreating()) {
    const strip = pill.closest(".cat-strip");
    if (strip) {
      catDrag = {
        pill,
        strip,
        startX: e.clientX,
        startY: e.clientY,
        moved: false,
      };
      return;
    }
  }
  const sw = e.target.closest(".theme-switch");
  if (!sw) return;
  const rect = sw.getBoundingClientRect();
  const modeAt = (clientX) => {
    const ratio = Math.min(0.999, Math.max(0, (clientX - rect.left) / rect.width));
    return themeModes[Math.floor(ratio * themeModes.length)][0];
  };
  themeDrag = {
    sw,
    startX: e.clientX,
    moved: false,
    mode: modeAt(e.clientX),
    modeAt,
  };
});

document.addEventListener("pointermove", (e) => {
  if (catDrag) {
    if (!catDrag.moved && Math.hypot(e.clientX - catDrag.startX, e.clientY - catDrag.startY) > 6) {
      catDrag.moved = true;
      catDrag.pill.classList.add("is-dragging");
      catDrag.strip.classList.add("is-sorting");
    }
    if (!catDrag.moved) return;
    const pills = [...catDrag.strip.querySelectorAll('.cat-pill[data-cat-sortable="1"]')];
    let target = null;
    let insertAfter = false;
    let bestDist = Infinity;
    for (const candidate of pills) {
      if (candidate === catDrag.pill) continue;
      const r = candidate.getBoundingClientRect();
      // 同行优先按水平中心判定，支持多行自动换行的分类条。
      const rowPenalty = e.clientY < r.top || e.clientY > r.bottom ? 10000 : 0;
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      const dist = rowPenalty + Math.hypot(e.clientX - cx, e.clientY - cy);
      if (dist < bestDist) {
        bestDist = dist;
        target = candidate;
        insertAfter = e.clientX > cx;
      }
    }
    if (target) {
      const ref = insertAfter ? target.nextSibling : target;
      if (ref !== catDrag.pill && catDrag.pill.nextSibling !== ref) {
        catDrag.strip.insertBefore(catDrag.pill, ref);
      } else if (!insertAfter && target.previousSibling !== catDrag.pill) {
        catDrag.strip.insertBefore(catDrag.pill, target);
      }
    }
    return;
  }
  if (!themeDrag) return;
  if (Math.abs(e.clientX - themeDrag.startX) > 4) themeDrag.moved = true;
  if (!themeDrag.moved) return;
  const next = themeDrag.modeAt(e.clientX);
  if (next !== themeDrag.mode) {
    themeDrag.mode = next;
    applyTheme(next);
  }
});

function finishCatDrag() {
  if (!catDrag) return;
  const { pill, strip, moved } = catDrag;
  catDrag = null;
  pill.classList.remove("is-dragging");
  strip.classList.remove("is-sorting");
  if (!moved) return;
  pill.dataset.skipClick = "1";
  const nextOrder = [...strip.querySelectorAll('.cat-pill[data-cat-sortable="1"]')].map(
    (node) => node.dataset.cat,
  );
  if (
    nextOrder.length === categoryOrder.length &&
    nextOrder.every((id, i) => id === categoryOrder[i])
  ) {
    return;
  }
  categoryOrder = nextOrder;
  run(async () => {
    try {
      await invoke("category_reorder", { order: nextOrder });
      await load();
    } catch (err) {
      await load().catch(() => {});
      if (status.unlocked && view === "vault") render();
      throw err;
    }
  });
}

document.addEventListener("pointerup", () => {
  finishCatDrag();
  if (!themeDrag) return;
  const { sw, moved, mode } = themeDrag;
  themeDrag = null;
  if (moved) {
    sw.querySelectorAll(".theme-option").forEach((btn) => (btn.dataset.skipClick = "1"));
    run(() => saveTheme(mode));
  }
});
document.addEventListener("pointercancel", finishCatDrag);

let searchTimer;
app.addEventListener("input", (e) => {
  if (e.target.closest("#edit-form")) {
    if (e.target.name === "notes") e.target.form.elements.notes_editable.checked = false;
    dirty = true;
    document.querySelector("#draft-state").textContent = t(
      "更改尚未保存",
      "Unsaved changes",
    );
    document.querySelector("#edit-error").textContent = "";
  }
  if (e.target.id === "template-search") {
    templateQuery = e.target.value;
    document.querySelector("#template-list").innerHTML = templateRows();
  }
  if (e.target.id === "search") {
    query = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => run(refreshVaultList), 150);
  }
});

app.addEventListener("change", (e) =>
  run(async () => {
    const node = e.target;
    if (node.dataset.pref) {
      const k = node.dataset.pref;
      let value = node.value;
      if (node.type === "checkbox") {
        value = node.checked;
        node.checked = status.preferences[k];
      } else if (["idle_minutes", "grant_minutes"].includes(k)) {
        value = Number(value);
      }
      await invoke("preferences", { [k]: value });
      await refresh();
      if (node.type === "checkbox") node.checked = status.preferences[k];
      else render();
    } else if (node.name?.startsWith("mode-") && editing) {
      capture();
      dirty = true;
      renderDetail();
      app.querySelector(`[name="${node.name}"]`)?.focus();
    } else if (node.id === "verify-start") {
      const checked = node.checked;
      node.checked = !checked;
      if (checked) {
        await invoke("auto_unlock", { enabled: false, password: "" });
        await refresh();
        settings();
      } else
        modal(
          t("启用本机自动解锁", "Enable automatic unlock"),
          `<p class="muted">${onWindows()
            ? t("验证主密码后，Windows 会加密保存本机解锁凭据。锁库后，首页使用 Windows Hello PIN 解锁。", "After you verify your master password, Windows encrypts the local unlock credentials. After locking, use your Windows Hello PIN on the unlock screen.")
            : t("验证主密码后，自动解锁材料将保存到 macOS 钥匙串。手动锁定和锁屏仍优先。", "After verifying your password, unlock material is stored in macOS Keychain. Manual and screen locks still take precedence.")}</p>${input(t("主密码", "Master password"), "password", "password", "", 'required autocomplete="current-password"')}`,
          [
            [t("取消", "Cancel"), "ghost", () => {}],
            [
              t("验证并启用", "Verify & enable"),
              "primary",
              async (d) => {
                const p = d.querySelector("input");
                if (!p.reportValidity()) return false;
                await invoke("auto_unlock", {
                  enabled: true,
                  password: p.value,
                });
                await refresh();
                settings();
              },
            ],
          ],
        );
    } else if (node.id === "touch-id-toggle") {
      const checked = node.checked;
      node.checked = !checked;
      if (!checked) {
        await invoke("touch_id_config", { enabled: false, password: "" });
        await refresh();
        settings();
      } else
        modal(
          t("启用触控 ID 指纹解锁", "Enable Touch ID unlock"),
          `<p class="muted">${t("验证主密码并通过一次触控 ID 确认后，解锁材料将以本机加密形式保存，可在锁屏界面直接轻触触控 ID 解锁。", "After verifying your master password and confirming once with Touch ID, encrypted unlock material is saved locally so you can unlock directly with Touch ID.")}</p>${input(t("主密码", "Master password"), "password", "password", "", 'required autocomplete="current-password"')}`,
          [
            [t("取消", "Cancel"), "ghost", () => {}],
            [
              t("验证并启用", "Verify & enable"),
              "primary",
              async (d) => {
                const p = d.querySelector("input");
                if (!p.reportValidity()) return false;
                try {
                  await invoke("touch_id_config", {
                    enabled: true,
                    password: p.value,
                  });
                } catch (e) {
                  if (e instanceof LifecycleCanceled) throw e;
                  throw new Error(touchIdErrorMessage(e));
                }
                await refresh();
                settings();
              },
            ],
          ],
        );
    }
  }),
);

function bindForms() {
  const method = app.querySelector('select[name="local_auth"]');
  if (method) {
    const showMethod = () => {
      const hello = method.value === "hello";
      method.form.querySelector("[data-hello-note]").style.display = hello ? "" : "none";
      for (const field of method.form.querySelectorAll('input[type="password"]')) {
        field.disabled = hello;
        field.required = !hello;
        field.closest("label").style.display = hello ? "none" : "";
        if (hello) field.value = "";
      }
    };
    showMethod();
    method.addEventListener("change", showMethod);
  }
  const restoreMode = app.querySelector('#restore-form select[name="mode"]');
  if (restoreMode) {
    restoreMode.addEventListener("change", () => {
      const file = restoreMode.value === "recovery_file";
      const credential = restoreMode.form.elements.credential;
      credential.disabled = file;
      credential.required = !file;
      credential.closest("label").style.display = file ? "none" : "";
      restoreMode.form.querySelector("[data-recovery-file-note]").hidden = !file;
      credential.value = "";
    });
  }
  for (const form of app.querySelectorAll(
    "#unlock-form,#create-form,#recovery-form,#restore-form,#restore-finish,#edit-form",
  ))
    form.onsubmit = async (e) => {
      e.preventDefault();
      const data = Object.fromEntries(new FormData(form));
      const submit =
        form.id === "edit-form"
          ? app.querySelector('button[form="edit-form"]')
          : e.submitter || form.querySelector("button:not([type=button])");
      const pinAction = form.dataset.unlock;
      const hello = Boolean(pinAction) || data.local_auth === "hello";
      const panel = form.closest("section");
      if (submit) submit.disabled = true;
      if (hello && panel) panel.inert = true;
      try {
        if (form.id === "unlock-form") {
          if (pinAction) await invoke(pinAction);
          else await invoke("unlock", { password: data.password });
          form.reset();
          await home();
        } else if (form.id === "create-form") {
          const r = hello ? await invoke("create_hello") : await invoke("create_prepare", data);
          form.reset();
          recovery = r.recovery;
          view = "recovery";
          render();
        } else if (form.id === "recovery-form") {
          await invoke("create_finish", data);
          resetSensitive();
          await home();
        } else if (form.id === "restore-form") {
          const recovery = data.mode !== "password";
          const result = await invoke("backup_preview", {
            recovery_file: data.mode === "recovery_file",
            credential: data.credential,
            recovery,
          });
          if (result) {
            form.reset();
            restore = { ...result, recovery };
            view = "restore-preview";
            render();
          }
        } else if (form.id === "restore-finish") {
          if (hello) await invoke("restore_hello");
          else await invoke("backup_restore", data);
          resetSensitive();
          await home();
        } else if (form.id === "edit-form") await save();
      } catch (e) {
        if (e instanceof LifecycleCanceled) return;
        const node = document.querySelector(
          form.id === "edit-form" ? "#edit-error" : "#auth-error",
        );
        if (hello && form.isConnected) {
          const reason = String(e);
          if (reason.includes("HELLO_CANCELLED"))
            node.textContent = t("已取消 Windows Hello 验证，可以重试。", "Windows Hello verification was canceled. Try again.");
          else if (reason.includes("SCREEN_LOCKED") || reason.includes("HELLO_SESSION_CHANGED"))
            node.textContent = t("会话已更改，请解锁 Windows 后重试。", "Your session changed. Unlock Windows and try again.");
          else if (pinAction === "unlock_startup_hello" && reason.includes("STARTUP_KEY_UNAVAILABLE"))
            node.textContent = t("无法读取本机解锁凭据。请从“更多选项”选择“使用主密码”。", "The saved unlock credentials are unavailable. Choose Use master password under More options.");
          else if (pinAction === "unlock_startup_hello" && (reason.includes("HELLO_UNAVAILABLE") || reason.includes("STARTUP_HELLO_DISABLED")))
            node.textContent = t("当前无法使用 Windows Hello PIN。请从“更多选项”选择“使用主密码”。", "Windows Hello PIN is unavailable. Choose Use master password under More options.");
          else if (reason.includes("HELLO_UNAVAILABLE") || reason.includes("HELLO_INVALID_BINDING")) {
            const code = reason.match(/0x[0-9a-f]{8}/i)?.[0];
            node.textContent = (form.id === "unlock-form"
              ? t("无法使用本机 Windows Hello。请检查 Windows 登录选项，或从“更多选项”使用备份和恢复密钥恢复。", "Windows Hello is unavailable. Check Windows sign-in options or restore with a backup and recovery key under More options.")
              : t("无法使用 Windows Hello，请在 Windows 登录选项中设置 PIN，或选择主密码。", "Windows Hello is unavailable. Set up a PIN in Windows sign-in options or choose a master password.")) + (code ? ` (${code})` : "");
          } else node.textContent = reason;
        } else if (form.id === "unlock-form" && form.isConnected) {
          form.reset();
          form.elements.password.focus();
          const reason = String(e);
          if (reason.includes("SCREEN_LOCKED"))
            node.textContent = onWindows()
              ? t("请先解锁 Windows 屏幕。", "Unlock your PC first.")
              : t("请先解锁 macOS 屏幕。", "Unlock your Mac first.");
          else if (reason.includes("无法解密或完整性校验失败"))
            node.textContent = t(
              "未能解锁，请核对密码后重试。",
              "Could not unlock. Check your password and try again.",
            );
          else
            node.textContent = t(
              "无法打开本地数据。请重试，或从“更多选项”恢复备份。",
              "Could not open local data. Try again or restore a backup from More options.",
            );
        } else if (node && form.isConnected) {
          node.textContent = e.message || String(e);
          node.scrollIntoView({ block: "nearest" });
        } else error(e);
      } finally {
        if (hello && panel?.isConnected) panel.inert = false;
        if (submit?.isConnected) {
          submit.disabled = false;
          if (pinAction) submit.focus();
        }
      }
    };
}

let lastActivity = 0;
for (const type of ["pointerdown", "keydown", "input"])
  document.addEventListener(type, () => {
    const now = Date.now();
    if (status.unlocked && now - lastActivity > 10000) {
      lastActivity = now;
      invoke("activity").catch(() => {});
    }
  });

systemDark.addEventListener("change", prefs);

async function start() {
  initControls();
  if (!window.__TAURI__) {
    app.innerHTML = `<main class="auth">${authBackdrop()}<section class="auth-content ef-brackets"><h1>ProtoOrigin</h1><p class="muted">${t("请在 ProtoOrigin 桌面应用中打开。协议库不会在普通网页中解锁。", "Open this interface in the ProtoOrigin desktop app.")}</p></section></main>`;
    mountTerrains(app);
    return;
  }
  const notice = document.createElement("aside");
  notice.id = "update-notice";
  notice.setAttribute("aria-live", "polite");
  notice.hidden = true;
  document.body.append(notice);
  await window.__TAURI__.event.listen("update-available", ({ payload }) => {
    updates.available = payload;
    updates.failed = false;
    updates.message = payload
      ? t(`发现新版本 ${payload.version}`, `Version ${payload.version} is available`)
      : t("当前已是最新版本。", "You are up to date.");
    if (!payload) {
      updates.requested = false;
      if (!updates.installing) document.querySelector("#update-dialog")?.close();
    }
    renderUpdates();
  });
  await window.__TAURI__.event.listen("show-update", () => {
    if (updates.ready && !updates.available) return;
    updates.requested = true;
    renderUpdates();
  });
  document.addEventListener("visibilitychange", () => {
    renderUpdates();
    if (document.hidden) stopEmbeddedTouchId();
    else refreshUnlockAvailability(false);
  });
  document.addEventListener("close", renderUpdates, true);
  window.addEventListener("focus", () => {
    renderUpdates();
    refreshUnlockAvailability(false);
  });
  window.addEventListener("resize", () => syncEmbeddedTouchIdFrame());
  await window.__TAURI__.event.listen("session-active", () => {
    refreshUnlockAvailability(true);
  });
  await window.__TAURI__.event.listen("touch-id-unlocked", async () => {
    stopEmbeddedTouchId();
    app.querySelector("#unlock-form")?.reset();
    await home();
  });
  await window.__TAURI__.event.listen("touch-id-error", ({ payload }) => {
    setEmbeddedSlotState(false);
    const errNode = app.querySelector("#auth-error");
    if (errNode && errNode.isConnected) {
      errNode.textContent = touchIdErrorMessage(payload);
    }
  });
  await window.__TAURI__.event.listen("locked", () => {
    resetSensitive();
    status = { unlocked: false, preferences: status.preferences };
    refresh()
      .then(() => {
        view = status.vault_count ? "unlock" : "welcome";
        render();
        return invoke("locked_view_ready");
      })
      .then(() => {
        if (view === "unlock" && !touchIdEmbeddedActive && canUseEmbeddedTouchId()) {
          requestAnimationFrame(() => startEmbeddedTouchId());
        }
      })
      .catch(error);
  });
  await window.__TAURI__.event.listen("mcp-approval", () => showApproval());
  await window.__TAURI__.event.listen("mcp-approval-updated", () => showApproval.sync());
  await window.__TAURI__.event.listen("mcp-phone-unavailable", () => {
    if (status.unlocked) toast(t("手机联动不可用，请在桌面审批", "Phone unavailable. Review on this desktop."));
  });
  await window.__TAURI__.event.listen("continuity-copied", () => {
    toast(t("已从手机复制，30 秒后清除", "Copied from phone. Clears in 30 seconds."));
  });
  await window.__TAURI__.event.listen("sync-error", () => {
    if (!status.unlocked || !app.querySelector(".shell")) return;
    syncFailed = true;
    const node = document.querySelector("#vault-state");
    if (node) node.innerHTML = syncFooter();
    toast(
      t(
        "同步暂时失败，本机内容已保留。请前往「终端与同步」查看详情。",
        "Sync failed temporarily. Local data is retained. Check Terminals & sync for details.",
      ),
    );
  });
  await window.__TAURI__.event.listen("changed", ({ payload }) => {
    if (!payload?.local) syncFailed = false;
    const node = document.querySelector("#vault-state");
    if (node) node.innerHTML = syncFooter();
    if (status.unlocked && (view === "mcp" || view === "sync")) {
      document.querySelector("[data-sync-reviews]")?.dispatchEvent(new Event("sync-refresh"));
    }
    if (!status.unlocked || view !== "vault") return;
    run(async () => {
      await refreshVaultList();
      if (view !== "vault" || editing) return;
      if (selected) {
        const id = selected.id;
        selected = items.some((item) => item.id === id)
          ? await invoke("detail", { id })
          : null;
        if (!selected) render();
        else renderDetail();
      }
    });
  });
  window.addEventListener("online", () => {
    invoke("network_online").catch(error);
  });
  await home();
  if (!status.unlocked) await invoke("locked_view_ready");
  else await showApproval();
  updates.ready = true;
  // 后台检查可能先于页面订阅完成，从同一份后端缓存补读结果。
  try {
    updates.available = await invokeUpdate("update_status");
  } catch (cause) {
    console.error("ProtoOrigin: could not read update status", cause);
  }
  renderUpdates();
}

function confirmTrashItem(itemId, itemName = "") {
  modal(
    t("移入回收站？", "Move to trash?"),
    `<p class="muted">${itemName ? `<strong>${esc(itemName)}</strong> · ` : ""}${t("该条目的 MCP 授权会被移除。恢复后需要重新授权。", "MCP access for this item will be removed and must be granted again after restoration.")}</p>`,
    [
      [t("取消", "Cancel"), "ghost", () => {}],
      [
        t("移入回收站", "Move to trash"),
        "danger",
        async () => {
          await invoke("trash", { id: itemId, trashed: true });
          if (selected?.id === itemId) selected = null;
          await load();
          render();
          toast(t("已移入回收站", "Moved to trash"));
        },
      ],
    ],
  );
}

function confirmPermanentDelete(item) {
  const title = item ? t("彻底移除条目？", "Permanently delete item?") : t("清空整个回收站？", "Empty the entire trash?");
  const message = item
    ? t(`「${item.name}」将被彻底移除，此操作无法撤销。`, `“${item.name}” will be permanently deleted. This cannot be undone.`)
    : t("当前库回收站中的所有条目都将被彻底移除，包括搜索结果以外的条目。此操作无法撤销。", "All items in this vault’s trash will be permanently deleted, including items outside the search results. This cannot be undone.");
  modal(title, `<p>${esc(message)}</p>`, [
    [t("取消", "Cancel"), "ghost", () => {}],
    [item ? t("彻底移除", "Delete permanently") : t("清空回收站", "Empty trash"), "danger", async () => {
      const { removed } = item ? await invoke("trash_delete", { id: item.id }) : await invoke("trash_empty");
      if (!item || selected?.id === item.id) selected = null;
      await load();
      render();
      toast(t(`已彻底移除 ${removed} 项`, `Permanently deleted: ${removed}`));
    }],
  ]);
}

function closeContextMenu() {
  document.querySelector("#context-menu")?.remove();
}

function positionContextMenu(menu, x, y) {
  document.body.append(menu);
  const rect = menu.getBoundingClientRect();
  const left = Math.min(x, window.innerWidth - rect.width - 10);
  const top = Math.min(y, window.innerHeight - rect.height - 10);
  menu.style.left = Math.max(8, left) + "px";
  menu.style.top = Math.max(8, top) + "px";
}

function openCategoryContextMenu(catId, x, y) {
  closeContextMenu();
  const isUncategorized = catId === "uncategorized";
  const cat = isUncategorized ? null : categories.find((entry) => entry.id === catId);
  if (!isUncategorized && !cat) return;
  const title = isUncategorized ? uncategorizedTitle() : cat.name;
  const menu = document.createElement("div");
  menu.id = "context-menu";
  menu.className = "context-menu";
  menu.setAttribute("role", "menu");
  menu.innerHTML = `<div class="context-menu-head"><span>${esc(title)}</span></div>
    <button type="button" role="menuitem" data-cat-ctx="rename">${icon("edit")}<span>${t("重命名", "Rename")}</span></button>
    ${
      isUncategorized
        ? uncategorizedName
          ? `<div class="context-menu-sep" role="separator"></div>
             <button type="button" role="menuitem" data-cat-ctx="reset">${icon("backup")}<span>${t("恢复默认名称", "Reset default name")}</span></button>`
          : ""
        : `<div class="context-menu-sep" role="separator"></div>
           <button type="button" role="menuitem" class="danger" data-cat-ctx="delete">${icon("trash")}<span>${t("删除分类", "Delete category")}</span></button>`
    }`;
  positionContextMenu(menu, x, y);
  menu.addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-cat-ctx]");
    if (!btn) return;
    const action = btn.dataset.catCtx;
    closeContextMenu();
    run(async () => {
      if (action === "rename") {
        await leave(async () =>
          categoryModal(
            isUncategorized
              ? { id: "uncategorized", name: uncategorizedName || "" }
              : cat,
          ),
        );
      } else if (action === "reset") {
        await leave(async () => {
          await invoke("category_save", { id: "uncategorized", name: "" });
          await load();
          render();
        });
      } else if (action === "delete" && cat) {
        await leave(async () => confirmDeleteCategory(cat));
      }
    });
  });
}

function openContextMenu(item, x, y) {
  closeContextMenu();
  const menu = document.createElement("div");
  menu.id = "context-menu";
  menu.className = "context-menu";
  menu.setAttribute("role", "menu");
  const isTrashed = item.trashed || category === "trash";
  const openKey = vaultShortcut("Meta+O");
  const editKey = vaultShortcut("Meta+E");
  menu.innerHTML = `<div class="context-menu-head"><span>${esc(item.name)}</span></div>
    <button type="button" role="menuitem" data-ctx="open" data-id="${esc(item.id)}"${openKey.attr}>${icon("right")}<span>${t("查看详情", "Inspect details")}</span>${openKey.hint}</button>
    ${
      isTrashed
        ? `<button type="button" role="menuitem" data-ctx="restore" data-id="${esc(item.id)}">${icon("backup")}<span>${t("恢复条目", "Restore item")}</span></button>
           <div class="context-menu-sep" role="separator"></div>
           <button type="button" role="menuitem" class="danger" data-ctx="delete" data-id="${esc(item.id)}">${icon("trash")}<span>${t("彻底移除", "Delete permanently")}</span></button>`
        : `<button type="button" role="menuitem" data-ctx="edit" data-id="${esc(item.id)}"${editKey.attr}>${icon("edit")}<span>${t("编辑条目", "Edit item")}</span>${editKey.hint}</button>
           <div class="context-menu-sep" role="separator"></div>
           <button type="button" role="menuitem" class="danger" data-ctx="trash" data-id="${esc(item.id)}">${icon("trash")}<span>${t("移入回收站", "Move to trash")}</span></button>`
    }`;
  positionContextMenu(menu, x, y);

  menu.addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-ctx]");
    if (!btn) return;
    const action = btn.dataset.ctx;
    const id = btn.dataset.id;
    closeContextMenu();
    run(async () => {
      if (action === "open") {
        await leave(async () => {
          sessionEpoch++;
          editing = null;
          selected = await invoke("detail", { id });
          render();
        });
      } else if (action === "edit") {
        await leave(async () => {
          sessionEpoch++;
          selected = await invoke("detail", { id });
          editing = library.editDraft(await invoke("detail", { id, edit: true }));
          editTemplate = library.forItem(editing);
          dirty = false;
          render();
        });
      } else if (action === "trash") {
        await leave(async () => confirmTrashItem(id, item.name));
      } else if (action === "delete") {
        confirmPermanentDelete(item);
      } else if (action === "restore") {
        await invoke("trash", { id, trashed: false });
        if (selected?.id === id) selected = null;
        await load();
        render();
        toast(t("条目已恢复", "Item restored"));
      }
    });
  });
}

document.addEventListener("contextmenu", (e) => {
  e.preventDefault();
  if (!status.unlocked || view !== "vault") {
    closeContextMenu();
    return;
  }
  const pill = e.target?.closest?.(".cat-pill[data-cat]");
  if (pill) {
    const id = pill.dataset.cat;
    if (id === "uncategorized" || categories.some((c) => c.id === id)) {
      openCategoryContextMenu(id, e.clientX, e.clientY);
    } else {
      closeContextMenu();
    }
    return;
  }
  const card = e.target?.closest?.("[data-item]");
  if (!card) {
    closeContextMenu();
    return;
  }
  const item = items.find((entry) => entry.id === card.dataset.item);
  if (!item) {
    closeContextMenu();
    return;
  }
  openContextMenu(item, e.clientX, e.clientY);
});

document.addEventListener("pointerdown", (e) => {
  if (!e.target.closest("#context-menu")) closeContextMenu();
  if (!e.target.closest("#vault-switch, #vault-choices")) {
    const choices = app.querySelector("#vault-choices");
    if (choices && !choices.hidden) setVaultChoicesOpen(false, false);
  }
});
window.addEventListener("blur", closeContextMenu);
app.addEventListener("scroll", closeContextMenu, true);
document.addEventListener("keydown", (e) => {
  if (!e.metaKey && e.key !== "Escape") return;
  const menu = document.getElementById("context-menu");
  if (e.key === "Escape" && menu) {
    closeContextMenu();
    return;
  }
  if (!onMac() || view !== "vault" || e.defaultPrevented || e.isComposing || e.repeat) return;
  if (e.ctrlKey || e.altKey || e.shiftKey) return;
  // 先让浮层、搜索框处理按键。右键菜单打开时只操作菜单指向的条目。
  if (document.querySelector(
    "dialog[open], .ef-select-menu, .ef-dt-popover, #vault-choices:not([hidden]), #import-sources:not([hidden])",
  )) return;
  if (e.key === "Escape" && e.target.type === "search" && e.target.value) return;
  const shortcut = e.metaKey ? "Meta+" + e.key.toUpperCase() : "Escape";
  const target = (menu || app).querySelector(`[aria-keyshortcuts="${CSS.escape(shortcut)}"]`);
  if (!target) return;
  e.preventDefault();
  if (target.type === "search") {
    target.focus();
    target.select();
  } else target.click();
});

start().catch((e) => {
  if (e instanceof LifecycleCanceled) return;
  app.innerHTML = `<main class="auth">${authBackdrop()}<section class="auth-content ef-brackets"><h1>ProtoOrigin</h1><p class="error" role="alert">${t("暂时无法打开本地数据，请重试。", "Could not open local data. Try again.")}</p>${button(t("重试", "Retry"), "back", "primary")}</section></main>`;
  mountTerrains(app);
});
