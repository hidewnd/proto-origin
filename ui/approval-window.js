import { approvalPresenter } from "./approvals.js";
import { initControls, closeSelectMenu } from "./controls.js";

const root = document.querySelector("#approval-root");
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
const invoke = (action, args = {}) => window.__TAURI__.core.invoke("dispatch", { action, args });

let status = {
  unlocked: false,
  preferences: {
    theme: "system",
    language: "zh-CN",
    density: "comfortable",
  },
};

const en = () => status.preferences?.language === "en";
const t = (zh, english) => (en() ? english : zh);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let toastTimer;
function toast(message) {
  const node = document.querySelector("#toast");
  node.textContent = message;
  node.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (node.style.display = "none"), 3500);
}

function error(e) {
  toast(status.unlocked ? String(e) : t("操作未完成，请重试。", "Could not complete the action. Try again."));
}

function applyTheme() {
  const mode = status.preferences?.theme || "system";
  const dark = mode === "dark" || (mode === "system" && systemDark.matches);
  document.body.classList.toggle("dark", dark);
}

function applyPrefs() {
  document.documentElement.lang = en() ? "en" : "zh-CN";
  document.title = t("协议源石 · 授权确认", "ProtoOrigin · Approval");
  document.body.classList.toggle("compact", status.preferences?.density === "compact");
  applyTheme();
}

async function refreshStatus() {
  try {
    const next = await invoke("status");
    if (next && typeof next === "object") {
      status = { ...status, ...next, preferences: { ...status.preferences, ...(next.preferences || {}) } };
      applyPrefs();
    }
  } catch (e) {
    error(e);
  }
}

function measurePopupSize(card) {
  const width = card.classList.contains("is-expanded") ? 860 : 660;
  const head = card.querySelector(".dialog-head");
  const body = card.querySelector(".dialog-body");
  const foot = card.querySelector(".dialog-foot");
  const bodyStyle = body ? getComputedStyle(body) : null;
  const bodyPaddingY = bodyStyle
    ? (parseFloat(bodyStyle.paddingTop) || 0) + (parseFloat(bodyStyle.paddingBottom) || 0)
    : 0;
  const bodyContentHeight = body?.firstElementChild ? body.firstElementChild.scrollHeight : body?.scrollHeight || 0;
  const rawHeight = (head?.offsetHeight || 0) + bodyContentHeight + bodyPaddingY + (foot?.offsetHeight || 0) + 6;
  const height = Math.min(760, Math.max(320, Math.ceil(rawHeight)));
  return { width, height };
}

let activeCard = null;
let resizeFrame = 0;

function scheduleShow(card, { reposition = false } = {}) {
  cancelAnimationFrame(resizeFrame);
  // 隐藏的 WebView 可能暂停动画帧。等控件完成 DOM 更新后直接测量并显示，避免首帧与窗口显示互相等待。
  queueMicrotask(() => {
    if (!card.open || !card.isConnected) return;
    const size = measurePopupSize(card);
    void invoke("approval_window_show", { ...size, reposition }).catch(error);
  });
}

function scheduleResize(card) {
  if (!card?.open || !card.isConnected) return;
  cancelAnimationFrame(resizeFrame);
  resizeFrame = requestAnimationFrame(() => {
    if (!card.open || !card.isConnected) return;
    const size = measurePopupSize(card);
    void invoke("approval_window_resize", size).catch(() => {});
  });
}

function modal(title, body, buttons) {
  closeSelectMenu();
  if (activeCard) {
    activeCard.remove();
    activeCard = null;
  }
  const card = document.createElement("div");
  card.className = "approval-card";
  card.open = true;
  // 让正文先接收窗口焦点，避免 WebKit 聚焦清单末尾的冷却选项并自动滚到底部。
  card.innerHTML = `<div class="dialog-head"><h2 id="approval-title">${title}</h2><button type="button" class="dialog-close" aria-label="${esc(t("关闭窗口", "Close dialog"))}" title="${esc(t("关闭", "Close"))}">×</button></div><div class="dialog-body" tabindex="0" role="region" aria-labelledby="approval-title">${body}</div><div class="dialog-foot"><p class="error" role="alert"></p><div class="actions"></div></div>`;
  root.replaceChildren(card);
  activeCard = card;

  card.close = () => {
    if (!card.open) return;
    card.open = false;
    closeSelectMenu();
    if (activeCard === card) activeCard = null;
    card.dispatchEvent(new Event("close"));
    if (card.isConnected) card.remove();
  };

  card.querySelector(".dialog-close").onclick = () => {
    if (card.dataset.busy === "true") return;
    card.close();
  };

  for (const [label, cls, fn] of buttons) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.className = cls;
    b.onclick = async () => {
      if (card.dataset.busy === "true") return;
      b.disabled = true;
      card.dataset.busy = "true";
      try {
        if ((await fn(card)) !== false) {
          card.close();
        }
      } catch (e) {
        if (card.isConnected) {
          card.querySelector(".error").textContent = String(e);
          scheduleResize(card);
        }
      } finally {
        card.dataset.busy = "false";
        b.disabled = b.dataset.unavailable === "true";
      }
    };
    card.querySelector(".actions").append(b);
  }
  return card;
}

const showApproval = approvalPresenter({
  invoke,
  t,
  esc,
  modal,
  error,
  unlocked: () => status.unlocked,
  onPresented: (card, opts) => scheduleShow(card, opts),
  onResize: (card) => scheduleResize(card),
  onIdle: () => {
    cancelAnimationFrame(resizeFrame);
    closeSelectMenu();
    activeCard = null;
    root.replaceChildren();
    void invoke("approval_window_hide").catch(() => {});
  },
});

async function start() {
  initControls();
  applyPrefs();
  systemDark.addEventListener("change", applyTheme);

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.defaultPrevented) return;
    if (!activeCard?.open || activeCard.dataset.busy === "true") return;
    e.preventDefault();
    activeCard.close();
  });

  await window.__TAURI__.event.listen("mcp-approval", async () => {
    await refreshStatus();
    await showApproval();
  });
  await window.__TAURI__.event.listen("mcp-approval-updated", () => showApproval.sync());
  await window.__TAURI__.event.listen("approval-window-dismiss", () => showApproval.dismiss());
  await window.__TAURI__.event.listen("locked", () => {
    status.unlocked = false;
    showApproval.dismiss();
  });
  await window.__TAURI__.event.listen("preferences-changed", async () => {
    await refreshStatus();
    if (activeCard?.open) scheduleResize(activeCard);
  });
  await window.__TAURI__.event.listen("mcp-phone-unavailable", () => {
    if (status.unlocked) toast(t("手机联动不可用，请在桌面审批", "Phone unavailable. Review on this desktop."));
  });

  await refreshStatus();
  if (status.unlocked) await showApproval();
  else await invoke("approval_window_hide").catch(() => {});
}

void start();
