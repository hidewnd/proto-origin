// 该模块只持有当前连接页；导航或锁定时销毁整页并停止所有轮询，避免一次性码和已显示密值留在 DOM。
import { renderTrustedClients } from "./trusted-clients.js";
import { renderDemandSettings } from "./approvals.js";
import { renderQrSvg } from "./qr.js";
import { mountSyncReviewNotice, mountSyncReviews } from "./sync-review.js";

const MAX_TIMEOUT_MS = 0x7fffffff;
let current = null;

export function clearConnections() {
  if (!current) return;
  current.active = false;
  clearTimeout(current.reviewTimer);
  for (const timer of current.timers) clearInterval(timer);
  current.timers.clear();
  for (const el of current.el.querySelectorAll("input,textarea")) el.value = "";
  for (const el of current.el.querySelectorAll("dialog")) {
    if (el.open) el.close();
  }
  current.el.replaceChildren();
  current = null;
}

export async function renderConnections(ctx, page = "sync", opts = {}) {
  clearConnections();
  const session = { el: ctx.el, active: true, timers: new Set() };
  current = session;
  const { el, invoke: nativeInvoke, t, escape: esc } = ctx;
  const explanations = {
    SYNC_REVIEW_CHANGED: t("条目或授权范围已经变化，请刷新后重新选择。", "Items or permissions changed. Refresh and select again."),
    CATEGORY_GRANT_CONFLICT: t(
      "采用远端分类会扩大本机 MCP 授权范围。请保留本机分类，或先撤销相关授权码再采用远端分类。暂停授权码仍会保留范围。",
      "The remote category would extend an MCP grant on this device. Keep the local category or revoke the affected grant first. Pausing it keeps its scope.",
    ),
    UNVERIFIED_CLIENT: t("无法验证程序签名。请选择已签名的客户端应用或可执行文件。", "Signature verification failed. Choose a signed client app or executable."),
    BUILTIN_CLIENT: t("该程序已在内置客户端中，可直接恢复信任。", "This client is built in. Restore trust from the built-in list."),
    SHARED_RUNTIME: t("无法单独识别此解释器启动的脚本，请选择专用客户端程序。", "Shared interpreters do not identify a specific script. Choose a dedicated client."),
    CLIENT_EXISTS: t("该路径已添加。若签名已变化，请核对后移除原条目再添加。", "This path is already registered. If its signature changed, verify it and remove the old entry before adding it again."),
    CLIENT_CHANGED: t("程序路径或签名已变化，请重新选择。", "The path or signature has changed. Select the program again."),
    INVALID_CLIENT: t("该客户端记录不存在，请刷新。", "Client no longer exists. Refresh the list."),
    AUTH_INVALID: t(
      "终端认证无效。请通过另一台已授权终端重新配对。",
      "Terminal authentication is invalid. Pair again through another authorized terminal.",
    ),
    DEVICE_REVOKED: t(
      "此终端已被吊销，已停止同步。请在另一台已授权终端核对后重新配对。",
      "This terminal was revoked and syncing has stopped. Verify it on another authorized terminal and pair again.",
    ),
    ALREADY_BOUND: t(
      "协议中继已绑定协议库。请改用「接入已有协议库」；已恢复的备份可在接入时选择核对当前协议库差异。",
      "The protocol relay already holds a vault. Use Join an existing vault; restored backups can choose to reconcile the current vault.",
    ),
    RELAY_ALREADY_BOUND_JOIN: t(
      "此协议中继已绑定协议库，当前终端尚无匹配身份。请通过已授权终端发起接入；已恢复的副本可在完成接入时勾选核对当前协议库差异。",
      "This protocol relay already holds a vault and this terminal has no matching identity. Request access through an authorized terminal; a restored copy can select reconciliation when joining.",
    ),
    EXISTING_VAULT_MISMATCH: t(
      "当前本地协议库与已批准协议库编号不同，已拒绝核对。请选择正确的恢复副本，或取消核对选项后接入独立协议库。",
      "The current local vault identity differs from the approved vault. Reconciliation was refused. Select the correct restored copy, or leave reconciliation unchecked to join a separate vault.",
    ),
    EXISTING_KEY_MISMATCH: t(
      "当前协议库的密钥与已批准协议库不匹配，已拒绝核对。请核对是否恢复了正确备份；也可取消核对选项后接入独立协议库。",
      "The current vault key does not match the approved vault. Reconciliation was refused. Check that you restored the correct backup, or leave reconciliation unchecked to join a separate vault.",
    ),
    UNBIND_BEFORE_RECONCILE: t(
      "当前协议库仍绑定中继。请先在「终端与同步」中核对待同步操作数并确认断开中继绑定，再选择用当前协议库核对差异。",
      "The current vault is still bound. Review pending operations in Terminals & sync and confirm unbinding before reconciling this vault.",
    ),
    NOT_BOUND: t(
      "协议中继尚未绑定协议库。请先在原终端使用一次性初始化凭据完成绑定。",
      "The protocol relay has no bound vault. First bind it from the original terminal using the one-time bootstrap credential.",
    ),
    RELAY_NOT_READY: t(
      "协议中继尚未就绪。请检查服务器与数据库健康状态，恢复后重试；本机内容已保留。",
      "The protocol relay is not ready. Check its server and database health, then retry. Local contents are preserved.",
    ),
    DATABASE_UNAVAILABLE: t(
      "协议中继数据库不可用。请恢复所选数据库连接后重试，本机待同步更改已保留。",
      "The protocol relay database is unavailable. Restore the selected database connection and retry. Local pending changes are preserved.",
    ),
    PROTOCOL_INCOMPATIBLE: t(
      "桌面端与协议中继版本不兼容。请升级至相互兼容的版本后重试。",
      "Desktop and protocol relay versions are incompatible. Update them to compatible versions and retry.",
    ),
    CURSOR_INVALID: t(
      "同步游标已失效，需要重新核对两端记录。请重试同步，在同步冲突仲裁区确认差异；不会自动覆盖本机内容。",
      "The sync cursor is invalid. Retry sync to reconcile both sides, then review differences under conflict resolution. Local contents are not overwritten automatically.",
    ),
    PAIRING_EXPIRED: t(
      "接入申请已过期。请重新发起接入申请，并重新核对双方指纹。",
      "The access request expired. Submit a new request and compare both fingerprints again.",
    ),
    PAIRING_CANCELLED: t(
      "接入申请已撤回。需要接入时请重新发起申请并核对指纹。",
      "The access request was withdrawn. Submit a new request and compare fingerprints to join.",
    ),
    PAIRING_NOT_FOUND: t(
      "未找到此接入申请。请重新发起接入申请并核对指纹。",
      "This access request was not found. Submit a new request and compare fingerprints.",
    ),
    FINGERPRINT_MISMATCH: t(
      "对端公钥指纹不匹配，未下发或接受密钥。请在对端屏幕重新逐字核对，不能仅凭终端代号批准。",
      "The peer public key fingerprint does not match. No key was delivered or accepted. Compare it again on the peer screen; do not approve by terminal label alone.",
    ),
    BOOTSTRAP_INVALID: t(
      "初始化凭据无效或已使用。请核对随交付保存的凭据文件；已绑定协议库的中继请改用接入流程。",
      "The bootstrap credential is invalid or already used. Check the separately delivered credential file. Use the join flow if the relay already holds a vault.",
    ),
    ALREADY_CLAIMED: t(
      "此接入申请已完成接入，不能重复接入或撤回。请打开已接入的协议库，或从已授权终端吊销其身份。",
      "This request was already completed and cannot be claimed or withdrawn again. Open the joined vault, or revoke its terminal from an authorized terminal.",
    ),
    ALREADY_DECIDED: t(
      "此接入申请已有处理结果。请在申请端检查核验状态；需要重试时请重新发起申请。",
      "This access request already has a decision. Check the result on the applicant terminal, or submit a new request.",
    ),
    VAULT_MISMATCH: t(
      "协议库编号不一致，已拒绝覆盖或核对。请选择对应的本地协议库，或以独立协议库方式接入。",
      "Vault identities do not match. Overwriting or reconciliation was refused. Select the matching local vault, or join as a separate vault.",
    ),
    PROOF_INVALID: t(
      "终端身份核验失败。请重新发起接入申请并核对双方指纹。",
      "Terminal identity verification failed. Submit a new access request and compare both fingerprints.",
    ),
    PACKET_MISMATCH: t(
      "下发的密钥包与接入申请不匹配，未接受密钥。请撤回并重新申请，核对双方指纹。",
      "The delivered key packet does not match the request. No key was accepted. Withdraw and apply again, comparing both fingerprints.",
    ),
    DEVICE_NOT_FOUND: t(
      "终端记录不存在。请刷新已授权终端列表；需要同步时重新配对。",
      "The terminal record was not found. Refresh the terminal list and pair again if needed.",
    ),
    OP_REUSED: t(
      "此操作编号已用于不同内容。请刷新当前页面，再重新执行操作。",
      "This operation ID was used for different contents. Refresh this page and try the operation again.",
    ),
    CHANGE_LOG_INCOMPLETE: t(
      "协议中继变更记录不完整。请检查并恢复中继备份，再核对两端差异；本机内容已保留。",
      "The protocol relay change log is incomplete. Check and restore the relay backup, then reconcile both sides. Local contents are preserved.",
    ),
    REQUEST_TOO_LARGE: t(
      "请求超过协议中继大小限制。请精简单条内容，或检查中继的请求限制后重试。",
      "The request exceeds the protocol relay size limit. Reduce the item size or check relay request limits and retry.",
    ),
    INVALID_SCOPE: t(
      "授权范围无效。请至少选择一个条目类型及其有效字段。",
      "Invalid scope. Select at least one item type and valid fields.",
    ),
    INVALID_DURATION: t(
      "授权期限无效，请选择支持的期限选项。",
      "Invalid grant duration. Choose one of the supported options.",
    ),
    INVALID_FORWARD_SETTINGS: t(
      "安全转发超时参数无效（允许 5–120 秒）。",
      "Invalid forwarding settings (timeout must be between 5 and 120 seconds).",
    ),
    GRANT_STILL_ACTIVE: t(
      "该授权仍处于有效状态，请先吊销授权后再删除记录。",
      "This grant is still active. Revoke it before deleting the record.",
    ),
    TOKEN_UNAVAILABLE: t(
      "该旧版授权记录未保存授权码，请重新签发新的授权码。",
      "This older grant did not store a copyable auth code. Issue a new auth code instead.",
    ),
  };
  const explainError = (value) => {
    const raw = String(value?.message || value);
    const code = raw.match(/\b[A-Z]+(?:_[A-Z]+)+\b/)?.[0];
    return explanations[code] ? `${explanations[code]} (${code})` : raw;
  };
  const invoke = async (action, args = {}) => {
    try {
      return await nativeInvoke(action, args);
    } catch (err) {
      const translated = explainError(err);
      if (translated === String(err?.message || err)) throw err;
      throw new Error(translated);
    }
  };
  const h = (value) => esc(String(value ?? ""));
  const date = (value) =>
    value
      ? new Date(value * 1000).toLocaleString(t("zh-CN", "en-US"))
      : t("尚无", "None");
  const alive = () => session.active && current === session;
  const trackInterval = (fn, ms) => {
    const id = setInterval(() => {
      if (!alive()) {
        clearInterval(id);
        session.timers.delete(id);
        return;
      }
      fn();
    }, ms);
    session.timers.add(id);
    return () => {
      clearInterval(id);
      session.timers.delete(id);
    };
  };
  const scheduleAt = (unixSeconds, fn) => {
    clearTimeout(session.reviewTimer);
    // 浏览器 setTimeout 使用 32 位有符号毫秒数，超长到期时间须截断避免溢出立即触发。
    const delay = Math.min(MAX_TIMEOUT_MS, Math.max(0, unixSeconds * 1000 - Date.now()));
    session.reviewTimer = setTimeout(() => {
      if (alive()) fn();
    }, delay);
  };
  const copyPlain = async (text) => {
    if (!text) return false;
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const area = document.createElement("textarea");
      area.value = text;
      area.readOnly = true;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.append(area);
      area.select();
      const ok = document.execCommand("copy");
      area.remove();
      return ok;
    }
  };
  const normalizeFp = (raw) =>
    String(raw || "")
      .replace(/[\s:-]+/g, "")
      .toLowerCase();
  const fpGroups = (fp) => {
    const clean = normalizeFp(fp).toUpperCase();
    return clean.match(/.{1,4}/g) || [];
  };
  const fpShort = (fp) => {
    const groups = fpGroups(fp);
    if (groups.length < 4) return normalizeFp(fp).toUpperCase();
    return `${groups[0]} ${groups[1]} … ${groups[groups.length - 2]} ${groups[groups.length - 1]}`;
  };
  const fpFormatted = (fp) => fpGroups(fp).join(" ");
  const parseInvitePreview = (raw) => {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return { kind: "empty" };
    if (trimmed.startsWith("po1:")) {
      try {
        const b64 = trimmed.slice(4).replace(/-/g, "+").replace(/_/g, "/");
        const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
        const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
        const data = JSON.parse(new TextDecoder().decode(bytes));
        const fp = normalizeFp(data?.f);
        if (
          data?.v === 1 &&
          typeof data.u === "string" &&
          data.u.startsWith("https://") &&
          /^[0-9a-f]{64}$/.test(fp)
        ) {
          return { kind: "invite", url: data.u, fp };
        }
      } catch {
        // 交由 invalid 分支提示用户
      }
      return { kind: "invalid_invite" };
    }
    if (/^https:\/\//i.test(trimmed)) {
      try {
        const parsed = new URL(trimmed);
        if (!parsed.username && !parsed.password && !parsed.search && !parsed.hash)
          return { kind: "url", url: trimmed.replace(/\/+$/, "") };
      } catch {
        // 交由 invalid_url 分支提示用户
      }
      return { kind: "invalid_url" };
    }
    return { kind: "unknown" };
  };
  const relayHost = (raw) => {
    try {
      return new URL(raw).host;
    } catch {
      return raw || "";
    }
  };
  const relativeTime = (ts) => {
    if (!ts) return t("尚无", "Never");
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 30) return t("刚刚", "Just now");
    if (diff < 3600) return t(`${Math.floor(diff / 60)} 分钟前`, `${Math.floor(diff / 60)}m ago`);
    if (diff < 86400) return t(`${Math.floor(diff / 3600)} 小时前`, `${Math.floor(diff / 3600)}h ago`);
    return date(ts);
  };
  const remainingText = (expiresAt) => {
    if (!expiresAt) return "";
    const left = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
    if (left === 0) return t("已过期", "Expired");
    const mins = Math.floor(left / 60);
    const secs = left % 60;
    return mins > 0
      ? t(`剩余 ${mins} 分 ${String(secs).padStart(2, "0")} 秒`, `${mins}m ${String(secs).padStart(2, "0")}s left`)
      : t(`剩余 ${secs} 秒`, `${secs}s left`);
  };
  const makeCopyButton = (label, getText, toastMsg) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "sync-copy-btn";
    b.innerHTML = `<span class="glyph" style="--glyph:url('icons/copy.png')" aria-hidden="true"></span><span>${h(label)}</span>`;
    const textSpan = b.lastElementChild;
    b.addEventListener("click", () =>
      run(async () => {
        const ok = await copyPlain(typeof getText === "function" ? getText() : getText);
        if (!ok || !alive()) return;
        textSpan.textContent = t("已复制", "Copied");
        if (toastMsg) ctx.toast(toastMsg);
        setTimeout(() => {
          if (alive() && b.isConnected) textSpan.textContent = label;
        }, 1800);
      }),
    );
    return b;
  };
  const renderFpGrid = (fp, { copyLabel = t("复制指纹", "Copy fingerprint"), compact = false } = {}) => {
    const box = document.createElement("div");
    box.className = `sync-fp-box${compact ? " compact" : ""}`;
    const groups = fpGroups(fp);
    const grid = document.createElement("div");
    grid.className = "sync-fp-grid";
    grid.setAttribute("aria-label", t("公钥指纹", "Public key fingerprint"));
    groups.forEach((group, idx) => {
      const span = document.createElement("span");
      span.textContent = group;
      if (idx === 0 || idx === groups.length - 1) span.className = "sync-fp-anchor";
      grid.append(span);
    });
    const bar = document.createElement("div");
    bar.className = "sync-fp-bar";
    const hint = document.createElement("span");
    hint.className = "muted";
    hint.textContent = t("SHA-256 完整 256 位指纹", "Full 256-bit SHA-256 fingerprint");
    bar.append(
      hint,
      makeCopyButton(
        copyLabel,
        () => fpFormatted(fp),
        t("已复制完整指纹", "Full fingerprint copied"),
      ),
    );
    box.append(bar, grid);
    return box;
  };
  // 构建双选一指纹核验控件：粘贴自动校验 256 位完整指纹，或对照屏幕逐段核对后勾选确认。
  const buildFpVerifier = (expectedFp, { pasteLabel, pastePlaceholder, checkLabel, onChange }) => {
    const wrap = document.createElement("div");
    wrap.className = "sync-fp-verify";
    const cleanExpected = normalizeFp(expectedFp);
    const inputWrap = document.createElement("label");
    inputWrap.className = "connection-field";
    const span = document.createElement("span");
    span.textContent = pasteLabel;
    const input = document.createElement("input");
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = pastePlaceholder;
    inputWrap.append(span, input);

    const statusLine = document.createElement("p");
    statusLine.className = "sync-fp-match";
    statusLine.setAttribute("role", "status");
    statusLine.hidden = true;

    const checkWrap = document.createElement("label");
    checkWrap.className = "connection-check sync-fp-confirm";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    const checkSpan = document.createElement("span");
    checkSpan.textContent = checkLabel;
    checkWrap.append(checkbox, checkSpan);

    const state = { verified: false, fingerprint: cleanExpected };
    const syncState = () => {
      const typed = normalizeFp(input.value);
      if (typed.length > 0) {
        statusLine.hidden = false;
        if (typed === cleanExpected) {
          statusLine.className = "sync-fp-match ok";
          statusLine.textContent = t(
            "✓ 256 位完整指纹完全一致",
            "✓ Full 256-bit fingerprint matches",
          );
          state.verified = true;
          state.fingerprint = typed;
        } else if (typed.length < 64 && cleanExpected.startsWith(typed)) {
          statusLine.className = "sync-fp-match pending";
          statusLine.textContent = t(
            `已输入 ${typed.length}/64 位，前缀一致…`,
            `${typed.length}/64 hex chars entered, prefix matches…`,
          );
          state.verified = false;
        } else {
          statusLine.className = "sync-fp-match bad";
          statusLine.textContent = t(
            "✕ 指纹不一致！请核对对端屏幕，切勿批准不明设备。",
            "✕ Fingerprint mismatch! Check the peer screen and do not approve unknown devices.",
          );
          state.verified = false;
        }
      } else {
        statusLine.hidden = true;
        state.verified = checkbox.checked;
        state.fingerprint = cleanExpected;
      }
      onChange?.(state);
    };
    input.addEventListener("input", syncState);
    checkbox.addEventListener("change", syncState);
    wrap.append(inputWrap, statusLine, checkWrap);
    return { el: wrap, state, syncState };
  };
  const statusText = (value) =>
    ({
      active: t("有效", "Active"),
      revoked: t("已吊销", "Revoked"),
      paused: t("已暂停", "Paused"),
      expired: t("已过期", "Expired"),
      pending: t("待核验", "Pending"),
      rejected: t("已拒绝", "Rejected"),
      joined: t("已接入", "Joined"),
    })[value] || value;
  const error = (err) => {
    if (alive())
      ctx.toast(
        `${t("操作失败：", "Operation failed: ")}${String(err?.message || err)}`,
      );
  };
  const run = async (fn) => {
    try {
      await fn();
    } catch (err) {
      error(err);
    }
  };
  const button = (label, fn, className = "") => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.className = className;
    b.addEventListener("click", () =>
      run(async () => {
        b.disabled = true;
        try {
          await fn();
        } finally {
          if (b.isConnected) b.disabled = false;
        }
      }),
    );
    return b;
  };
  const section = (title, text = "") => {
    const s = document.createElement("section");
    s.className = "connection-card";
    s.innerHTML = `<h2>${h(title)}</h2>${text ? `<p class="muted">${h(text)}</p>` : ""}`;
    el.append(s);
    return s;
  };
  const message = (parent, text) => {
    const p = document.createElement("p");
    p.textContent = text;
    parent.append(p);
    return p;
  };
  const formField = (
    form,
    label,
    name,
    type = "text",
    value = "",
    required = true,
  ) => {
    const wrapper = document.createElement("label");
    wrapper.className = "connection-field";
    const span = document.createElement("span");
    span.textContent = label;
    const input = document.createElement("input");
    input.name = name;
    input.type = type;
    input.value = value;
    input.required = required;
    if (type === "password") input.autocomplete = "new-password";
    wrapper.append(span, input);
    form.append(wrapper);
    return input;
  };
  const modal = (title, build, modalOpts = {}) => {
    if (!alive()) return;
    const dialog = document.createElement("dialog");
    dialog.className = `connection-dialog${modalOpts.wide ? " connection-dialog-wide" : ""}`;
    const close = () => {
      for (const input of dialog.querySelectorAll("input,textarea"))
        input.value = "";
      dialog.close();
      dialog.remove();
    };
    const head = document.createElement("div");
    head.className = "dialog-head";
    const header = document.createElement("h2");
    header.textContent = title;
    const closeX = document.createElement("button");
    closeX.type = "button";
    closeX.className = "dialog-close";
    closeX.textContent = "×";
    closeX.setAttribute("aria-label", t("关闭窗口", "Close dialog"));
    closeX.title = t("关闭", "Close");
    closeX.addEventListener("click", close);
    head.append(header, closeX);

    const body = document.createElement("div");
    body.className = "dialog-body";
    const form = document.createElement("form");
    form.className = "connection-form";
    body.append(form);

    const foot = document.createElement("div");
    foot.className = "dialog-foot";
    const feedback = document.createElement("p");
    feedback.setAttribute("role", "alert");
    feedback.className = "connection-error";
    const actions = document.createElement("div");
    actions.className = "connection-actions";
    actions.append(button(t("关闭", "Close"), close));
    foot.append(feedback, actions);

    dialog.append(head, body, foot);
    el.append(dialog);
    const submit = (label, fn) => {
      const b = document.createElement("button");
      b.type = "submit";
      b.textContent = label;
      b.className = "primary";
      actions.prepend(b);
      form.id = `connection-form-${crypto.randomUUID()}`;
      b.setAttribute("form", form.id);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        feedback.textContent = "";
        b.disabled = true;
        try {
          await fn(close);
        } catch (err) {
          if (alive() && dialog.isConnected)
            feedback.textContent = `${t("操作失败：", "Operation failed: ")}${String(err?.message || err)}`;
        } finally {
          if (b.isConnected) b.disabled = false;
        }
      });
      return b;
    };
    dialog.addEventListener("cancel", (event) => {
      event.preventDefault();
      close();
    });
    build({ form, actions, submit, close, dialog, body, foot });
    dialog.showModal();
  };
  const rerender = async (nextOpts = {}) => {
    if (alive()) await renderConnections(ctx, page, nextOpts);
  };
  const confirmAction = (title, explanation, label, fn) =>
    modal(title, ({ form, submit }) => {
      message(form, explanation);
      submit(label, async (close) => {
        await fn();
        if (!alive()) return;
        close();
        await rerender();
      });
    });

  el.classList.add("connections");
  if (page !== "join") {
    el.innerHTML = `<header class="connection-heading"><p class="eyebrow">${h(t("协议源石 / 协议连接", "PROTOORIGIN / CONNECTIONS"))}</p><h1>${h(page === "mcp" ? t("MCP 协议授权", "MCP access") : t("终端与同步", "Terminals & sync"))}</h1></header>`;
  } else {
    el.innerHTML = "";
  }

  // 在已授权端渲染单条待核验接入申请（可用于“添加新终端”弹窗和终端管理页）。
  function renderRequestCard(request, { onDecided, compact = false } = {}) {
    const card = document.createElement("article");
    card.className = `sync-request-card${compact ? " compact" : ""}`;
    card.dataset.requestId = request.id;

    const head = document.createElement("div");
    head.className = "sync-request-head";
    head.innerHTML = `<div><h3>${h(request.label)}</h3><p class="muted">${h(t("请求接入当前协议库", "Requesting access to this vault"))} · <span data-countdown>${h(remainingText(request.expires_at))}</span></p></div><span class="mcp-status warn">${h(t("待核验", "Pending"))}</span>`;
    card.append(head);

    card.append(
      renderFpGrid(request.fingerprint, {
        copyLabel: t("复制申请指纹", "Copy fingerprint"),
        compact: true,
      }),
    );

    const actions = document.createElement("div");
    actions.className = "sync-request-actions";

    const approveBtn = document.createElement("button");
    approveBtn.type = "button";
    approveBtn.className = "primary";
    approveBtn.disabled = true;
    approveBtn.textContent = t("批准接入", "Approve terminal");

    const verifier = buildFpVerifier(request.fingerprint, {
      pasteLabel: t(
        "粘贴新终端复制的指纹自动校验（可选）",
        "Paste fingerprint copied from new terminal to auto-verify (optional)",
      ),
      pastePlaceholder: t(
        "在此粘贴新终端指纹，自动比对 256 位完整性",
        "Paste the new terminal fingerprint to verify all 256 bits",
      ),
      checkLabel: t(
        "我已与新终端屏幕逐段核对上方指纹完全一致",
        "I have visually verified the fingerprint above matches the new terminal screen",
      ),
      onChange: (state) => {
        approveBtn.disabled = !state.verified;
      },
    });
    card.append(verifier.el);

    const feedback = document.createElement("p");
    feedback.className = "connection-error";
    feedback.setAttribute("role", "alert");

    approveBtn.addEventListener("click", () =>
      run(async () => {
        if (!verifier.state.verified) return;
        feedback.textContent = "";
        approveBtn.disabled = true;
        try {
          await invoke("pair_decide", {
            id: request.id,
            approve: true,
            fingerprint: verifier.state.fingerprint,
          });
          if (!alive()) return;
          ctx.toast(
            t(
              `已批准「${request.label}」接入，新终端将自动完成同步`,
              `Approved “${request.label}”. The new terminal will sync automatically.`,
            ),
          );
          await onDecided?.("approved", request);
        } catch (err) {
          if (alive() && card.isConnected) {
            feedback.textContent = `${t("操作失败：", "Operation failed: ")}${String(err?.message || err)}`;
            approveBtn.disabled = !verifier.state.verified;
          }
        }
      }),
    );

    const rejectBtn = button(t("拒绝", "Reject"), async () => {
      feedback.textContent = "";
      await invoke("pair_decide", {
        id: request.id,
        approve: false,
        fingerprint: "",
      });
      if (!alive()) return;
      ctx.toast(t(`已拒绝「${request.label}」的接入申请`, `Rejected request from “${request.label}”`));
      await onDecided?.("rejected", request);
    });

    actions.append(approveBtn, rejectBtn);
    card.append(feedback, actions);
    return card;
  }

  // 三步式新终端接入向导：支持内联（欢迎页/未绑定页）与弹窗两种宿主形态。
  async function renderJoinWizard(
    host,
    { defaultLabel = "", canReconcile = false, defaultReconcile = false, onDone, onCancel } = {},
  ) {
    host.replaceChildren();
    let stopPoll = null;
    const stopPolling = () => {
      if (stopPoll) {
        stopPoll();
        stopPoll = null;
      }
    };

    const wizard = document.createElement("div");
    wizard.className = "sync-wizard";
    host.append(wizard);

    const stepper = document.createElement("ol");
    stepper.className = "sync-steps";
    stepper.setAttribute("aria-label", t("接入步骤", "Join steps"));
    const stepLabels = [
      t("粘贴接入码", "Paste code"),
      t("原终端批准", "Approve"),
      t("完成接入", "Finish"),
    ];
    const stepNodes = stepLabels.map((label, idx) => {
      const li = document.createElement("li");
      li.innerHTML = `<span class="sync-step-num">${idx + 1}</span><span>${h(label)}</span>`;
      stepper.append(li);
      return li;
    });
    const body = document.createElement("div");
    body.className = "sync-wizard-body";
    wizard.append(stepper, body);

    const setStep = (activeIndex) => {
      stepNodes.forEach((node, idx) => {
        node.classList.toggle("active", idx === activeIndex);
        node.classList.toggle("done", idx < activeIndex);
        if (idx === activeIndex) node.setAttribute("aria-current", "step");
        else node.removeAttribute("aria-current");
      });
    };

    const showStep1 = (notice = "") => {
      stopPolling();
      setStep(0);
      body.replaceChildren();
      if (notice) {
        const banner = document.createElement("p");
        banner.className = "sync-banner warn";
        banner.textContent = notice;
        body.append(banner);
      }

      const form = document.createElement("form");
      form.className = "connection-form";

      const intro = document.createElement("p");
      intro.className = "muted";
      intro.textContent = t(
        "在已同步的原终端打开「终端与同步 → 添加新终端」，复制接入码粘贴到下方即可；也可直接输入中继 HTTPS 地址。",
        "On an already synced terminal, open Terminals & sync → Add terminal, copy the pairing code and paste it below. You can also enter a relay HTTPS URL directly.",
      );
      form.append(intro);

      const sourceField = formField(
        form,
        t("接入码或中继 HTTPS 地址", "Pairing code or relay HTTPS URL"),
        "source",
        "text",
        "",
        true,
      );
      sourceField.placeholder = t(
        "粘贴 po1:... 接入码，或输入 https://relay.example.com",
        "Paste po1:... pairing code, or https://relay.example.com",
      );
      sourceField.autocomplete = "off";
      sourceField.spellcheck = false;

      const preview = document.createElement("div");
      preview.className = "sync-parse-preview";
      preview.hidden = true;
      form.append(preview);

      const updatePreview = () => {
        const parsed = parseInvitePreview(sourceField.value);
        if (parsed.kind === "empty") {
          preview.hidden = true;
          return;
        }
        preview.hidden = false;
        if (parsed.kind === "invite") {
          preview.className = "sync-parse-preview ok";
          preview.innerHTML = `<strong>${h(t("✓ 已识别安全接入码", "✓ Valid pairing code"))}</strong><span>${h(t("中继：", "Relay: "))}${h(relayHost(parsed.url))} · ${h(t("已锁定授权端指纹：", "Pinned fingerprint: "))}<code>${h(fpShort(parsed.fp))}</code></span>`;
        } else if (parsed.kind === "url") {
          preview.className = "sync-parse-preview info";
          preview.innerHTML = `<strong>${h(t("已识别为中继地址（手动模式）", "Recognized as relay URL (manual mode)"))}</strong><span>${h(t("原终端批准后，本机将展示授权端指纹供你核对确认。", "After approval, you will verify the authorizing terminal's fingerprint."))}</span>`;
        } else {
          preview.className = "sync-parse-preview bad";
          preview.innerHTML = `<strong>${h(t("格式无法识别", "Unrecognized format"))}</strong><span>${h(t("请完整粘贴以 po1: 开头的接入码，或填写 https:// 开头的协议中继地址。", "Paste a complete po1: pairing code or an https:// relay URL."))}</span>`;
        }
      };
      sourceField.addEventListener("input", updatePreview);

      const labelField = formField(
        form,
        t("本机终端名称", "This terminal name"),
        "label",
        "text",
        defaultLabel,
        true,
      );
      labelField.placeholder = t("例如：MacBook Pro / 公司台式机", "e.g., MacBook Pro / Work PC");

      const feedback = document.createElement("p");
      feedback.className = "connection-error";
      feedback.setAttribute("role", "alert");
      form.append(feedback);

      const actions = document.createElement("div");
      actions.className = "sync-wizard-actions";
      const submitBtn = document.createElement("button");
      submitBtn.type = "submit";
      submitBtn.className = "primary";
      submitBtn.textContent = t("发起接入申请", "Send access request");
      actions.append(submitBtn);
      if (onCancel) actions.append(button(t("取消", "Cancel"), onCancel));
      form.append(actions);

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        feedback.textContent = "";
        const raw = sourceField.value.trim();
        const parsed = parseInvitePreview(raw);
        if (parsed.kind !== "invite" && parsed.kind !== "url") {
          feedback.textContent = t(
            "请输入有效的接入码（po1:...）或 HTTPS 中继地址。",
            "Enter a valid pairing code (po1:...) or HTTPS relay URL.",
          );
          return;
        }
        submitBtn.disabled = true;
        try {
          const payload =
            parsed.kind === "invite"
              ? { invite: raw, label: labelField.value.trim() }
              : { url: parsed.url, label: labelField.value.trim() };
          const pair = await invoke("pair_start", payload);
          if (!alive() || !wizard.isConnected) return;
          showStep2(pair);
        } catch (err) {
          if (alive() && wizard.isConnected)
            feedback.textContent = `${t("操作失败：", "Operation failed: ")}${String(err?.message || err)}`;
        } finally {
          if (submitBtn.isConnected) submitBtn.disabled = false;
        }
      });

      body.append(form);
    };

    const showStep2 = (pair) => {
      stopPolling();
      setStep(1);
      body.replaceChildren();

      const waitBar = document.createElement("div");
      waitBar.className = "sync-wait-bar";
      waitBar.innerHTML = `<span class="sync-pulse" aria-hidden="true"></span><div><strong>${h(t("等待原终端核验批准…", "Waiting for approval on the authorizing terminal…"))}</strong><p class="muted">${h(relayHost(pair.url))} · <span data-countdown>${h(remainingText(pair.expires_at))}</span></p></div>`;
      body.append(waitBar);

      const hint = document.createElement("p");
      hint.className = "muted";
      hint.textContent = t(
        "请在已同步的原终端打开「终端与同步」，核对以下指纹并点击批准；原终端批准后，本机将自动进入下一步。",
        "On your synced terminal, open Terminals & sync, verify the fingerprint below and approve. This terminal will advance automatically.",
      );
      body.append(hint);

      body.append(
        renderFpGrid(pair.fingerprint, {
          copyLabel: t("复制本机指纹", "Copy this fingerprint"),
        }),
      );

      if (pair.fp_pinned) {
        const pinned = document.createElement("p");
        pinned.className = "sync-banner ok";
        pinned.textContent = t(
          `✓ 已通过接入码锁定原终端指纹（${fpShort(pair.expected_approver_fp)}），稍后将自动完成反向核验。`,
          `✓ Authorizing fingerprint pinned via pairing code (${fpShort(pair.expected_approver_fp)}) and will be verified automatically.`,
        );
        body.append(pinned);
      }

      const feedback = document.createElement("p");
      feedback.className = "connection-error";
      feedback.setAttribute("role", "alert");
      body.append(feedback);

      let polling = false;
      const pollOnce = async (manual = false) => {
        if (polling || !alive() || !wizard.isConnected) return;
        polling = true;
        const countdown = waitBar.querySelector("[data-countdown]");
        if (countdown) countdown.textContent = remainingText(pair.expires_at);
        try {
          const res = await invoke("pair_poll", {});
          if (!alive() || !wizard.isConnected) return;
          if (res.status === "approved") {
            stopPolling();
            showStep3(pair, res);
          } else if (res.status === "rejected") {
            stopPolling();
            showStep1(
              t(
                "原终端已拒绝此次接入申请。确认无误后可重新发起。",
                "The authorizing terminal rejected this request. You can submit a new one.",
              ),
            );
          } else if (
            res.status === "expired" ||
            res.status === "cancelled" ||
            res.status === "not_found" ||
            res.status === "none"
          ) {
            stopPolling();
            showStep1(
              t(
                "接入申请已过期或被撤回，请重新发起接入申请。",
                "The access request expired or was withdrawn. Please start a new request.",
              ),
            );
          } else if (manual) {
            ctx.toast(t("原终端尚未批准，将继续自动等待…", "Still waiting for approval…"));
          }
        } catch (err) {
          if (!alive() || !wizard.isConnected) return;
          const msg = String(err?.message || err);
          feedback.textContent = `${t("状态检查失败：", "Status check failed: ")}${msg}`;
          if (msg.includes("FINGERPRINT_MISMATCH")) stopPolling();
        } finally {
          polling = false;
        }
      };

      const actions = document.createElement("div");
      actions.className = "sync-wizard-actions";
      actions.append(
        button(t("立即检查状态", "Check now"), () => pollOnce(true)),
        button(
          t("撤回申请", "Withdraw request"),
          async () => {
            stopPolling();
            const res = await invoke("pair_cancel", {});
            if (!alive() || !wizard.isConnected) return;
            if (res?.already_claimed) {
              ctx.toast(
                t(
                  "已在本地取消。如原终端已出现该设备，可在原终端吊销。",
                  "Cleared locally. If this device appeared on the authorizing terminal, revoke it there.",
                ),
              );
            }
            showStep1();
          },
          "danger",
        ),
      );
      body.append(actions);

      pollOnce(false);
      stopPoll = trackInterval(() => {
        if (!wizard.isConnected) {
          stopPolling();
          return;
        }
        pollOnce(false);
      }, 2500);
    };

    const showStep3 = (pair, approved) => {
      stopPolling();
      setStep(2);
      body.replaceChildren();

      const form = document.createElement("form");
      form.className = "connection-form";

      const banner = document.createElement("p");
      banner.className = "sync-banner ok";
      banner.textContent = approved.fp_pinned
        ? t(
            `✓ 原终端已批准，且 256 位授权端指纹（${fpShort(approved.approver_fingerprint)}）已自动校验一致！`,
            `✓ Approved, and the 256-bit authorizing fingerprint (${fpShort(approved.approver_fingerprint)}) matched automatically.`,
          )
        : t(
            "✓ 原终端已批准接入申请。请核对下方授权端指纹并设置本机解锁密码。",
            "✓ Approved. Verify the authorizing terminal fingerprint below and set your local password.",
          );
      form.append(banner);

      let manualVerifier = null;
      const submitBtn = document.createElement("button");
      submitBtn.type = "submit";
      submitBtn.className = "primary";
      submitBtn.textContent = t("完成接入并同步", "Complete join & sync");

      if (!approved.fp_pinned) {
        const fpTitle = document.createElement("p");
        fpTitle.className = "sync-subhead";
        fpTitle.textContent = t(
          "核对原终端公钥指纹（防中间人攻击）",
          "Verify authorizing terminal fingerprint",
        );
        form.append(fpTitle);
        form.append(
          renderFpGrid(approved.approver_fingerprint, {
            copyLabel: t("复制", "Copy"),
            compact: true,
          }),
        );
        submitBtn.disabled = true;
        manualVerifier = buildFpVerifier(approved.approver_fingerprint, {
          pasteLabel: t(
            "粘贴原终端指纹自动校验（可选）",
            "Paste authorizing fingerprint to auto-verify (optional)",
          ),
          pastePlaceholder: t(
            "粘贴原终端「连接设置」中的本机指纹",
            "Paste the authorizing terminal's fingerprint",
          ),
          checkLabel: t(
            "我已与原终端屏幕核对上方授权端指纹完全一致",
            "I have visually verified this fingerprint matches the authorizing terminal",
          ),
          onChange: (state) => {
            submitBtn.disabled = !state.verified;
          },
        });
        form.append(manualVerifier.el);
      }

      const password = formField(
        form,
        t("为本机设置协议库主密码", "Set local master password"),
        "password",
        "password",
      );
      const confirm = formField(
        form,
        t("再次输入本机主密码", "Confirm local master password"),
        "confirm",
        "password",
      );

      let reconcile = null;
      if (canReconcile) {
        const choice = document.createElement("label");
        choice.className = "connection-check sync-reconcile-box";
        reconcile = document.createElement("input");
        reconcile.type = "checkbox";
        reconcile.name = "reconcile_existing";
        reconcile.checked = Boolean(defaultReconcile);
        const desc = document.createElement("span");
        desc.innerHTML = `<strong>${h(t("继续使用当前协议库并核对中继差异（保留本地数据与密码）", "Keep this vault and reconcile with the relay"))}</strong><br><span class="muted">${h(t("适用于重新配对当前终端或已恢复的备份库。仅在同一协议库且密钥一致时允许，差异进入冲突处理区；取消勾选则新建独立协议库。", "For re-pairing this terminal or a restored backup of the same vault. Keeps local items and password; uncheck to join as a separate vault."))}</span>`;
        choice.append(reconcile, desc);
        form.append(choice);
        const applyReconcile = () => {
          for (const input of [password, confirm]) {
            input.disabled = reconcile.checked;
            input.required = !reconcile.checked;
            input.closest("label").hidden = reconcile.checked;
            if (reconcile.checked) input.value = "";
          }
        };
        reconcile.addEventListener("change", applyReconcile);
        applyReconcile();
      }

      const feedback = document.createElement("p");
      feedback.className = "connection-error";
      feedback.setAttribute("role", "alert");
      form.append(feedback);

      const actions = document.createElement("div");
      actions.className = "sync-wizard-actions";
      actions.append(
        submitBtn,
        button(t("放弃接入", "Abandon"), async () => {
          const res = await invoke("pair_cancel", {});
          if (!alive() || !wizard.isConnected) return;
          if (res?.already_claimed) {
            ctx.toast(
              t(
                "已在本地取消。如原终端列表中已出现该设备，可随时在原终端吊销。",
                "Cleared locally. Revoke this device on the authorizing terminal if it already appears there.",
              ),
            );
          }
          showStep1();
        }),
      );
      form.append(actions);

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        feedback.textContent = "";
        if (manualVerifier && !manualVerifier.state.verified) {
          feedback.textContent = t(
            "请先核对原终端公钥指纹。",
            "Verify the authorizing terminal fingerprint first.",
          );
          return;
        }
        submitBtn.disabled = true;
        const args = reconcile?.checked
          ? {
              reconcile_existing: true,
              ...(manualVerifier ? { fingerprint: manualVerifier.state.fingerprint } : {}),
            }
          : {
              password: password.value,
              confirm: confirm.value,
              ...(manualVerifier ? { fingerprint: manualVerifier.state.fingerprint } : {}),
            };
        password.value = "";
        confirm.value = "";
        try {
          const result = await invoke("pair_claim", args);
          if (!alive() || !wizard.isConnected) return;
          if (result.status === "joined") {
            ctx.toast(t("已成功接入协议库并完成同步", "Joined vault and synced"));
            if (onDone) await onDone();
            else await ctx.refresh();
          } else {
            feedback.textContent = statusText(result.status);
          }
        } catch (err) {
          if (alive() && wizard.isConnected)
            feedback.textContent = `${t("操作失败：", "Operation failed: ")}${String(err?.message || err)}`;
        } finally {
          if (!args.reconcile_existing) {
            args.password = "";
            args.confirm = "";
          }
          if (submitBtn.isConnected)
            submitBtn.disabled = Boolean(manualVerifier && !manualVerifier.state.verified);
        }
      });

      body.append(form);
    };

    const existing = await invoke("pair_status", {});
    if (!alive() || !wizard.isConnected) return { stop: stopPolling };
    if (existing) showStep2(existing);
    else showStep1();
    return { stop: stopPolling };
  }

  function openJoinModal(defaultLabel, canReconcile, { defaultReconcile = false } = {}) {
    modal(t("接入已有协议库", "Join an existing vault"), ({ form, actions, close, dialog, body }) => {
      // 向导自带表单与操作按钮，隐藏通用弹窗外层空表单并托管清理。
      form.hidden = true;
      actions.hidden = true;
      const host = document.createElement("div");
      body.insertBefore(host, form);
      let wizardCtl = null;
      let joined = false;
      dialog.addEventListener(
        "close",
        () => {
          wizardCtl?.stop?.();
          if (!joined && alive() && page === "sync") run(rerender);
        },
        { once: true },
      );
      run(async () => {
        wizardCtl = await renderJoinWizard(host, {
          defaultLabel,
          canReconcile,
          defaultReconcile,
          onDone: async () => {
            joined = true;
            close();
            await ctx.refresh();
          },
          onCancel: close,
        });
      });
    });
  }

  function openBindModal(defaultLabel) {
    modal(t("绑定空白协议中继", "Bind an empty protocol relay"), ({ form, submit, dialog }) => {
      message(
        form,
        t(
          "适用于首次部署个人中继的第一台设备。绑定后本机条目将自动加密上传；若中继已有协议库，请改用「接入已有同步组」。",
          "For your first device on a newly deployed relay. Local items will upload encrypted; use Join an existing group if the relay already holds a vault.",
        ),
      ).className = "muted";

      const urlRow = document.createElement("div");
      urlRow.className = "sync-inline-field";
      const url = formField(
        urlRow,
        t("协议中继 HTTPS 地址", "Protocol relay HTTPS URL"),
        "url",
        "url",
        "",
      );
      url.placeholder = "https://relay.example.com";
      const probeStatus = document.createElement("p");
      probeStatus.className = "sync-inline-hint";
      probeStatus.setAttribute("role", "status");
      probeStatus.hidden = true;
      const probeBtn = button(t("测试连接", "Test"), async () => {
        const target = url.value.trim();
        if (!target) {
          probeStatus.hidden = false;
          probeStatus.className = "sync-inline-hint bad";
          probeStatus.textContent = t("请先输入中继 HTTPS 地址。", "Enter a relay HTTPS URL first.");
          return;
        }
        probeStatus.hidden = false;
        probeStatus.className = "sync-inline-hint muted";
        probeStatus.textContent = t("正在探测中继状态…", "Checking relay status…");
        try {
          const info = await invoke("relay_probe", { url: target });
          if (!alive() || !dialog.isConnected) return;
          if (info.bound) {
            probeStatus.className = "sync-inline-hint warn";
            probeStatus.textContent = t(
              "该中继已绑定协议库。请关闭此窗，改用原终端的接入码加入。",
              "This relay already holds a vault. Close this window and join with a pairing code instead.",
            );
          } else {
            probeStatus.className = "sync-inline-hint ok";
            probeStatus.textContent = t(
              "✓ 空白中继已就绪，可以继续填写初始化凭据完成绑定。",
              "✓ Empty relay is ready. Enter the bootstrap credential to bind.",
            );
          }
        } catch (err) {
          if (alive() && dialog.isConnected) {
            probeStatus.className = "sync-inline-hint bad";
            probeStatus.textContent = String(err?.message || err);
          }
        }
      });
      urlRow.append(probeBtn);
      form.append(urlRow, probeStatus);

      const bootWrap = document.createElement("div");
      bootWrap.className = "sync-inline-field";
      const bootstrap = formField(
        bootWrap,
        t("一次性初始化凭据", "One-time bootstrap credential"),
        "bootstrap",
        "password",
      );
      bootstrap.placeholder = t(
        "粘贴部署生成的凭据，或点击右侧导入文件",
        "Paste bootstrap secret or import from file",
      );

      const hiddenFile = document.createElement("input");
      hiddenFile.type = "file";
      hiddenFile.hidden = true;
      const importBtn = document.createElement("button");
      importBtn.type = "button";
      importBtn.textContent = t("从文件导入", "Load file");
      importBtn.addEventListener("click", () => hiddenFile.click());
      bootWrap.append(importBtn, hiddenFile);
      form.append(bootWrap);

      const fileStatus = document.createElement("p");
      fileStatus.className = "sync-inline-hint muted";
      fileStatus.setAttribute("role", "status");
      fileStatus.textContent = t(
        "凭据仅用于本次首次绑定，不上传文件名或路径（文件不超过 16 KiB）。",
        "Used once for initial binding; file name and path are never sent (max 16 KiB).",
      );
      form.append(fileStatus);

      const label = formField(
        form,
        t("本机终端名称", "This terminal name"),
        "label",
        "text",
        defaultLabel,
      );
      label.placeholder = t("例如：MacBook Pro", "e.g., MacBook Pro");

      const bindButton = submit(t("绑定并启动同步", "Bind & start sync"), async (close) => {
        const args = {
          url: url.value.trim(),
          bootstrap: bootstrap.value.trim(),
          label: label.value.trim(),
        };
        try {
          await invoke("sync_bind", args);
        } finally {
          args.bootstrap = "";
        }
        if (alive()) {
          close();
          ctx.toast(t("已绑定中继并完成首次同步", "Relay bound and initial sync complete"));
          await rerender();
        }
      });

      hiddenFile.addEventListener("change", async () => {
        const selected = hiddenFile.files[0];
        if (!selected) return;
        if (selected.size > 16 * 1024) {
          hiddenFile.value = "";
          fileStatus.className = "sync-inline-hint bad";
          fileStatus.textContent = t(
            "凭据文件超过 16 KiB，请选择正确的文本凭据文件。",
            "File exceeds 16 KiB. Choose a small text credential file.",
          );
          return;
        }
        importBtn.disabled = true;
        bindButton.disabled = true;
        try {
          const credential = (await selected.text()).replace(/[\r\n]+$/, "");
          if (!alive() || !dialog.isConnected) return;
          if (!credential) {
            fileStatus.className = "sync-inline-hint bad";
            fileStatus.textContent = t("凭据文件为空，请重新选择。", "The credential file is empty.");
            return;
          }
          bootstrap.value = credential;
          fileStatus.className = "sync-inline-hint ok";
          fileStatus.textContent = t(
            "✓ 已从文件载入初始化凭据，可直接点击「绑定并启动同步」。",
            "✓ Bootstrap credential loaded. You can now bind and start syncing.",
          );
        } catch {
          if (alive() && dialog.isConnected) {
            fileStatus.className = "sync-inline-hint bad";
            fileStatus.textContent = t(
              "无法读取凭据文件，请重试或手工粘贴。",
              "Cannot read file. Retry or paste manually.",
            );
          }
        } finally {
          hiddenFile.value = "";
          if (alive() && dialog.isConnected) {
            importBtn.disabled = false;
            bindButton.disabled = false;
          }
        }
      });
    });
  }

  function openAddTerminalModal(sync, onChanged) {
    modal(t("添加新终端", "Add a new terminal"), ({ form, actions, dialog, body: modalBody }) => {
      form.hidden = true;
      const body = document.createElement("div");
      body.className = "sync-add-modal";
      modalBody.insertBefore(body, form);

      // 步骤 1：扫码配对或复制接入码
      const step1 = document.createElement("section");
      step1.className = "sync-add-step";
      step1.innerHTML = `<div class="sync-add-step-head"><span class="sync-step-num">1</span><div><h3>${h(t("扫码配对或复制接入码", "Scan QR code or copy pairing code"))}</h3><p class="muted">${h(t("在 iOS 或 Android 端「同步 → 配对设备」直接扫描下方二维码，或在桌面新终端「接入已有协议库」粘贴接入码。它仅含中继地址和本机公钥指纹，不含任何密钥或密码。", "Scan the QR code on iOS or Android (Sync → Pair Device) or paste this code in Join an existing vault on desktop. It contains only the relay URL and public key fingerprint — no secrets."))}</p></div></div>`;

      if (sync.invite) {
        const panel = document.createElement("div");
        panel.className = "sync-invite-panel";

        const qrCard = document.createElement("div");
        qrCard.className = "sync-qr-card";
        const qrFrame = document.createElement("div");
        qrFrame.className = "sync-qr-frame";
        qrFrame.innerHTML = renderQrSvg(sync.invite, { size: 156 });
        const qrCap = document.createElement("span");
        qrCap.className = "sync-qr-caption";
        qrCap.textContent = t("手机扫码配对", "Scan with iOS or Android");
        qrCard.append(qrFrame, qrCap);

        const side = document.createElement("div");
        side.className = "sync-invite-side";
        const inviteRow = document.createElement("div");
        inviteRow.className = "sync-invite-box";
        const code = document.createElement("code");
        code.textContent = sync.invite;
        const copyBtn = makeCopyButton(
          t("复制接入码", "Copy pairing code"),
          sync.invite,
          t("已复制接入码，请粘贴到新终端", "Pairing code copied — paste it on the new terminal"),
        );
        copyBtn.classList.add("primary");
        inviteRow.append(code, copyBtn);

        const sideHint = document.createElement("p");
        sideHint.className = "muted sync-invite-hint";
        sideHint.textContent = t(
          "接入码（po1:）与左侧二维码内容完全一致，桌面端可直接复制粘贴。",
          "The po1: code matches the QR code on the left for desktop copy-paste.",
        );
        side.append(inviteRow, sideHint);

        panel.append(qrCard, side);
        step1.append(panel);
      } else {
        message(
          step1,
          t("本机指纹尚未就绪，请关闭后点击一次「立即同步」再重试。", "Terminal fingerprint is not ready yet. Run Sync now and try again."),
        ).className = "connection-error";
      }

      const manualDetails = document.createElement("details");
      manualDetails.className = "sync-manual-details";
      manualDetails.innerHTML = `<summary>${h(t("查看中继地址与本机完整指纹（手动配对）", "Show relay URL & full fingerprint (manual pairing)"))}</summary>`;
      const manualContent = document.createElement("div");
      manualContent.className = "sync-manual-content";
      const urlLine = document.createElement("div");
      urlLine.className = "sync-kv-row";
      urlLine.innerHTML = `<span class="muted">${h(t("中继地址", "Relay URL"))}</span><code>${h(sync.url || "")}</code>`;
      urlLine.append(
        makeCopyButton(t("复制地址", "Copy URL"), sync.url || "", t("已复制中继地址", "Relay URL copied")),
      );
      manualContent.append(urlLine);
      if (sync.device_fp) manualContent.append(renderFpGrid(sync.device_fp, { compact: true }));
      manualDetails.append(manualContent);
      step1.append(manualDetails);

      // 步骤 2：实时自动监听新终端接入申请
      const step2 = document.createElement("section");
      step2.className = "sync-add-step";
      const step2Head = document.createElement("div");
      step2Head.className = "sync-add-step-head";
      step2Head.innerHTML = `<span class="sync-step-num">2</span><div><h3>${h(t("核验并批准新终端", "Verify & approve the new terminal"))}</h3><p class="muted">${h(t("新终端提交申请后将自动出现在下方，无需手动刷新。", "Incoming requests appear below automatically — no manual refresh needed."))}</p></div>`;
      step2.append(step2Head);

      const statusBar = document.createElement("div");
      statusBar.className = "sync-listen-bar";
      statusBar.innerHTML = `<span class="sync-pulse" aria-hidden="true"></span><span>${h(t("正在监听新终端接入申请…", "Listening for incoming requests…"))}</span>`;
      const refreshNowBtn = button(t("立即检查", "Check now"), () => pollRequests(true));
      statusBar.append(refreshNowBtn);
      step2.append(statusBar);

      const approvedNotice = document.createElement("p");
      approvedNotice.className = "sync-banner ok";
      approvedNotice.hidden = true;
      step2.append(approvedNotice);

      const listHost = document.createElement("div");
      listHost.className = "sync-modal-requests";
      step2.append(listHost);

      body.append(step1, step2);

      let lastSignature = "";
      let fetching = false;
      const pollRequests = async (force = false) => {
        if (fetching || !alive() || !dialog.isConnected) return;
        // 避免在用户正在输入框中粘贴或勾选指纹时重绘列表丢失输入。
        const activeInside = listHost.contains(document.activeElement);
        if (!force && activeInside) return;
        fetching = true;
        try {
          const list = await invoke("pair_requests", {});
          if (!alive() || !dialog.isConnected) return;
          const sig = list.map((r) => `${r.id}:${r.expires_at}`).join("|");
          if (sig === lastSignature && !force) {
            for (const req of list) {
              const card = listHost.querySelector(`[data-request-id="${CSS.escape(req.id)}"] [data-countdown]`);
              if (card) card.textContent = remainingText(req.expires_at);
            }
            return;
          }
          lastSignature = sig;
          listHost.replaceChildren();
          if (!list.length) {
            const empty = document.createElement("p");
            empty.className = "muted sync-empty-inline";
            empty.textContent = t(
              "暂未收到申请。请在新终端粘贴上方接入码并点击「发起接入申请」。",
              "No requests yet. Paste the code on the new terminal and send the request.",
            );
            listHost.append(empty);
            return;
          }
          for (const req of list) {
            listHost.append(
              renderRequestCard(req, {
                compact: true,
                onDecided: async (decision, item) => {
                  lastSignature = "";
                  if (decision === "approved") {
                    approvedNotice.hidden = false;
                    approvedNotice.textContent = t(
                      `✓ 已批准「${item.label}」接入！请在新终端设置解锁密码，完成后将自动同步。`,
                      `✓ Approved “${item.label}”! Set a local password on the new terminal to finish syncing.`,
                    );
                  }
                  await pollRequests(true);
                  await onChanged?.();
                },
              }),
            );
          }
        } catch (err) {
          if (force && alive() && dialog.isConnected) error(err);
        } finally {
          fetching = false;
        }
      };

      pollRequests(true);
      const stopModalPoll = trackInterval(() => {
        if (!dialog.isConnected) {
          stopModalPoll();
          return;
        }
        pollRequests(false);
      }, 2500);
      dialog.addEventListener("close", stopModalPoll, { once: true });

      actions.querySelector("button").textContent = t("完成", "Done");
    });
  }

  if (page === "join") {
    const sync = await invoke("sync_status", {});
    if (!alive()) return;
    const card = section(
      t("通过接入码快速加入", "Quick join with pairing code"),
    );
    card.classList.add("sync-join-card");
    const host = document.createElement("div");
    card.append(host);
    await renderJoinWizard(host, {
      defaultLabel: sync.default_label || "",
      canReconcile: Boolean(ctx.status.unlocked && !sync.bound),
      onDone: async () => {
        await ctx.refresh();
      },
    });
    return;
  }

  if (page === "sync") {
    let sync = await invoke("sync_status", {});
    if (!alive()) return;
    const reviewNotice = document.createElement("div");
    el.append(reviewNotice);
    const refreshNotice = mountSyncReviewNotice(reviewNotice, {
      t, esc: h, invoke, alive, run, scheduleAt,
    });
    void run(refreshNotice);

    if (!sync.bound) {
      const overview = section("ProtoOrigin Sync");
      overview.classList.add("mcp-overview", "sync-overview");
      overview.innerHTML = `<div class="mcp-service"><img src="icons/sync.png" alt="" class="mcp-service-icon"><div><h2>${h(t("多终端端到端同步", "End-to-end terminal sync"))}</h2><p class="muted">${h(t("通过个人中继同步密文，中继无法解密你的条目与主密码", "Sync encrypted records through your personal relay; the relay never sees plaintext"))}</p></div><span class="mcp-status inactive">${h(t("仅本机存储", "Local only"))}</span></div>`;

      const pendingPair = await invoke("pair_status", {});
      if (!alive()) return;
      if (pendingPair) {
        const activeJoin = section(
          t("进行中的终端接入申请", "Active terminal access request"),
        );
        activeJoin.classList.add("sync-panel");
        const host = document.createElement("div");
        activeJoin.append(host);
        await renderJoinWizard(host, {
          defaultLabel: sync.default_label || "",
          canReconcile: Boolean(ctx.status.unlocked),
          onDone: async () => {
            await ctx.refresh();
          },
        });
      }

      const grid = document.createElement("div");
      grid.className = "sync-entry-grid";

      const joinCard = document.createElement("section");
      joinCard.className = "connection-card sync-entry-card sync-entry-primary";
      joinCard.innerHTML = `<span class="sync-entry-tag">${h(t("已有其他同步设备", "Already syncing elsewhere"))}</span><h2>${h(t("接入已有同步组", "Join an existing sync group"))}</h2><p class="muted">${h(t("粘贴原终端生成的接入码，核对一次指纹即可同步现有协议库；也支持已恢复备份库核对差异。", "Paste the pairing code from your synced terminal and verify once to join. Restored backups can also reconcile differences."))}</p>`;
      joinCard.append(
        button(
          t("粘贴接入码加入", "Join with pairing code"),
          () => openJoinModal(sync.default_label || "", Boolean(ctx.status.unlocked)),
          "primary",
        ),
      );

      const bindCard = document.createElement("section");
      bindCard.className = "connection-card sync-entry-card";
      bindCard.innerHTML = `<span class="sync-entry-tag">${h(t("首台设备 / 新建中继", "First device / New relay"))}</span><h2>${h(t("绑定新的空白中继", "Bind a new empty relay"))}</h2><p class="muted">${h(t("刚部署好个人协议中继？使用一次性初始化凭据将当前协议库设为中继主库并开启自动同步。", "Just deployed your personal relay? Use the one-time bootstrap credential to bind this vault and enable automatic sync."))}</p>`;
      bindCard.append(
        button(t("绑定空白中继", "Bind empty relay"), () =>
          openBindModal(sync.default_label || ""),
        ),
      );

      grid.append(joinCard, bindCard);
      el.append(grid);
      if (opts.openJoin && alive()) {
        openJoinModal(sync.default_label || "", Boolean(ctx.status.unlocked), {
          defaultReconcile: Boolean(opts.openJoin.defaultReconcile),
        });
      }
      return;
    }

    // 本地冲突读取不依赖网络；远端列表单独容错，避免吊销或断网阻塞整页管理与解绑。
    const [conflicts, devicesRes, requestsRes] = await Promise.all([
      invoke("conflicts", {}),
      invoke("devices", {}).then(
        (value) => ({ ok: true, value }),
        (err) => ({ ok: false, err }),
      ),
      invoke("pair_requests", {}).then(
        (value) => ({ ok: true, value }),
        (err) => ({ ok: false, err }),
      ),
    ]);
    if (!alive()) return;
    const devices = devicesRes.ok ? devicesRes.value : [];
    const initialRequests = requestsRes.ok ? requestsRes.value : [];
    const remoteErr = !devicesRes.ok
      ? devicesRes.err
      : !requestsRes.ok
        ? requestsRes.err
        : null;
    const rawErrorText = String(remoteErr?.message || remoteErr || sync.message || "");
    const errorCode = rawErrorText.match(/\b[A-Z]+(?:_[A-Z]+)+\b/)?.[0] || "";
    const isAuthBlocked = errorCode === "DEVICE_REVOKED" || errorCode === "AUTH_INVALID";
    const remoteFailed = Boolean(remoteErr);

    // 老版本已绑定的库可能首次在 devices 调用时才补齐 device_fp，这里补读一次确保接入码可用。
    if (!sync.invite && !remoteFailed) {
      sync = await invoke("sync_status", {});
      if (!alive()) return;
    }

    const activeDevices = devices.filter((d) => !d.revoked);
    const revokedDevices = devices.filter((d) => d.revoked);
    const deviceNames = new Map(devices.map((d) => [d.id, d.label]));

    const confirmUnbind = (rejoinAfter = false) =>
      modal(
        rejoinAfter
          ? t("断开旧绑定并重新配对", "Unbind & pair again")
          : t("确认断开中继绑定", "Confirm relay unbinding"),
        ({ form, submit }) => {
          message(
            form,
            rejoinAfter
              ? t(
                  `当前终端还有 ${sync.pending} 项未上传操作。断开旧绑定会清理已失效的同步身份并保留本机所有条目与主密码，随后立即打开接入向导，用原终端的新接入码重新关联并核对差异。`,
                  `There are ${sync.pending} pending operations. Unbinding clears the invalidated sync identity while preserving all local items and your master password, then opens the join wizard to re-pair and reconcile.`,
                )
              : t(
                  `当前还有 ${sync.pending} 项操作待同步。断开绑定将停止同步，并完整保留当前终端本地协议库内容。`,
                  `There are ${sync.pending} pending operations. Unbinding stops sync and preserves local contents on this terminal.`,
                ),
          );
          submit(
            rejoinAfter
              ? t("断开并开始重新配对", "Unbind & start pairing")
              : t("确认断开", "Unbind"),
            async (close) => {
              await invoke("sync_unbind", { confirm: true });
              if (!alive()) return;
              close();
              await rerender(
                rejoinAfter ? { openJoin: { defaultReconcile: true } } : {},
              );
            },
          );
        },
      );

    const hasError = Boolean(remoteErr || sync.message);
    const hasConflicts = conflicts.length > 0;
    const hasPending = sync.pending > 0;
    const statusClass = hasError ? "error" : hasConflicts || hasPending ? "warn" : "active";
    const statusLabel =
      errorCode === "DEVICE_REVOKED"
        ? t("终端已吊销", "Terminal revoked")
        : errorCode === "AUTH_INVALID"
          ? t("认证已失效", "Auth invalid")
          : hasError
            ? t("同步异常", "Sync error")
            : hasConflicts
              ? t(`${conflicts.length} 项冲突待处理`, `${conflicts.length} conflict(s)`)
              : hasPending
                ? t(`${sync.pending} 项待同步`, `${sync.pending} pending`)
                : t("同步正常", "Synced");

    const overview = section("ProtoOrigin Sync");
    overview.classList.add("mcp-overview", "sync-overview");
    overview.innerHTML = `<div class="mcp-service"><img src="icons/sync.png" alt="" class="mcp-service-icon"><div><h2>${h(t("协议同步", "Protocol sync"))}</h2><p class="muted">${h(isAuthBlocked ? t("原关联已失效：", "Previous relay link invalidated: ") : t("已连接至 ", "Connected to "))}<code>${h(relayHost(sync.url))}</code></p></div><span class="mcp-status ${statusClass}">${h(statusLabel)}</span></div><dl class="mcp-metrics"><div><dt>${h(t("已授权终端", "Authorized terminals"))}</dt><dd>${remoteFailed ? `—<span> ${h(t("暂不可用", "Unavailable"))}</span>` : `${activeDevices.length}<span id="sync-pending-req-metric">${initialRequests.length ? ` · +${initialRequests.length} ${h(t("待核验", "pending"))}` : ""}</span>`}</dd></div><div><dt>${h(t("变更与冲突", "Queue & conflicts"))}</dt><dd>${hasConflicts ? `${conflicts.length}<span> ${h(t("项冲突", "conflicts"))}</span>` : hasPending ? `${sync.pending}<span> ${h(t("项待同步", "pending"))}</span>` : h(t("已最新", "Up to date"))}</dd></div><div><dt>${h(t("最近同步", "Last sync"))}</dt><dd title="${h(date(sync.last_success))}">${h(relativeTime(sync.last_success))}</dd></div></dl>`;

    if (hasError) {
      const alertBox = document.createElement("div");
      alertBox.className = "sync-alert";
      alertBox.setAttribute("role", "alert");
      const text = document.createElement("p");
      text.textContent = explainError(remoteErr || sync.message);
      const alertActions = document.createElement("div");
      alertActions.className = "sync-alert-actions";
      if (isAuthBlocked) {
        alertActions.append(
          button(t("解绑并重新配对", "Unbind & pair again"), () => confirmUnbind(true), "primary"),
          button(t("仅断开绑定", "Unbind only"), () => confirmUnbind(false), "danger"),
        );
      } else {
        alertActions.append(
          button(t("立即重试", "Retry now"), async () => {
            await invoke("sync_now", {});
            await rerender();
          }),
        );
      }
      alertBox.append(text, alertActions);
      overview.append(alertBox);
    }

    const toolbar = document.createElement("div");
    toolbar.className = "mcp-toolbar sync-toolbar";
    const nav = document.createElement("nav");
    nav.className = "mcp-tabs";
    nav.setAttribute("aria-label", t("同步管理页面", "Sync sections"));

    const rightTools = document.createElement("div");
    rightTools.className = "sync-toolbar-actions";
    if (isAuthBlocked) {
      rightTools.append(
        button(t("解绑并重新配对", "Unbind & pair again"), () => confirmUnbind(true), "primary"),
      );
    } else {
      const syncNowBtn = button(t("立即同步", "Sync now"), async () => {
        await invoke("sync_now", {});
        if (!alive()) return;
        ctx.toast(t("同步完成", "Sync complete"));
        await rerender();
      });
      const addTerminalBtn = button(
        t("+ 添加新终端", "+ Add terminal"),
        () => openAddTerminalModal(sync, rerender),
        "primary",
      );
      rightTools.append(syncNowBtn, addTerminalBtn);
    }
    toolbar.append(nav, rightTools);
    el.append(toolbar);

    const panels = [];
    const tabs = [];
    const defaultTabId = hasConflicts && !initialRequests.length && !isAuthBlocked ? "conflicts" : "terminals";
    const addPanel = (label, id, badge = 0, badgeTone = "info") => {
      const panel = section(label);
      panel.classList.add("mcp-panel", "sync-panel");
      panel.id = `sync-${id}`;
      const isDefault = id === defaultTabId;
      panel.hidden = !isDefault;
      const tab = document.createElement("button");
      tab.type = "button";
      tab.innerHTML = `<span>${h(label)}</span>${badge > 0 ? `<span class="sync-tab-badge ${badgeTone}" data-badge="${id}">${badge}</span>` : `<span class="sync-tab-badge ${badgeTone}" data-badge="${id}" hidden>0</span>`}`;
      tab.addEventListener("click", () => {
        for (const other of panels) other.hidden = other !== panel;
        for (const other of tabs) other.setAttribute("aria-pressed", String(other === tab));
      });
      tab.setAttribute("aria-controls", panel.id);
      tab.setAttribute("aria-pressed", String(isDefault));
      nav.append(tab);
      panels.push(panel);
      tabs.push(tab);
      return panel;
    };

    // 标签 1：终端管理（若当前终端已吊销或远端不可达，则呈现清晰恢复指引而非阻塞）
    const terminalsPanel = addPanel(
      t("终端管理", "Terminals"),
      "terminals",
      initialRequests.length,
      "warn",
    );

    if (isAuthBlocked) {
      const recovery = document.createElement("div");
      recovery.className = "mcp-empty sync-recovery-empty";
      recovery.innerHTML = `<span class="glyph" style="--glyph:url('icons/sync.png')" aria-hidden="true"></span><h3>${h(errorCode === "DEVICE_REVOKED" ? t("此终端同步权限已被吊销", "This terminal has been revoked") : t("当前终端同步认证已失效", "Terminal authentication expired"))}</h3><p class="muted">${h(t("本机所有条目与主密码均完整保留。断开旧绑定后，可使用另一台已授权终端的接入码重新关联当前协议库并核对差异，或转为纯本机使用。", "All local items and your master password are intact. Unbind the old identity to re-pair this vault with a fresh pairing code from an authorized terminal, or stay local-only."))}</p>`;
      const recActions = document.createElement("div");
      recActions.className = "sync-recovery-actions";
      recActions.append(
        button(t("解绑并重新配对", "Unbind & pair again"), () => confirmUnbind(true), "primary"),
        button(t("仅断开绑定，转为本机存储", "Unbind & keep local only"), () => confirmUnbind(false)),
      );
      recovery.append(recActions);
      terminalsPanel.append(recovery);
    } else if (remoteFailed) {
      const offline = document.createElement("div");
      offline.className = "mcp-empty sync-recovery-empty";
      offline.innerHTML = `<span class="glyph" style="--glyph:url('icons/sync.png')" aria-hidden="true"></span><h3>${h(t("暂时无法读取远端终端列表", "Cannot reach the protocol relay"))}</h3><p class="muted">${h(explainError(remoteErr))}</p>`;
      const offActions = document.createElement("div");
      offActions.className = "sync-recovery-actions";
      offActions.append(
        button(t("重新连接", "Retry connection"), () => rerender(), "primary"),
        button(t("断开中继绑定", "Unbind relay"), () => confirmUnbind(false), "danger"),
      );
      offline.append(offActions);
      terminalsPanel.append(offline);
    } else {
      const pendingContainer = document.createElement("div");
      pendingContainer.className = "sync-pending-host";
      terminalsPanel.append(pendingContainer);

      let lastReqSig = "";
      const renderPendingList = (list) => {
        const badge = nav.querySelector('[data-badge="terminals"]');
        if (badge) {
          badge.textContent = String(list.length);
          badge.hidden = list.length === 0;
        }
        const metric = overview.querySelector("#sync-pending-req-metric");
        if (metric) {
          metric.textContent = list.length ? ` · +${list.length} ${t("待核验", "pending")}` : "";
        }
        const sig = list.map((r) => `${r.id}:${r.expires_at}`).join("|");
        if (sig === lastReqSig && pendingContainer.childElementCount > 0) {
          for (const req of list) {
            const cd = pendingContainer.querySelector(
              `[data-request-id="${CSS.escape(req.id)}"] [data-countdown]`,
            );
            if (cd) cd.textContent = remainingText(req.expires_at);
          }
          return;
        }
        lastReqSig = sig;
        pendingContainer.replaceChildren();
        if (!list.length) {
          pendingContainer.hidden = true;
          return;
        }
        pendingContainer.hidden = false;
        const head = document.createElement("div");
        head.className = "sync-section-subhead";
        head.innerHTML = `<h3>${h(t(`待核验的接入申请（${list.length}）`, `Pending access requests (${list.length})`))}</h3>`;
        head.append(
          button(t("刷新", "Refresh"), async () => {
            const fresh = await invoke("pair_requests", {});
            if (alive()) {
              lastReqSig = "";
              renderPendingList(fresh);
            }
          }),
        );
        pendingContainer.append(head);
        for (const req of list) {
          pendingContainer.append(
            renderRequestCard(req, {
              onDecided: async () => {
                await rerender();
              },
            }),
          );
        }
      };
      renderPendingList(initialRequests);

      // 停留在同步页时轻量轮询新终端申请；打开弹窗或正在输入指纹时自动跳过避免打断输入。
      let bgPolling = false;
      trackInterval(async () => {
        if (bgPolling || !alive() || el.querySelector("dialog[open]")) return;
        if (pendingContainer.contains(document.activeElement)) return;
        bgPolling = true;
        try {
          const fresh = await invoke("pair_requests", {});
          if (alive()) renderPendingList(fresh);
        } catch (err) {
          const code = String(err?.message || err).match(/\b[A-Z]+(?:_[A-Z]+)+\b/)?.[0];
          if (alive() && (code === "DEVICE_REVOKED" || code === "AUTH_INVALID")) {
            await rerender();
          }
        } finally {
          bgPolling = false;
        }
      }, 4000);

      const listNote = message(
        terminalsPanel,
        t(
          "吊销终端会立即阻止该设备后续同步与授权，但无法删除其此前已下载的离线内容。",
          "Revoking stops future sync and approvals immediately, but cannot remove already downloaded offline copies.",
        ),
      );
      listNote.className = "muted";

      for (const device of activeDevices) {
        const isSelf = device.id === sync.device_id;
        const row = document.createElement("article");
        row.className = "sync-device-card";
        const top = document.createElement("div");
        top.className = "sync-device-head";
        top.innerHTML = `<div><h3>${h(device.label)}${isSelf ? ` <span class="sync-self-tag">${h(t("本机", "This device"))}</span>` : ""}</h3><p class="muted">${h(t("指纹摘要：", "Fingerprint: "))}<code>${h(fpShort(device.fingerprint))}</code></p></div><span class="mcp-status active">${h(t("同步中", "Active"))}</span>`;
        row.append(top);

        const foot = document.createElement("div");
        foot.className = "sync-device-footer";
        const details = document.createElement("details");
        details.className = "mcp-scope";
        const summary = document.createElement("summary");
        summary.textContent = t("查看完整指纹与设备编号", "View full fingerprint & ID");
        const detailBody = document.createElement("div");
        detailBody.className = "sync-device-detail";
        detailBody.append(renderFpGrid(device.fingerprint, { compact: true }));
        const idLine = document.createElement("p");
        idLine.className = "muted sync-device-id";
        idLine.innerHTML = `${h(t("设备编号：", "Device ID: "))}<code>${h(device.id)}</code>`;
        detailBody.append(idLine);
        details.append(summary, detailBody);
        foot.append(details);

        if (!isSelf) {
          foot.append(
            button(
              t("吊销权限", "Revoke"),
              () =>
                confirmAction(
                  t("吊销终端权限", "Revoke terminal access"),
                  `${device.label}\n${fpShort(device.fingerprint)}\n${t("吊销后该终端将无法继续同步或批准新的接入申请。", "This terminal will no longer sync or approve new terminals.")}`,
                  t("确认吊销", "Revoke"),
                  () => invoke("device_revoke", { id: device.id }),
                ),
              "danger",
            ),
          );
        } else {
          const selfHint = document.createElement("span");
          selfHint.className = "muted sync-self-hint";
          selfHint.textContent = t("如需解绑本机，请前往「连接设置」", "Unbind in Relay settings");
          foot.append(selfHint);
        }
        row.append(foot);
        terminalsPanel.append(row);
      }

      if (revokedDevices.length) {
        const revokedGroup = document.createElement("details");
        revokedGroup.className = "sync-revoked-group";
        revokedGroup.innerHTML = `<summary>${h(t(`查看已吊销终端（${revokedDevices.length}）`, `Revoked terminals (${revokedDevices.length})`))}</summary>`;
        for (const device of revokedDevices) {
          const row = document.createElement("article");
          row.className = "sync-device-card revoked";
          row.innerHTML = `<div class="sync-device-head"><div><h3>${h(device.label)}</h3><p class="muted"><code>${h(fpShort(device.fingerprint))}</code> · <code>${h(device.id.slice(0, 8))}</code></p></div><span class="mcp-status inactive">${h(t("已吊销", "Revoked"))}</span></div>`;
          revokedGroup.append(row);
        }
        terminalsPanel.append(revokedGroup);
      }
    }

    // 标签 2：冲突处理
    const conflictPanel = addPanel(
      t("冲突处理", "Conflicts"),
      "conflicts",
      conflicts.length,
      "error",
    );
    if (!conflicts.length) {
      const empty = document.createElement("div");
      empty.className = "mcp-empty";
      empty.innerHTML = `<span class="glyph" style="--glyph:url('icons/sync.png')" aria-hidden="true"></span><h3>${h(t("没有待处理的同步冲突", "No sync conflicts"))}</h3><p class="muted">${h(t("当前所有终端的条目变更均已一致；发生并发编辑时，双方版本会完整保留在此供你挑选。", "All records are in sync. If concurrent edits happen, both versions will appear here safely."))}</p>`;
      conflictPanel.append(empty);
    } else {
      message(
        conflictPanel,
        t(
          "两端版本均已完整保留，密文字段默认遮盖。你可以整条采用某一侧，或仅对有差异的字段点选合并。",
          "Both versions are preserved with secrets masked. Choose a full version or pick differing fields to merge.",
        ),
      ).className = "muted";
      for (const conflict of conflicts) {
        renderConflict(conflictPanel, conflict, deviceNames);
      }
    }

    // 标签 3：连接设置（低频信息与危险解绑隔离在此，防止日常误触）
    const settingsPanel = addPanel(t("连接设置", "Relay settings"), "settings");

    const infoCard = document.createElement("div");
    infoCard.className = "sync-setting-block";
    infoCard.innerHTML = `<h3>${h(t("协议中继地址", "Protocol relay URL"))}</h3>`;
    const urlLine = document.createElement("div");
    urlLine.className = "sync-kv-row";
    urlLine.innerHTML = `<code>${h(sync.url || "")}</code>`;
    urlLine.append(
      makeCopyButton(t("复制地址", "Copy URL"), sync.url || "", t("已复制中继地址", "Relay URL copied")),
    );
    infoCard.append(urlLine);
    settingsPanel.append(infoCard);

    if (sync.device_fp) {
      const fpCard = document.createElement("div");
      fpCard.className = "sync-setting-block";
      fpCard.innerHTML = `<h3>${h(t("本机公钥指纹", "This terminal's public key fingerprint"))}</h3><p class="muted">${h(t("用于手动配对或安全审计时跨设备核对身份。", "Use this to verify terminal identity during manual pairing or audit."))}</p>`;
      fpCard.append(renderFpGrid(sync.device_fp));
      settingsPanel.append(fpCard);
    }

    const advancedJoin = document.createElement("details");
    advancedJoin.className = "sync-manual-details";
    advancedJoin.innerHTML = `<summary>${h(t("高级：以独立协议库接入另一个同步组", "Advanced: join another sync group as a separate vault"))}</summary>`;
    const advBody = document.createElement("div");
    advBody.className = "sync-manual-content";
    message(
      advBody,
      t(
        "这会在本机创建一个新的独立协议库并接入目标同步组，不影响当前已绑定的协议库。",
        "Creates a separate local vault for another sync group without affecting your current bound vault.",
      ),
    ).className = "muted";
    advBody.append(
      button(t("接入其他协议库", "Join another vault"), () =>
        openJoinModal(sync.default_label || "", false),
      ),
    );
    advancedJoin.append(advBody);
    settingsPanel.append(advancedJoin);

    const dangerZone = document.createElement("div");
    dangerZone.className = "sync-danger-zone";
    dangerZone.innerHTML = `<div><h3>${h(t("断开中继绑定", "Unbind protocol relay"))}</h3><p class="muted">${h(t("停止当前协议库的自动同步并清除本机同步游标。本机已有条目和主密码会完整保留。", "Stops syncing for this vault and clears sync state. Local items and master password are preserved."))}</p></div>`;
    dangerZone.append(
      button(t("断开中继绑定", "Unbind relay"), () => confirmUnbind(false), "danger"),
    );
    settingsPanel.append(dangerZone);
    return;
  }

  function renderConflict(parent, conflict, deviceNames = new Map()) {
    const card = document.createElement("article");
    card.className = "sync-conflict-card";
    const sourceLabel = deviceNames.get(conflict.source) || conflict.source;
    const allFields =
      conflict.kind === "category"
        ? ["name", "deleted"]
        : [
            ...new Set([
              "name",
              "alias",
              "category",
              "notes",
              "expires",
              "trashed",
              ...(conflict.local?.fields || []).map((f) => f.id),
              ...(conflict.remote?.fields || []).map((f) => f.id),
            ]),
          ];
    const hasBoth = Boolean(conflict.local && conflict.remote);
    const diffSet = new Set(Array.isArray(conflict.diff) ? conflict.diff : []);
    const hasDiffFilter = hasBoth && diffSet.size > 0 && diffSet.size < allFields.length;

    const head = document.createElement("div");
    head.className = "sync-conflict-head";
    head.innerHTML = `<div><h3>${h(conflict.local?.name || conflict.remote?.name || conflict.id)}</h3><p class="muted">${h(t("远端来源：", "Remote source: "))}<strong>${h(sourceLabel)}</strong>${hasBoth && diffSet.size ? ` · ${h(t(`${diffSet.size} 处字段差异`, `${diffSet.size} differing field(s)`))}` : ""}</p></div>`;
    let showAll = !hasDiffFilter;
    const toggleAllBtn = hasDiffFilter
      ? button(t(`显示全部 ${allFields.length} 个字段`, `Show all ${allFields.length} fields`), () => {
          showAll = !showAll;
          toggleAllBtn.textContent = showAll
            ? t(`仅看 ${diffSet.size} 个差异字段`, `Show ${diffSet.size} differing only`)
            : t(`显示全部 ${allFields.length} 个字段`, `Show all ${allFields.length} fields`);
          for (const tr of tbody.querySelectorAll("tr[data-same='1']")) {
            tr.hidden = !showAll;
          }
        })
      : null;
    if (toggleAllBtn) head.append(toggleAllBtn);
    card.append(head);

    if (conflict.grant_conflict) {
      message(card, explanations.CATEGORY_GRANT_CONFLICT).className = "sync-banner warn";
    }
    if (!conflict.remote) {
      const note = message(
        card,
        t(
          "中继不存在此记录。请明确选择上传本机版本，或舍弃这份本机独有记录；不会自动上传。",
          "This record is absent from the relay. Explicitly upload the local version or discard it; nothing is uploaded automatically.",
        ),
      );
      note.className = "sync-banner warn";
    }
    if (!conflict.local) {
      const note = message(
        card,
        t(
          "本机不存在此记录，可直接采用远端版本。",
          "This record is absent locally. You can keep the remote version.",
        ),
      );
      note.className = "sync-banner info";
    }

    const table = document.createElement("table");
    table.className = "connection-compare sync-compare";
    table.innerHTML = `<thead><tr><th>${h(t("字段", "Field"))}</th><th>${h(t("本机", "Local"))}</th><th>${h(t("远端", "Remote"))}</th>${hasBoth ? `<th>${h(t("合并采用", "Use"))}</th>` : ""}</tr></thead>`;
    const tbody = document.createElement("tbody");
    table.append(tbody);

    // 相同字段默认采用 local，用户只需为有差异的字段点选来源。
    const choices = {};
    const mergeBtn = hasBoth
      ? document.createElement("button")
      : null;
    const updateMergeState = () => {
      if (!mergeBtn) return;
      const missing = Object.values(choices).some((v) => !v);
      mergeBtn.disabled = missing;
    };

    for (const id of allFields) {
      const left = conflict.local?.fields?.find((f) => f.id === id);
      const right = conflict.remote?.fields?.find((f) => f.id === id);
      const isDiff = !hasBoth || diffSet.size === 0 || diffSet.has(id);
      const tr = document.createElement("tr");
      if (hasBoth && !isDiff) {
        tr.dataset.same = "1";
        tr.className = "sync-row-same";
        tr.hidden = !showAll;
      } else if (hasBoth && isDiff) {
        tr.className = "sync-row-diff";
      }

      const title = document.createElement("th");
      title.scope = "row";
      title.textContent =
        left?.label ||
        right?.label ||
        {
          name: t("名称", "Name"),
          alias: t("别名", "Alias"),
          category: t("分类标识", "Category ID"),
          notes: t("备注", "Notes"),
          expires: t("到期时间", "Expires"),
          trashed: t("回收站状态", "Trash status"),
          deleted: t("分类删除状态", "Category deletion status"),
        }[id] ||
        id;
      tr.append(title);

      for (const side of ["local", "remote"]) {
        const td = document.createElement("td");
        const field = side === "local" ? left : right;
        const value = field ? field.value : conflict[side]?.[id];
        const view = document.createElement("pre");
        view.textContent = !conflict[side]
          ? t("此侧不存在", "Absent")
          : field?.mode === "secret"
            ? field.present
              ? "••••••••"
              : t("未填写", "Empty")
            : value === null || value === undefined || value === ""
              ? t("未填写", "Empty")
              : typeof value === "boolean"
                ? value
                  ? id === "deleted"
                    ? t("已删除", "Deleted")
                    : t("回收站中", "In trash")
                  : t("正常", "Active")
                : id === "expires"
                  ? date(value)
                  : String(value);
        td.append(view);
        if (field?.mode === "secret" && field.present) {
          let revealed = false;
          const b = button(t("显示", "Reveal"), async () => {
            if (revealed) {
              view.textContent = "••••••••";
              revealed = false;
              b.textContent = t("显示", "Reveal");
              return;
            }
            const secret = await invoke("conflict_field", {
              id: conflict.id,
              side,
              field: id,
            });
            if (alive() && card.isConnected) {
              view.textContent = secret ?? t("未填写", "Empty");
              revealed = true;
              b.textContent = t("遮盖", "Hide");
            }
          });
          b.className = "sync-reveal-btn";
          td.append(b);
        }
        tr.append(td);
      }

      if (!hasBoth) {
        tbody.append(tr);
        continue;
      }

      const td = document.createElement("td");
      if (!isDiff) {
        choices[id] = "local";
        const sameTag = document.createElement("span");
        sameTag.className = "muted sync-same-tag";
        sameTag.textContent = t("两端一致", "Identical");
        td.append(sameTag);
      } else {
        choices[id] = "";
        const seg = document.createElement("div");
        seg.className = "sync-pick-group";
        seg.setAttribute("role", "group");
        seg.setAttribute("aria-label", `${title.textContent} ${t("合并来源", "merge source")}`);
        const localBtn = document.createElement("button");
        localBtn.type = "button";
        localBtn.textContent = t("本机", "Local");
        const remoteBtn = document.createElement("button");
        remoteBtn.type = "button";
        remoteBtn.textContent = t("远端", "Remote");
        const pick = (side) => {
          choices[id] = side;
          localBtn.setAttribute("aria-pressed", String(side === "local"));
          remoteBtn.setAttribute("aria-pressed", String(side === "remote"));
          updateMergeState();
        };
        localBtn.setAttribute("aria-pressed", "false");
        remoteBtn.setAttribute("aria-pressed", "false");
        localBtn.addEventListener("click", () => pick("local"));
        remoteBtn.addEventListener("click", () => pick("remote"));
        seg.append(localBtn, remoteBtn);
        td.append(seg);
      }
      tr.append(td);
      tbody.append(tr);
    }
    card.append(table);

    const actions = document.createElement("div");
    actions.className = "sync-conflict-actions";
    const resolve = (choice) =>
      confirmAction(
        t("确认冲突处理", "Confirm conflict resolution"),
        !conflict.remote
          ? choice === "remote"
            ? t(
                "这会移除本机独有记录且不会上传。请确认确实要舍弃此记录。",
                "This removes the local-only record without uploading it. Confirm you want to discard it.",
              )
            : t(
                "确认后将把本机记录上传为新版本。",
                "The local record will be uploaded as a new version.",
              )
          : t(
              "所选内容将作为新版本提交并同步；删除状态也按所选结果处理。",
              "The selected contents will be submitted as a new version, including the deletion state.",
            ),
        t("确认提交", "Confirm"),
        () => invoke("resolve", { id: conflict.id, choice }),
      );
    if (conflict.local) {
      actions.append(
        button(
          conflict.remote
            ? t("全部采用本机", "Keep all local")
            : t("上传本机记录", "Upload local record"),
          () => resolve("local"),
          conflict.remote ? "" : "primary",
        ),
      );
    }
    actions.append(
      button(
        conflict.remote
          ? t("全部采用远端", "Keep all remote")
          : t("舍弃本机记录", "Discard local record"),
        () => resolve("remote"),
        conflict.remote ? "" : "danger",
      ),
    );
    if (mergeBtn) {
      mergeBtn.type = "button";
      mergeBtn.className = "primary";
      mergeBtn.textContent = t("应用已选合并", "Apply selected merge");
      updateMergeState();
      mergeBtn.addEventListener("click", () =>
        run(async () => {
          if (Object.values(choices).some((v) => !v))
            throw new Error(
              t("请先为每个有差异的字段选择「本机」或「远端」。", "Choose Local or Remote for each differing field."),
            );
          confirmAction(
            t("确认逐字段合并", "Confirm field merge"),
            t(
              "将按各字段所选来源生成新版本并同步。",
              "A new version will be created from your selected fields and synced.",
            ),
            t("确认合并", "Confirm merge"),
            () => invoke("resolve", { id: conflict.id, choice: "merge", fields: { ...choices } }),
          );
        }),
      );
      actions.append(mergeBtn);
    }
    card.append(actions);
    parent.append(card);
  }

  if (page === "mcp") {
    const [grants, audits, policy, vaultList, fetchedTemplates] = await Promise.all([
      invoke("mcp_list", {}),
      invoke("audit", {}),
      invoke("mcp_policy_get", {}),
      invoke("list", { category: "all", query: "" }),
      ctx.templates ? Promise.resolve(ctx.templates) : invoke("item_templates", {}),
    ]);
    if (!alive()) return;

    const templates = Array.isArray(fetchedTemplates) ? fetchedTemplates : [];
    const templateMap = new Map(templates.map((tpl) => [tpl.id, tpl]));
    const categories = vaultList?.categories || [];
    const categoryNameMap = new Map([
      ["uncategorized", vaultList?.uncategorized_name || t("未分类", "Uncategorized")],
      ...categories.map((c) => [c.id, c.name]),
    ]);
    const langIdx = t(0, 1);
    const tplLabel = (tpl) => tpl?.label?.[langIdx] || tpl?.id || "";
    const commonFields = [
      { key: "name", label: t("名称", "Name"), secret: false },
      { key: "alias", label: t("别名", "Alias"), secret: false },
      { key: "category", label: t("分类", "Category"), secret: false },
      { key: "notes", label: t("备注", "Notes"), secret: false },
      { key: "expires", label: t("到期时间", "Expires"), secret: false },
    ];
    const customFieldsMeta = [
      { key: "custom_text", label: t("非密文自定义字段", "Non-secret custom fields"), secret: false },
      { key: "custom_secret", label: t("密文自定义字段", "Secret custom fields"), secret: true },
    ];
    const fieldsForTemplate = (tpl) => {
      const specific = (tpl.fields || []).map((f) => ({
        key: f.key,
        label: f.label?.[langIdx] || f.key,
        secret: f.mode === "secret",
      }));
      return {
        common: commonFields,
        specific: tpl.id === "custom" ? customFieldsMeta : specific,
        extra: tpl.id === "custom" ? [] : customFieldsMeta,
      };
    };
    const fieldDisplayLabel = (templateId, key) => {
      const common = commonFields.find((f) => f.key === key);
      if (common) return common.label;
      const custom = customFieldsMeta.find((f) => f.key === key);
      if (custom) return custom.label;
      const tpl = templateMap.get(templateId);
      const found = tpl?.fields?.find((f) => f.key === key);
      return found?.label?.[langIdx] || key;
    };

    const cloneTypeScope = (raw = {}) => {
      const copy = {};
      for (const [k, v] of Object.entries(raw || {})) {
        if (Array.isArray(v) && v.length) copy[k] = [...new Set(v)];
      }
      return copy;
    };

    const mcpPresets = {
      server_ssh: {
        label: t("服务器运维 (SSH)", "Server ops (SSH)"),
        scope: {
          server: ["name", "alias", "host", "protocol", "port", "username", "password", "key"],
          rsa: ["name", "alias", "public_key", "private_key", "passphrase"],
        },
      },
      api_http: {
        label: t("API 调用 (HTTP)", "API access (HTTP)"),
        scope: {
          token: ["name", "alias", "service", "url", "token"],
          app: ["name", "alias", "issuer", "client_id", "client_secret", "product_id"],
        },
      },
      login_web: {
        label: t("账号密码", "Login credentials"),
        scope: {
          login: ["name", "alias", "website", "username", "password"],
        },
      },
      meta_only: {
        label: t("仅定位元信息", "Metadata only"),
        scope: {
          server: ["name", "alias", "host", "protocol", "port", "username"],
          token: ["name", "alias", "service", "url"],
          login: ["name", "alias", "website", "username"],
          database: ["name", "alias", "engine", "host", "port", "database", "username"],
        },
      },
    };

    const orderedGroups = [
      ["developer", t("开发与连接", "Developer & network")],
      ["account", t("账号与验证", "Accounts & authentication")],
      ["records", t("笔记与自定义", "Notes & custom")],
      ["personal", t("身份与财务", "Identity & finance")],
    ];

    // 复用组件：按「条目类型 + 字段」统一管理的权限选择器（用于策略页和签发弹窗）
    const buildTypeScopeEditor = ({
      initialScope,
      initialCategories,
      forwardHint = false,
      compact = false,
      onChange,
    }) => {
      const state = {
        typeScope: cloneTypeScope(initialScope),
        categories: Array.isArray(initialCategories) ? [...initialCategories] : [],
      };
      const root = document.createElement("div");
      root.className = `mcp-scope-editor${compact ? " compact" : ""}`;

      // 快捷预设行
      const presetBar = document.createElement("div");
      presetBar.className = "mcp-preset-bar";
      const presetTitle = document.createElement("span");
      presetTitle.className = "muted mcp-preset-label";
      presetTitle.textContent = t("快捷预设：", "Presets:");
      presetBar.append(presetTitle);

      const applyScope = (nextScope) => {
        state.typeScope = cloneTypeScope(nextScope);
        syncDOM();
        onChange?.(state);
      };

      for (const [, preset] of Object.entries(mcpPresets)) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "mcp-chip-btn";
        b.textContent = preset.label;
        b.addEventListener("click", () => applyScope(preset.scope));
        presetBar.append(b);
      }
      const clearBtn = document.createElement("button");
      clearBtn.type = "button";
      clearBtn.className = "mcp-chip-btn mcp-chip-clear";
      clearBtn.textContent = t("全部清空", "Clear all");
      clearBtn.addEventListener("click", () => applyScope({}));
      presetBar.append(clearBtn);
      root.append(presetBar);

      // 分类限定条（空数组代表全部分类）
      const catRow = document.createElement("div");
      catRow.className = "mcp-cat-filter";
      const catLabel = document.createElement("span");
      catLabel.className = "muted mcp-preset-label";
      catLabel.textContent = t("分类范围：", "Categories:");
      catRow.append(catLabel);
      const allCatChip = document.createElement("button");
      allCatChip.type = "button";
      allCatChip.className = "mcp-cat-chip";
      allCatChip.textContent = t("全部分类", "All categories");
      const catChips = new Map();
      const catEntries = [
        ["uncategorized", categoryNameMap.get("uncategorized")],
        ...categories.map((c) => [c.id, c.name]),
      ];
      allCatChip.addEventListener("click", () => {
        state.categories = [];
        syncCategoryChips();
        onChange?.(state);
      });
      catRow.append(allCatChip);
      for (const [cid, cname] of catEntries) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "mcp-cat-chip";
        chip.textContent = cname;
        chip.addEventListener("click", () => {
          const idx = state.categories.indexOf(cid);
          if (idx >= 0) state.categories.splice(idx, 1);
          else state.categories.push(cid);
          syncCategoryChips();
          onChange?.(state);
        });
        catChips.set(cid, chip);
        catRow.append(chip);
      }
      const syncCategoryChips = () => {
        const isAll = state.categories.length === 0;
        allCatChip.setAttribute("aria-pressed", String(isAll));
        for (const [cid, chip] of catChips) {
          chip.setAttribute("aria-pressed", String(state.categories.includes(cid)));
        }
      };
      syncCategoryChips();
      root.append(catRow);

      // 类型卡片按分组渲染
      const typeCheckboxes = new Map(); // templateId -> Map<fieldKey, HTMLInputElement>
      const typeBadges = new Map();
      const typeDetails = new Map();

      const toggleField = (tplId, fieldKey, checked) => {
        const list = state.typeScope[tplId] ? [...state.typeScope[tplId]] : [];
        const has = list.includes(fieldKey);
        if (checked && !has) list.push(fieldKey);
        if (!checked && has) list.splice(list.indexOf(fieldKey), 1);
        if (list.length) state.typeScope[tplId] = list;
        else delete state.typeScope[tplId];
      };

      const setTemplateFields = (tplId, keys) => {
        if (keys.length) state.typeScope[tplId] = [...new Set(keys)];
        else delete state.typeScope[tplId];
        syncDOM();
        onChange?.(state);
      };

      for (const [groupId, groupTitle] of orderedGroups) {
        const groupTemplates = templates.filter((tpl) => tpl.group === groupId);
        if (!groupTemplates.length) continue;
        const groupWrap = document.createElement("div");
        groupWrap.className = "mcp-type-group";
        const groupHeading = document.createElement("h3");
        groupHeading.className = "mcp-type-group-title";
        groupHeading.textContent = groupTitle;
        groupWrap.append(groupHeading);

        const grid = document.createElement("div");
        grid.className = "mcp-type-list";

        for (const tpl of groupTemplates) {
          const meta = fieldsForTemplate(tpl);
          const allNormalKeys = [
            ...meta.common.map((f) => f.key),
            ...meta.specific.filter((f) => !f.secret).map((f) => f.key),
          ];
          const allTypeKeys = [
            ...meta.common.map((f) => f.key),
            ...meta.specific.map((f) => f.key),
          ];
          const card = document.createElement("details");
          card.className = "mcp-type-card";
          const initialSelected = state.typeScope[tpl.id] || [];
          if (initialSelected.length > 0 || (!compact && (tpl.id === "server" || tpl.id === "token"))) {
            card.open = true;
          }
          typeDetails.set(tpl.id, card);

          const summary = document.createElement("summary");
          summary.className = "mcp-type-head";
          const iconSrc = `icons/${tpl.icon || "custom"}.png`;
          const headLeft = document.createElement("div");
          headLeft.className = "mcp-type-title";
          headLeft.innerHTML = `<span class="glyph mcp-type-glyph" style="--glyph:url('${iconSrc}')" aria-hidden="true"></span><strong>${h(tplLabel(tpl))}</strong><code class="mcp-type-id">${h(tpl.id)}</code>`;
          const badge = document.createElement("span");
          badge.className = "mcp-type-count";
          typeBadges.set(tpl.id, badge);

          const quickActs = document.createElement("div");
          quickActs.className = "mcp-type-quick";
          const mkQuick = (text, fn) => {
            const b = document.createElement("button");
            b.type = "button";
            b.className = "mcp-mini-btn";
            b.textContent = text;
            b.addEventListener("click", (ev) => {
              ev.preventDefault();
              ev.stopPropagation();
              card.open = true;
              fn();
            });
            return b;
          };
          quickActs.append(
            mkQuick(t("仅非密文", "Non-secret"), () => setTemplateFields(tpl.id, allNormalKeys)),
            mkQuick(t("全选", "All"), () => setTemplateFields(tpl.id, allTypeKeys)),
            mkQuick(t("清空", "Clear"), () => setTemplateFields(tpl.id, [])),
          );
          summary.append(headLeft, badge, quickActs);
          card.append(summary);

          const body = document.createElement("div");
          body.className = "mcp-type-body";
          const boxMap = new Map();
          typeCheckboxes.set(tpl.id, boxMap);

          const renderFieldRow = (sectionTitle, list) => {
            if (!list.length) return;
            const sec = document.createElement("div");
            sec.className = "mcp-field-band";
            const st = document.createElement("span");
            st.className = "mcp-field-band-title";
            st.textContent = sectionTitle;
            const chips = document.createElement("div");
            chips.className = "mcp-field-grid";
            for (const f of list) {
              const lab = document.createElement("label");
              lab.className = `mcp-field-pill${f.secret ? " is-secret" : ""}`;
              const cb = document.createElement("input");
              cb.type = "checkbox";
              cb.checked = initialSelected.includes(f.key);
              lab.classList.toggle("is-checked", cb.checked);
              cb.addEventListener("change", () => {
                lab.classList.toggle("is-checked", cb.checked);
                toggleField(tpl.id, f.key, cb.checked);
                syncBadge(tpl.id);
                onChange?.(state);
              });
              boxMap.set(f.key, cb);
              const text = document.createElement("span");
              text.className = "mcp-field-pill-text";
              text.innerHTML = `${h(f.label)} <small>${h(f.key)}</small>${f.secret ? `<em class="mcp-secret-tag">${h(forwardHint ? t("转发隔离", "Isolated") : t("密文", "Secret"))}</em>` : ""}`;
              lab.append(cb, text);
              chips.append(lab);
            }
            sec.append(st, chips);
            body.append(sec);
          };

          renderFieldRow(t("类型专属字段", "Type fields"), meta.specific);
          renderFieldRow(t("通用元信息", "Common metadata"), meta.common);
          card.append(body);
          grid.append(card);
        }
        groupWrap.append(grid);
        root.append(groupWrap);
      }

      const syncBadge = (tplId) => {
        const count = (state.typeScope[tplId] || []).length;
        const badge = typeBadges.get(tplId);
        if (!badge) return;
        badge.textContent = count
          ? t(`已选 ${count} 项`, `${count} selected`)
          : t("未授权", "Not allowed");
        badge.classList.toggle("active", count > 0);
      };

      const syncDOM = () => {
        for (const [tplId, boxMap] of typeCheckboxes) {
          const selected = new Set(state.typeScope[tplId] || []);
          for (const [key, cb] of boxMap) {
            cb.checked = selected.has(key);
            cb.parentElement?.classList.toggle("is-checked", cb.checked);
          }
          syncBadge(tplId);
          if (selected.size > 0) {
            const det = typeDetails.get(tplId);
            if (det) det.open = true;
          }
        }
        syncCategoryChips();
      };

      syncDOM();
      return { el: root, state, applyScope };
    };

    const formatScopeChips = (grant) => {
      const container = document.createElement("div");
      container.className = "mcp-grant-tags";
      const typeEntries = Object.entries(grant.type_scope || {});
      if (typeEntries.length) {
        for (const [tplId, fields] of typeEntries) {
          const tag = document.createElement("span");
          tag.className = "mcp-scope-tag";
          const tpl = templateMap.get(tplId);
          const names = fields.map((f) => fieldDisplayLabel(tplId, f)).join("、");
          tag.innerHTML = `<strong>${h(tpl ? tplLabel(tpl) : tplId)}</strong><span>${h(names)}</span>`;
          container.append(tag);
        }
        if (grant.categories?.length) {
          const catTag = document.createElement("span");
          catTag.className = "mcp-scope-tag mcp-scope-cat";
          const names = grant.categories.map((id) => categoryNameMap.get(id) || id).join("、");
          catTag.innerHTML = `<strong>${h(t("分类", "Categories"))}</strong><span>${h(names)}</span>`;
          container.append(catTag);
        }
      } else {
        const legacy = Object.entries(grant.scope || {});
        const fieldCount = legacy.reduce((sum, [, fields]) => sum + fields.length, 0);
        const tag = document.createElement("span");
        tag.className = "mcp-scope-tag";
        tag.textContent = t(
          `旧版记录授权：${legacy.length} 个条目 · ${fieldCount} 个字段`,
          `Legacy item grant: ${legacy.length} items · ${fieldCount} fields`,
        );
        container.append(tag);
      }
      return container;
    };

    const activeGrants = grants.filter((grant) => grant.status === "active");
    const configuredTypeCount = Object.keys(policy.type_scope || {}).length;
    const forwardEnabled = Boolean(policy.forward?.enabled);
    const demandEnabled = Boolean(policy.on_demand?.enabled);

    const overview = section("ProtoOrigin MCP");
    overview.classList.add("mcp-overview");
    overview.innerHTML = `<div class="mcp-service"><img src="icons/mcp.png" alt="" class="mcp-service-icon"><div><h2>ProtoOrigin MCP</h2><p class="muted">${h(t("按条目类型与字段统一授权，支持提示词临时授权码与终端内凭证隔离转发", "Unified type/field permissions with temporary prompt auth codes and credential-isolated forwarding"))}</p></div><div class="mcp-service-badges"><span class="mcp-status active">${h(t("协议库已解锁", "Vault unlocked"))}</span><span class="mcp-status ${demandEnabled ? "active" : "inactive"}">${h(demandEnabled ? t("按需授权已启用", "On-demand ON") : t("按需授权未启用", "On-demand OFF"))}</span><span class="mcp-status ${forwardEnabled ? "active" : "inactive"}">${h(forwardEnabled ? t("安全转发已启用", "Forwarding ON") : t("直接读取", "Direct read"))}</span></div></div><dl class="mcp-metrics mcp-metrics-4"><div><dt>${h(t("有效授权", "Active grants"))}</dt><dd>${activeGrants.length}<span> / ${grants.length}</span></dd></div><div><dt>${h(t("已授权类型", "Allowed types"))}</dt><dd>${configuredTypeCount}</dd></div><div><dt>${h(t("访问模式", "Access mode"))}</dt><dd class="mcp-metric-text">${h(forwardEnabled ? t("安全转发", "Proxied") : t("直接读取", "Direct"))}</dd></div><div><dt>${h(t("本机访问", "Requests"))}</dt><dd>${audits.length}</dd></div></dl>`;

    const toolbar = document.createElement("div");
    toolbar.className = "mcp-toolbar";
    const nav = document.createElement("nav");
    nav.className = "mcp-tabs";
    nav.setAttribute("aria-label", t("MCP 页面", "MCP pages"));
    toolbar.append(nav, button(t("签发授权码", "Issue auth code"), () => showGrant(), "primary"));
    el.append(toolbar);

    const panels = [];
    const tabs = [];
    const initialTab = opts.tab || "grants";
    const activateTab = (targetId) => {
      overview.hidden = targetId === "setup";
      for (const p of panels) p.hidden = p.dataset.tabId !== targetId;
      for (const b of tabs) b.setAttribute("aria-pressed", String(b.dataset.tabId === targetId));
    };
    const setTabBadge = (id, count, tone = "warn") => {
      const badge = nav.querySelector(`[data-badge="${id}"]`);
      if (!badge) return;
      const n = Number(count) || 0;
      badge.textContent = String(n);
      badge.className = `sync-tab-badge ${tone}`;
      badge.hidden = n <= 0;
    };
    const addPanel = (label, id) => {
      const panel = section(label);
      panel.classList.add("mcp-panel");
      panel.id = `mcp-${id}`;
      panel.dataset.tabId = id;
      panel.hidden = id !== initialTab;
      const tab = document.createElement("button");
      tab.type = "button";
      tab.innerHTML = `<span>${h(label)}</span><span class="sync-tab-badge warn" data-badge="${h(id)}" hidden>0</span>`;
      tab.addEventListener("click", () => activateTab(id));
      tab.dataset.tabId = id;
      tab.setAttribute("aria-controls", panel.id);
      tab.setAttribute("aria-pressed", String(id === initialTab));
      nav.append(tab);
      panels.push(panel);
      tabs.push(tab);
      return panel;
    };

    // ─── Tab 1: 本机授权 ───
    const grantsSection = addPanel(t("本机授权", "Grants"), "grants");
    const inactiveGrants = grants.filter((g) => g.status === "expired" || g.status === "revoked");
    if (forwardEnabled) {
      const banner = document.createElement("p");
      banner.className = "sync-banner ok";
      banner.textContent = t(
        "当前终端已开启「安全转发模式」：所有授权的密文字段均已隔离，AI 仅能通过终端代理执行 SSH / HTTP(S) 操作并获取脱敏结果。",
        "Secure Forwarding mode is active on this terminal: all secret fields are isolated; AI can only execute proxied SSH / HTTP(S) actions with redacted results.",
      );
      grantsSection.append(banner);
    } else {
      const grantsIntro = document.createElement("div");
      grantsIntro.className = "mcp-grants-head-bar";
      message(
        grantsIntro,
        t(
          "提示：在 AI 对话中直接附上临时授权码（auth_code）即可按类型/字段策略安全访问，无需重启 AI 客户端或写入静态环境变量。锁库后所有访问立即暂停。",
          "Tip: Paste a temporary auth_code directly in your AI prompt—no client restart or static env token needed. Locking the vault pauses all access immediately.",
        ),
      ).className = "muted";
      if (inactiveGrants.length) {
        grantsIntro.append(
          button(
            t(`清理已失效记录（${inactiveGrants.length}）`, `Clear inactive (${inactiveGrants.length})`),
            () =>
              confirmAction(
                t("清理已失效授权记录", "Clear inactive grant records"),
                t(
                  `将永久移除 ${inactiveGrants.length} 条已吊销或已过期的授权记录，不影响当前有效授权。`,
                  `Permanently removes ${inactiveGrants.length} revoked or expired grant record(s). Active grants are unaffected.`,
                ),
                t("确认清理", "Clear"),
                () => invoke("mcp_prune", {}),
              ),
          ),
        );
      }
      grantsSection.append(grantsIntro);
    }
    if (forwardEnabled && inactiveGrants.length) {
      const pruneRow = document.createElement("div");
      pruneRow.className = "mcp-grants-prune-bar";
      pruneRow.append(
        button(
          t(`清理已失效记录（${inactiveGrants.length}）`, `Clear inactive (${inactiveGrants.length})`),
          () =>
            confirmAction(
              t("清理已失效授权记录", "Clear inactive grant records"),
              t(
                `将永久移除 ${inactiveGrants.length} 条已吊销或已过期的授权记录，不影响当前有效授权。`,
                `Permanently removes ${inactiveGrants.length} revoked or expired grant record(s). Active grants are unaffected.`,
              ),
              t("确认清理", "Clear"),
              () => invoke("mcp_prune", {}),
            ),
        ),
      );
      grantsSection.append(pruneRow);
    }
    if (!grants.length) {
      const empty = document.createElement("div");
      empty.className = "mcp-empty";
      empty.innerHTML = `<span class="glyph" style="--glyph:url('icons/safe.png')" aria-hidden="true"></span><h3>${h(t("暂无 MCP 授权码", "No MCP grants yet"))}</h3><p class="muted">${h(t("先配置允许 AI 访问的条目类型与字段策略，或直接签发临时授权码。", "Configure allowed item types & fields, or issue a temporary auth code."))}</p>`;
      const emptyActions = document.createElement("div");
      emptyActions.className = "sync-recovery-actions";
      emptyActions.append(
        button(t("签发临时授权码", "Issue temporary auth code"), () => showGrant(), "primary"),
        button(t("管理类型与字段策略", "Manage type/field policy"), () => activateTab("policy")),
      );
      empty.append(emptyActions);
      grantsSection.append(empty);
    }
    for (const grant of [...grants].reverse()) {
      const row = document.createElement("article");
      row.className = "mcp-grant";
      const isForwardGrant = grant.mode === "forward" || forwardEnabled;
      const titleText = grant.label || t("MCP 授权码", "MCP grant");
      row.innerHTML = `<div class="mcp-grant-heading"><div><h3>${h(titleText)} <code>${h(grant.id.slice(0, 8))}</code></h3></div><div class="mcp-grant-badges"><span class="mcp-mode-pill ${isForwardGrant ? "forward" : "direct"}">${h(isForwardGrant ? t("安全转发", "Proxied") : t("直接读取", "Direct"))}</span><span class="mcp-status ${grant.status === "active" ? "active" : "inactive"}">${h(statusText(grant.status))}</span></div></div>`;
      row.append(formatScopeChips(grant));
      const facts = document.createElement("dl");
      facts.className = "mcp-grant-facts";
      facts.innerHTML = `<div><dt>${h(t("签发时间", "Issued"))}</dt><dd>${h(date(grant.created_at))}</dd></div><div><dt>${h(t("授权到期", "Expires"))}</dt><dd>${h(grant.expires_at ? date(grant.expires_at) : t("无限期", "Unlimited"))}</dd></div><div><dt>${h(t("最近使用", "Last used"))}</dt><dd>${h(date(grant.last_used))}</dd></div>`;
      row.append(facts);

      const footer = document.createElement("div");
      footer.className = "mcp-grant-footer";
      const details = document.createElement("details");
      details.className = "mcp-scope";
      const summary = document.createElement("summary");
      summary.textContent = t("查看授权详情与编号", "View raw scope & ID");
      const scope = document.createElement("pre");
      scope.textContent = JSON.stringify(
        {
          id: grant.id,
          mode: grant.mode || "direct",
          type_scope: grant.type_scope,
          categories: grant.categories,
          ...(Object.keys(grant.scope || {}).length ? { legacy_scope: grant.scope } : {}),
        },
        null,
        2,
      );
      details.append(summary, scope);
      footer.append(details);
      const cardActions = document.createElement("div");
      cardActions.className = "mcp-grant-actions";
      if (grant.status === "active" || grant.status === "paused") {
        const paused = grant.status === "paused";
        cardActions.append(button(paused ? t("恢复授权", "Resume") : t("暂停授权", "Pause"), async () => {
          await invoke(paused ? "mcp_resume" : "mcp_pause", { id: grant.id });
          if (alive()) await rerender({ tab: "grants" });
        }));
        if (grant.has_token) {
          const copyCodeBtn = document.createElement("button");
          copyCodeBtn.type = "button";
          copyCodeBtn.className = "sync-copy-btn";
          const codeLabel = t("复制授权码", "Copy auth code");
          copyCodeBtn.innerHTML = `<span class="glyph" style="--glyph:url('icons/copy.png')" aria-hidden="true"></span><span>${h(codeLabel)}</span>`;
          const codeSpan = copyCodeBtn.lastElementChild;
          copyCodeBtn.addEventListener("click", () =>
            run(async () => {
              await invoke("mcp_copy_token", { id: grant.id });
              if (!alive()) return;
              codeSpan.textContent = t("已复制", "Copied");
              ctx.toast(
                t(
                  "已复制授权码，剪贴板将在 30 秒后按条件清理。",
                  "Auth code copied. Clipboard clears after 30s if unchanged.",
                ),
              );
              setTimeout(() => {
                if (alive() && copyCodeBtn.isConnected) codeSpan.textContent = codeLabel;
              }, 1800);
            }),
          );
          const copyPromptBtn = button(t("复制提示词", "Copy prompt"), async () => {
            await invoke("mcp_copy_token", { id: grant.id, prompt: true });
            if (alive())
              ctx.toast(
                t(
                  "已复制带授权码的 AI 提示词，30 秒后按条件清理剪贴板。",
                  "Copied AI prompt snippet with auth code. Clipboard clears after 30s.",
                ),
              );
          });
          cardActions.append(copyCodeBtn, copyPromptBtn);
        }
        cardActions.append(
          button(
            t("吊销授权", "Revoke"),
            () =>
              confirmAction(
                t("吊销授权码", "Revoke auth code"),
                t(
                  "后续使用此授权码的请求将立即被拒绝。直接读取模式下已返回的明文无法收回。",
                  "Future requests with this auth code will be denied immediately. Plaintext already received in direct mode cannot be recalled.",
                ),
                t("确认吊销", "Revoke"),
                () => invoke("mcp_revoke", { id: grant.id }),
              ),
            "danger",
          ),
        );
      } else {
        cardActions.append(
          button(
            t("删除记录", "Delete"),
            () =>
              confirmAction(
                t("删除已失效授权记录", "Delete inactive grant record"),
                t(
                  "将从本机授权列表中移除此条已失效记录。",
                  "Removes this inactive grant record from your local list.",
                ),
                t("确认删除", "Delete"),
                () => invoke("mcp_delete", { id: grant.id }),
              ),
            "danger",
          ),
        );
      }
      footer.append(cardActions);
      row.append(footer);
      grantsSection.append(row);
    }

    const reviewPanel = addPanel(t("同步待确认", "Sync review"), "sync-review");
    const refreshReviews = mountSyncReviews(reviewPanel, {
      t, esc: h, invoke, alive, run, scheduleAt, modal, button, setTabBadge, date, fieldDisplayLabel,
      typeLabel: kind => tplLabel(templateMap.get(kind)) || kind, activateTab, toast: ctx.toast,
    });
    void run(refreshReviews);

    renderDemandSettings({
      addPanel, policy, items: vaultList.items, types: templates.map(tpl => [tpl.id, tplLabel(tpl)]),
      categories: [...categoryNameMap], t, h, invoke, button, rerender, toast: ctx.toast,
      trackInterval, alive, run, date, showApproval: ctx.showApproval, activateTab, setTabBadge,
    });

    renderTrustedClients({ addPanel, nav, button, modal, t, h, invoke, alive, run, toast: ctx.toast, policy, activateTab, setTabBadge });

    // ─── Tab 2: 类型与字段策略（统一管理） ───
    const policySection = addPanel(t("类型与字段策略", "Type & field policy"), "policy");
    message(
      policySection,
      t(
        "按条目类型统一管理允许 AI 读取或转发使用的字段，无需逐条记录勾选；同类型的新增记录将自动遵循此处策略。默认全部不勾选，密文字段仅在明确勾选后生效。",
        "Manage AI permissions uniformly by item type and field—no per-record checkboxes. New items of the same type inherit this policy automatically. Nothing is selected by default.",
      ),
    ).className = "muted";

    const policyEditor = buildTypeScopeEditor({
      initialScope: policy.type_scope,
      initialCategories: policy.categories,
      forwardHint: forwardEnabled,
    });
    policySection.append(policyEditor.el);

    const policyActions = document.createElement("div");
    policyActions.className = "mcp-policy-actions";
    policyActions.append(
      button(
        t("保存默认策略", "Save default policy"),
        async () => {
          await invoke("mcp_policy_save", {
            type_scope: policyEditor.state.typeScope,
            categories: policyEditor.state.categories,
          });
          if (!alive()) return;
          ctx.toast(t("已保存类型与字段授权策略", "Type & field policy saved"));
          await rerender({ tab: "policy" });
        },
        "primary",
      ),
      button(t("保存并签发授权码", "Save & issue auth code"), async () => {
        if (!Object.keys(policyEditor.state.typeScope).length) {
          throw new Error(t("请至少为一个条目类型勾选字段。", "Select fields for at least one item type."));
        }
        await invoke("mcp_policy_save", {
          type_scope: policyEditor.state.typeScope,
          categories: policyEditor.state.categories,
        });
        if (!alive()) return;
        policy.type_scope = cloneTypeScope(policyEditor.state.typeScope);
        policy.categories = [...policyEditor.state.categories];
        showGrant({
          initialScope: policy.type_scope,
          initialCategories: policy.categories,
        });
      }),
    );
    policySection.append(policyActions);

    // ─── Tab 3: 安全转发模式（凭证隔离） ───
    const forwardSection = addPanel(t("安全转发模式", "Secure forwarding"), "forward");
    const fwd = {
      enabled: Boolean(policy.forward?.enabled),
      allow_ssh: policy.forward?.allow_ssh ?? true,
      allow_http: policy.forward?.allow_http ?? true,
      allow_unpinned_hosts: Boolean(policy.forward?.allow_unpinned_hosts),
      ssh_timeout_secs: policy.forward?.ssh_timeout_secs ?? 30,
      http_timeout_secs: policy.forward?.http_timeout_secs ?? 30,
    };

    const fwdHero = document.createElement("div");
    fwdHero.className = `mcp-forward-hero${fwd.enabled ? " active" : ""}`;
    fwdHero.innerHTML = `<div class="mcp-forward-hero-text"><h3>${h(t("终端内安全转发（敏感凭证零暴露）", "In-terminal secure forwarding (zero secret exposure)"))}</h3><p class="muted">${h(t("启用后，三方 AI 工具无法直接读取密码、私钥或 API Token 明文；AI 只需提供授权码与待执行的 SSH 命令或 HTTP/HTTPS 请求，由 ProtoOrigin 终端内部解密执行并将脱敏结果返回。", "When enabled, AI tools cannot read passwords, private keys, or API tokens in plaintext. AI sends only the auth code and requested SSH/HTTP action; ProtoOrigin executes it internally and returns redacted results."))}</p></div>`;
    const mainSwitch = document.createElement("input");
    mainSwitch.type = "checkbox";
    mainSwitch.className = "ef-switch";
    mainSwitch.checked = fwd.enabled;
    mainSwitch.setAttribute("aria-label", t("启用安全转发模式", "Enable secure forwarding mode"));
    fwdHero.append(mainSwitch);
    forwardSection.append(fwdHero);

    const flowStrip = document.createElement("div");
    flowStrip.className = "mcp-forward-flow";
    flowStrip.innerHTML = `<span>${h(t("1. AI 传入授权码 + 操作", "1. AI sends auth_code + action"))}</span><em>→</em><span>${h(t("2. 终端内部解密并执行 SSH / HTTP(S)", "2. Terminal decrypts & executes SSH / HTTP(S)"))}</span><em>→</em><span>${h(t("3. 响应密文自动脱敏后返回 AI", "3. Secrets scrubbed before returning"))}</span>`;
    forwardSection.append(flowStrip);

    const fwdForm = document.createElement("div");
    fwdForm.className = "mcp-forward-grid";

    const mkSwitchRow = (title, desc, checked, onToggle) => {
      const row = document.createElement("label");
      row.className = "mcp-switch-row";
      const text = document.createElement("div");
      text.innerHTML = `<strong>${h(title)}</strong><p class="muted">${h(desc)}</p>`;
      const sw = document.createElement("input");
      sw.type = "checkbox";
      sw.className = "ef-switch";
      sw.checked = checked;
      sw.addEventListener("change", () => onToggle(sw.checked));
      row.append(text, sw);
      return { row, sw };
    };

    const sshToggle = mkSwitchRow(
      t("允许 SSH 服务器命令转发 (forward_ssh)", "Allow SSH command forwarding (forward_ssh)"),
      t(
        "仅连接已核对主机密钥的服务器。仅基础查询可复用授权。常规操作随清单确认，系统安全操作逐条复核。支持的 Linux 服务器上，直接 sudo 命令经单次确认后可按需代填服务器密码。",
        "Only verified hosts are allowed. Only basic queries can reuse access. Approve routine operations with the task. Security-sensitive commands require separate review. On supported Linux hosts, you can approve password use for one direct sudo command.",
      ),
      fwd.allow_ssh,
      (v) => (fwd.allow_ssh = v),
    );
    const httpToggle = mkSwitchRow(
      t("允许 HTTP / HTTPS 请求转发 (forward_http)", "Allow HTTP / HTTPS request forwarding (forward_http)"),
      t(
        "终端内部代发 HTTP/HTTPS 请求，自动注入 Bearer Token、Basic Auth、自定义头或 {{secret:key}} 模板，禁止跨源重定向并脱敏响应。",
        "Forwards HTTP/HTTPS requests internally with Bearer, Basic, custom header, or {{secret:key}} injection, blocking redirects and redacting secrets.",
      ),
      fwd.allow_http,
      (v) => (fwd.allow_http = v),
    );
    const unpinnedToggle = mkSwitchRow(
      t("允许 HTTP 转发至未绑定条目域名的地址（高风险）", "Allow HTTP forwarding to unpinned hosts (higher risk)"),
      t(
        "默认关闭：严格要求目标域名与条目自身的 URL / 站点地址一致，防止提示词注入诱导将 Token 发往外部域名。",
        "Off by default: enforces strict host matching against the item's configured URL/website to prevent prompt-injection credential exfiltration.",
      ),
      fwd.allow_unpinned_hosts,
      (v) => (fwd.allow_unpinned_hosts = v),
    );

    const timeoutRow = document.createElement("div");
    timeoutRow.className = "mcp-timeout-grid";
    const mkTimeout = (label, value, onInput) => {
      const wrap = document.createElement("label");
      wrap.className = "connection-field";
      const sp = document.createElement("span");
      sp.textContent = label;
      const inp = document.createElement("input");
      inp.type = "number";
      inp.min = "5";
      inp.max = "120";
      inp.value = String(value);
      inp.addEventListener("change", () => {
        const n = Math.min(120, Math.max(5, Number(inp.value) || 30));
        inp.value = String(n);
        onInput(n);
      });
      wrap.append(sp, inp);
      return wrap;
    };
    timeoutRow.append(
      mkTimeout(t("SSH 执行超时上限（秒，5–120）", "SSH timeout limit (5–120s)"), fwd.ssh_timeout_secs, (n) => (fwd.ssh_timeout_secs = n)),
      mkTimeout(t("HTTP 请求超时上限（秒，5–120）", "HTTP timeout limit (5–120s)"), fwd.http_timeout_secs, (n) => (fwd.http_timeout_secs = n)),
    );

    fwdForm.append(sshToggle.row, httpToggle.row, unpinnedToggle.row, timeoutRow);
    forwardSection.append(fwdForm);

    const saveForward = async (toastMsg) => {
      await invoke("mcp_policy_save", { forward: fwd });
      if (!alive()) return;
      ctx.toast(toastMsg);
      await rerender({ tab: "forward" });
    };
    mainSwitch.addEventListener("change", () => {
      fwd.enabled = mainSwitch.checked;
      run(() =>
        saveForward(
          fwd.enabled
            ? t("已启用安全转发模式：所有敏感字段现已隔离", "Secure forwarding enabled: secret fields are now isolated")
            : t("已关闭安全转发模式", "Secure forwarding disabled"),
        ),
      );
    });
    const fwdActions = document.createElement("div");
    fwdActions.className = "mcp-policy-actions";
    fwdActions.append(
      button(
        t("保存转发配置", "Save forwarding settings"),
        () => saveForward(t("已保存安全转发设置", "Forwarding settings saved")),
        "primary",
      ),
    );
    forwardSection.append(fwdActions);

    // ─── Tab 4: 接入配置（覆盖主流 AI 应用：同时支持图形界面逐项对照与配置文件片段） ───
    const connect = addPanel(t("接入配置", "Client setup"), "setup");
    const bridgePath = ctx.status?.bridge_path || "";
    const buildGuiRows = (clientId) => {
      const cmdRow = (label, hint) => ({
        label,
        value: bridgePath,
        copy: true,
        mono: true,
        hint,
      });
      const optionalEnvHint = t(
        "推荐留空，在提示词中直接附带临时授权码（auth_code）；如需持久免输授权码，键填 PROTOORIGIN_MCP_TOKEN、值填授权码。",
        "Recommended to leave empty and pass temporary auth_code in prompts; or set key PROTOORIGIN_MCP_TOKEN with your grant code.",
      );
      switch (clientId) {
        case "codex":
          return [
            { label: t("名称", "Name"), value: "protoorigin", copy: true, mono: true },
            {
              label: t("类型", "Type"),
              choice: ["STDIO", t("流式 HTTP", "Streamable HTTP")],
              hint: t("选择 STDIO（本地进程通信），勿选流式 HTTP。", "Choose STDIO (local process), not Streamable HTTP."),
            },
            cmdRow(
              t("启动命令", "Command"),
              t("直接粘贴上方完整路径即可，无需加引号。", "Paste the full binary path directly without quotes."),
            ),
            { label: t("参数", "Arguments"), empty: true, hint: t("保持留空，无需添加任何参数。", "Leave empty; no arguments required.") },
            { label: t("环境变量", "Environment variables"), empty: true, hint: optionalEnvHint },
            {
              label: t("环境变量传递", "Env var passthrough"),
              value: "PROTOORIGIN_MCP_TOKEN",
              copy: true,
              mono: true,
              optional: true,
              hint: t("可选：仅当你在系统 Shell 中导出了默认令牌时添加，否则留空。", "Optional: only needed if you export PROTOORIGIN_MCP_TOKEN in your shell."),
            },
            { label: t("工作目录", "Working directory"), empty: true, hint: t("留空使用默认目录即可。", "Leave empty to use default.") },
          ];
        case "deepseek_harness":
          return [
            { label: t("服务名称", "Server name"), value: "protoorigin", copy: true },
            { label: t("传输方式", "Transport"), choice: ["stdio", "streamable-http"] },
            cmdRow(t("启动命令", "Command"), t("直接粘贴完整路径，无需加引号。", "Paste the full path without quotes.")),
            { label: t("参数", "Arguments"), empty: true },
            { label: t("环境变量", "Environment"), empty: true },
            {
              label: t("工具超时（毫秒）", "Tool timeout (ms)"),
              value: "180000",
              optional: true,
              copy: true,
              hint: t("为审批等待和 SSH、HTTP 转发预留时间。", "Allow time for approval and SSH or HTTP forwarding."),
            },
          ];
        case "cherry":
          return [
            { label: t("名称", "Name"), value: "protoorigin", copy: true, mono: true },
            {
              label: t("类型", "Type"),
              choice: [t("标准输入/输出 (stdio)", "STDIO"), "SSE / Streamable HTTP"],
            },
            cmdRow(t("命令", "Command")),
            { label: t("参数", "Arguments"), empty: true, hint: t("留空即可。", "Leave empty.") },
            { label: t("环境变量", "Environment"), empty: true, hint: optionalEnvHint },
          ];
        case "antigravity":
          return [
            { label: t("服务名称", "Server name"), value: "protoorigin", copy: true, mono: true },
            { label: t("传输方式", "Transport"), choice: ["STDIO", "HTTP / SSE"] },
            cmdRow(t("启动命令 (command)", "Command")),
            { label: t("参数 (args)", "Args"), empty: true, hint: t("留空数组 [] 即可。", "Keep empty array [].") },
            { label: t("环境变量 (env)", "Env"), empty: true, hint: optionalEnvHint },
          ];
        case "cursor":
          return [
            { label: t("Name", "Name"), value: "protoorigin", copy: true, mono: true },
            { label: t("Type", "Type"), choice: ["command (stdio)", "sse"] },
            cmdRow(t("Command", "Command")),
            { label: t("Env", "Env"), empty: true, hint: optionalEnvHint },
          ];
        default:
          return [
            { label: t("服务名称", "Server name"), value: "protoorigin", copy: true, mono: true },
            { label: t("传输类型", "Transport"), choice: ["STDIO", "HTTP / SSE"] },
            cmdRow(t("启动命令 (command)", "Command")),
            { label: t("参数 (args)", "Args"), empty: true, hint: t("无需额外参数，留空即可。", "Leave empty; no args needed.") },
            { label: t("环境变量 (env)", "Environment"), empty: true, hint: optionalEnvHint },
          ];
      }
    };

    const clients = {
      codex: {
        name: "Codex / ChatGPT",
        defaultView: "gui",
        guiEntry: t("Codex / ChatGPT：设置 → MCP 服务器 → 连接至自定义 MCP", "Codex / ChatGPT: Settings → MCP Servers → Connect to custom MCP"),
        fileEntry: t("配置文件：~/.codex/config.toml 或项目 .codex/config.toml", "Config file: ~/.codex/config.toml or project .codex/config.toml"),
        format: "TOML",
      },
      antigravity: {
        name: "Antigravity",
        defaultView: "gui",
        guiEntry: t("Antigravity：MCP 面板 → 添加自定义 MCP（STDIO）", "Antigravity: MCP panel → Add custom MCP (STDIO)"),
        fileEntry: t("配置文件：~/.gemini/antigravity/mcp_config.json", "Config file: ~/.gemini/antigravity/mcp_config.json"),
        token: t(
          "无需写入静态环境变量：一次配置后，在对话提示词中直接附上 ProtoOrigin 签发的临时授权码（auth_code）即可动态访问或安全转发。",
          "No static env token required: configure once, then pass a temporary auth_code directly in your prompt.",
        ),
      },
      deepseek_harness: {
        name: "DeepSeek Harness",
        defaultView: "file",
        format: "YAML",
        guiEntry: t("设置 → MCP 服务器 → 添加本地服务（stdio）", "Settings → MCP servers → Add a local server (stdio)"),
        fileEntry: t(
          "桌面版 ~/.dsh/profiles/desktop/cordis.patch.yml · Web 版 ~/.dsh/profiles/web/cordis.patch.yml",
          "Desktop ~/.dsh/profiles/desktop/cordis.patch.yml · Web ~/.dsh/profiles/web/cordis.patch.yml",
        ),
        token: t(
          "图形界面和 YAML 任选一种。使用文件时，将片段追加到当前配置的顶层列表，仅添加一次。自定义了 DSH_HOME 时请替换 ~/.dsh。可用 mcp__protoorigin__list_authorized_items 验证连接。",
          "Choose either Settings or YAML. Append the snippet once to the top-level list in the active profile. Replace ~/.dsh if DSH_HOME is set. Verify with mcp__protoorigin__list_authorized_items.",
        ),
      },
      cursor: {
        name: "Cursor",
        defaultView: "file",
        guiEntry: t("Cursor：Settings → Tools & Integrations → MCP → New MCP Server", "Cursor: Settings → Tools & Integrations → MCP → New MCP Server"),
        fileEntry: t("配置文件：项目 .cursor/mcp.json 或 ~/.cursor/mcp.json", "Config file: project .cursor/mcp.json or ~/.cursor/mcp.json"),
      },
      claude_desktop: {
        name: "Claude Desktop",
        defaultView: "file",
        guiEntry: t("Claude App：设置 → 开发者 → 编辑配置（打开 JSON）", "Claude App: Settings → Developer → Edit Config"),
        fileEntry: t(
          "macOS: ~/Library/Application Support/Claude/claude_desktop_config.json · Windows: %APPDATA%\\Claude\\claude_desktop_config.json",
          "macOS: ~/Library/Application Support/Claude/claude_desktop_config.json · Windows: %APPDATA%\\Claude\\claude_desktop_config.json",
        ),
        token: t(
          "无需修改环境变量或重启 Claude App：配置完成后，每次需要访问服务器或 API 时在提示词中附上临时授权码即可。",
          "No env vars or app restarts needed: paste your temporary auth_code in chat whenever you want Claude to access a server or API.",
        ),
      },
      claude: {
        name: "Claude Code",
        defaultView: "file",
        guiEntry: t("CLI 快捷接入或编辑项目根目录 .mcp.json", "CLI command or .mcp.json in the project root"),
        fileEntry: t("配置文件：项目根目录 .mcp.json", "Config file: .mcp.json in the project root"),
      },
      vscode: {
        name: "VS Code",
        defaultView: "file",
        guiEntry: t("命令面板运行「MCP: Add Server」选择 Command (stdio)", "Run “MCP: Add Server” and choose Command (stdio)"),
        fileEntry: t("配置文件：项目 .vscode/mcp.json 或用户 MCP 配置", "Config file: project .vscode/mcp.json or user MCP settings"),
        token: t("也可留空输入并在对话中动态传入临时授权码（auth_code）。", "You may also omit the env token and pass a temporary auth_code dynamically in chat."),
      },
      cherry: {
        name: "Cherry Studio",
        defaultView: "gui",
        guiEntry: t("设置 → MCP 服务器 → 添加服务器（或从 JSON 导入）", "Settings → MCP Servers → Add Server (or Import from JSON)"),
        fileEntry: t("设置 → MCP 服务器 → 添加 → 从 JSON 导入", "Settings → MCP Servers → Add → Import from JSON"),
        token: t(
          "导入后即可使用：支持在提示词中直接附带临时授权码，或在环境变量中配置默认 PROTOORIGIN_MCP_TOKEN。",
          "Ready after import: pass a temporary auth_code in prompts, or optionally set PROTOORIGIN_MCP_TOKEN as default.",
        ),
      },
      opencode: {
        name: "OpenCode 2",
        defaultView: "file",
        guiEntry: t("项目根目录 opencode.json / opencode.jsonc", "opencode.json or opencode.jsonc in project root"),
        fileEntry: t("配置文件：项目根目录 opencode.json 或 opencode.jsonc", "Config file: opencode.json or opencode.jsonc in the project root"),
      },
      generic: {
        name: t("通用 JSON", "Generic JSON"),
        defaultView: "file",
        guiEntry: t("任意支持本地 STDIO MCP 的 AI 客户端表单", "Any AI client form supporting local STDIO MCP"),
        fileEntry: t("将片段合并到客户端的 mcpServers 配置中", "Merge this snippet into the client’s mcpServers configuration"),
        token: t(
          "支持在提示词中直接传入临时授权码（auth_code），也支持通过环境变量 PROTOORIGIN_MCP_TOKEN 设置默认授权令牌。",
          "Supports per-call temporary auth_code in prompts as well as optional PROTOORIGIN_MCP_TOKEN env fallback.",
        ),
      },
    };
    const copyLabel = t("复制配置", "Copy config");
    connect.insertAdjacentHTML(
      "beforeend",
      `
      <p class="mcp-setup-intro muted">${h(t("选择你的 AI 客户端，可按图形界面逐项复制填写，或直接复制配置文件片段。连接时请保持 ProtoOrigin 运行并解锁当前协议库。", "Choose your AI client to copy fields one by one for GUI setup or paste a config snippet. Keep ProtoOrigin running with this vault unlocked."))}</p>
      <div class="mcp-prompt-tip">
        <strong>${h(t("推荐用法：一次接入，提示词按需附带临时授权码", "Recommended: configure once, pass a temporary auth_code in your prompt"))}</strong>
        <p class="muted">${h(t("可以说「用 run_task 检查测试服务器的运行时间和磁盘空间」。AI 可一次提交目标、要读取的非敏感字段和多条 SSH 命令或 HTTP 请求。本机负责定位和登录。常规容器、中间件、用户目录和 /opt 部署操作随清单确认，涉及系统安全或无法判断执行内容时另行复核。", "Try “Use run_task to check uptime and disk space on Staging Server.” The AI can submit one target, non-secret fields and multiple SSH commands or HTTP requests together. This device handles lookup and login. Routine container, middleware, home directory and /opt operations are approved with the task. Security-sensitive commands and unresolved execution need separate review."))}</p>
        <p class="muted">${h(t("也可以开启「按需审批」，不填授权码，由桌面端确认申请。开启元数据整理后，受信任客户端可以查询可见分类、整理分类和条目。", "Alternatively, enable on-demand approvals and leave the token blank to approve requests in the desktop app. Enable metadata organization to let trusted clients discover visible categories and organize categories and items."))}</p>
      </div>
      <div class="mcp-client-tabs" role="tablist" aria-label="${h(t("选择 MCP 客户端", "Choose MCP client"))}">
        ${Object.entries(clients).map(([id, client]) => `<button type="button" role="tab" data-client="${id}" id="mcp-client-${id}" aria-controls="mcp-client-config" aria-selected="false" tabindex="-1">${h(client.name)}</button>`).join("")}
      </div>
      <div id="mcp-client-config" role="tabpanel" tabindex="0">
        <div class="mcp-setup-bar">
          <p class="mcp-config-location"></p>
          <div class="mcp-view-switch" role="group" aria-label="${h(t("配置展示方式", "Setup display mode"))}">
            <button type="button" data-view="gui" aria-pressed="true">${h(t("图形界面填写", "GUI form"))}</button>
            <button type="button" data-view="file" aria-pressed="false">${h(t("配置文件片段", "Config file"))}</button>
          </div>
        </div>
        <div class="mcp-gui-panel"></div>
        <div class="mcp-file-panel" hidden>
          <div class="mcp-snippet">
            <div class="mcp-snippet-tools"><span class="mcp-format"></span>
              <button type="button" class="mcp-copy" disabled><span class="glyph" style="--glyph:url('icons/copy.png')" aria-hidden="true"></span><span>${h(copyLabel)}</span></button>
            </div>
            <pre class="mcp-config"><code></code></pre>
          </div>
        </div>
        <p class="mcp-token-note muted"></p>
        <div class="mcp-verify-strip">
          <span><strong>1</strong> ${h(t("保持本机 ProtoOrigin 已解锁", "Keep ProtoOrigin unlocked"))}</span>
          <span><strong>2</strong> ${h(t("保存后确认已识别 8 个工具", "Check that 8 tools are available"))}</span>
          <span><strong>3</strong> ${h(t("按需审批或使用临时授权码", "Use on-demand approval or a temporary code"))}</span>
        </div>
      </div>`,
    );
    const tablist = connect.querySelector('[role="tablist"]');
    const clientTabs = [...tablist.querySelectorAll('[role="tab"]')];
    const panel = connect.querySelector('[role="tabpanel"]');
    const locationEl = panel.querySelector(".mcp-config-location");
    const guiPanel = panel.querySelector(".mcp-gui-panel");
    const filePanel = panel.querySelector(".mcp-file-panel");
    const viewBtns = [...panel.querySelectorAll(".mcp-view-switch button")];
    const config = panel.querySelector(".mcp-config code");
    const copy = panel.querySelector(".mcp-copy");
    const copyText = copy.lastElementChild;
    let revision = 0;
    let selectedTab;
    let currentClientId = "codex";
    let currentView = "gui";

    const renderGuiGuide = (clientId) => {
      guiPanel.replaceChildren();
      const list = document.createElement("div");
      list.className = "mcp-gui-card";
      const rows = buildGuiRows(clientId);
      for (const item of rows) {
        const row = document.createElement("div");
        row.className = "mcp-gui-row";
        const head = document.createElement("div");
        head.className = "mcp-gui-label";
        head.innerHTML = `<span>${h(item.label)}</span>${item.optional ? `<em class="mcp-gui-tag">${h(t("可选", "Optional"))}</em>` : ""}`;
        const content = document.createElement("div");
        content.className = "mcp-gui-value";

        if (item.choice) {
          const pills = document.createElement("div");
          pills.className = "mcp-gui-choices";
          item.choice.forEach((choiceLabel, idx) => {
            const sp = document.createElement("span");
            sp.className = `mcp-gui-choice${idx === 0 ? " selected" : ""}`;
            sp.textContent = idx === 0 ? `✓ ${choiceLabel}` : choiceLabel;
            pills.append(sp);
          });
          content.append(pills);
        } else if (item.empty) {
          const emptyBadge = document.createElement("span");
          emptyBadge.className = "mcp-gui-empty";
          emptyBadge.textContent = t("留空（无需填写）", "Leave empty");
          content.append(emptyBadge);
        } else {
          const valBox = document.createElement("div");
          valBox.className = "mcp-gui-input-preview";
          const code = document.createElement("code");
          code.textContent = item.value || "";
          valBox.append(code);
          if (item.copy && item.value) {
            valBox.append(
              makeCopyButton(
                t("复制", "Copy"),
                item.value,
                t(`已复制${item.label}`, `Copied ${item.label}`),
              ),
            );
          }
          content.append(valBox);
        }

        if (item.hint) {
          const hint = document.createElement("p");
          hint.className = "muted mcp-gui-hint";
          hint.textContent = item.hint;
          content.append(hint);
        }
        row.append(head, content);
        list.append(row);
      }
      guiPanel.append(list);
    };

    const setSetupView = (viewMode) => {
      currentView = viewMode;
      const client = clients[currentClientId];
      guiPanel.hidden = viewMode !== "gui";
      filePanel.hidden = viewMode !== "file";
      for (const b of viewBtns) {
        b.setAttribute("aria-pressed", String(b.dataset.view === viewMode));
      }
      if (client) {
        locationEl.textContent = viewMode === "gui" ? client.guiEntry : client.fileEntry;
      }
    };

    for (const b of viewBtns) {
      b.addEventListener("click", () => setSetupView(b.dataset.view));
    }

    const selectClient = async (tab) => {
      const currentRevision = ++revision;
      selectedTab = tab;
      const id = tab.dataset.client;
      currentClientId = id;
      const client = clients[id];
      for (const other of clientTabs) {
        other.setAttribute("aria-selected", String(other === tab));
        other.tabIndex = other === tab ? 0 : -1;
      }
      panel.setAttribute("aria-labelledby", tab.id);
      renderGuiGuide(id);
      setSetupView(client.defaultView || "file");
      panel.querySelector(".mcp-format").textContent = client.format || "JSON";
      panel.querySelector(".mcp-token-note").textContent =
        client.token ||
        t(
          "可直接留空环境变量并在提示词中动态传入临时授权码（auth_code）；如需持久免输授权码，再配置 PROTOORIGIN_MCP_TOKEN。",
          "You can leave PROTOORIGIN_MCP_TOKEN unset and pass temporary auth_code dynamically in prompts, or set it as a persistent fallback.",
        );
      config.textContent = t("正在读取配置…", "Loading configuration…");
      copyText.textContent = copyLabel;
      copy.disabled = true;
      try {
        const snippet = await invoke("mcp_config", { client: id });
        if (!alive() || revision !== currentRevision) return;
        config.textContent = snippet;
        copy.disabled = false;
      } catch (err) {
        if (!alive() || revision !== currentRevision) return;
        config.textContent = t(
          "未能读取配置。再次选择此客户端可重试。",
          "Could not load the configuration. Select this client again to retry.",
        );
        error(err);
      }
    };
    tablist.addEventListener("click", (event) => {
      const tab = event.target.closest('[role="tab"]');
      if (tab) selectClient(tab);
    });
    tablist.addEventListener("keydown", (event) => {
      const index = clientTabs.indexOf(event.target);
      if (index < 0) return;
      const last = clientTabs.length - 1;
      const next = {
        ArrowLeft: index === 0 ? last : index - 1,
        ArrowRight: index === last ? 0 : index + 1,
        Home: 0,
        End: last,
      }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      clientTabs[next].focus();
      selectClient(clientTabs[next]);
    });
    copy.addEventListener("click", () =>
      run(async () => {
        const currentRevision = revision;
        await invoke("copy_mcp_config", { client: selectedTab.dataset.client });
        if (alive() && currentRevision === revision) {
          copyText.textContent = t("已复制", "Copied");
          ctx.toast(t("已复制接入配置", "Client configuration copied"));
        }
      }),
    );
    message(connect, t(
      "启用按需授权后，可留空授权码。已配置的有效授权码优先，扩大查询范围仍需单独审批。收到 pending 表示尚未执行，请用 get_approval_status 查询。",
      "With on-demand access, you may omit the code. Existing codes take priority. Expanded searches require approval. A pending operation has not run. Use get_approval_status."
    )).className = "muted";
    const setupTab = nav.querySelector('[aria-controls="mcp-setup"]');
    if (initialTab === "setup") {
      selectClient(clientTabs[0]);
    } else {
      setupTab.addEventListener("click", () => selectClient(clientTabs[0]), { once: true });
    }

    // ─── Tab 5: 访问记录 ───
    const auditSection = addPanel(t("访问记录", "Access log"), "activity");
    const auditHeader = document.createElement("div");
    auditHeader.className = "mcp-config-heading";
    message(
      auditHeader,
      t(
        "记录每次 MCP 调用时间、工具、目标摘要与结果（不含任何密码、令牌或正文内容）。",
        "Logs request time, tool, non-secret target summary and outcome (never stores secrets or bodies).",
      ),
    ).className = "muted";
    if (audits.length)
      auditHeader.append(
        button(t("清理访问记录", "Clear access log"), () =>
          confirmAction(
            t("清理访问记录", "Clear access log"),
            t("清除本机现有访问记录。", "Remove existing access records from this device."),
            t("清理", "Clear"),
            () => invoke("audit_clear", {}),
          ),
        ),
      );
    auditSection.append(auditHeader);
    const auditResultText = (res) =>
      ({
        ok: t("成功", "OK"),
        approved: t("已批准", "Approved"),
        reused: t("复用授权", "Reused"),
        denied: t("已拒绝", "Denied"),
        cooldown: t("拒绝冷却", "Cooldown"),
        pending: t("待审批", "Pending"),
        secret_isolated: t("密文已隔离", "Secret isolated"),
        locked: t("库已锁定", "Vault locked"),
        invalid: t("授权码无效", "Invalid code"),
        expired: t("已过期", "Expired"),
        revoked: t("已吊销", "Revoked"),
      paused: t("已暂停", "Paused"),
        inaccessible: t("超出范围", "Inaccessible"),
        forward_disabled: t("转发未开启", "Forward disabled"),
        host_blocked: t("域名拦截", "Host blocked"),
        timeout: t("执行超时", "Timeout"),
        invalid_request: t("参数无效", "Invalid request"),
        failed: t("执行失败", "Failed"),
      })[res] || res;
    if (!audits.length) {
      const empty = message(
        auditSection,
        t("尚无访问记录。客户端调用后会在这里显示结果。", "No requests yet. Client calls will appear here."),
      );
      empty.className = "mcp-empty muted";
    } else {
      const table = document.createElement("table");
      table.className = "connection-audit";
      table.innerHTML = `<thead><tr>${[t("时间", "Time"), t("授权编号", "Grant"), t("工具", "Tool"), t("目标摘要", "Target"), t("结果", "Result")].map((label) => `<th>${h(label)}</th>`).join("")}</tr></thead><tbody>${audits.map((a) => `<tr><td>${h(date(a.at))}</td><td><code title="${h(a.grant_id || "")}">${h(a.grant_id?.slice(0, 8) || "—")}</code></td><td><code>${h(a.tool)}</code></td><td><code>${h(a.detail || "—")}</code></td><td><span class="mcp-audit-badge ${a.result === "ok" ? "ok" : a.result === "secret_isolated" ? "warn" : "bad"}">${h(auditResultText(a.result))}</span></td></tr>`).join("")}</tbody>`;
      auditSection.append(table);
    }

    overview.hidden = initialTab === "setup";

    // ─── 签发授权码弹窗（按类型/字段统一配置 + 模式选择 + 顶部关闭按钮 + 固定底栏） ───
    function showGrant(grantOpts = {}) {
      const initScope =
        grantOpts.initialScope !== undefined ? grantOpts.initialScope : policy.type_scope;
      const initCats =
        grantOpts.initialCategories !== undefined ? grantOpts.initialCategories : policy.categories;
      modal(
        t("签发 MCP 临时授权码", "Issue MCP auth code"),
        ({ form, submit }) => {
          let chosenMode = forwardEnabled ? "forward" : "direct";
          let chosenMinutes = Number(ctx.status.preferences.grant_minutes ?? 10);
          if (![0, 5, 10, 60, 180, 1440].includes(chosenMinutes)) chosenMinutes = 10;

          // 1. 用途备注
          const labelInput = formField(
            form,
            t("授权备注（可选）", "Grant label (optional)"),
            "label",
            "text",
            "",
            false,
          );
          labelInput.placeholder = t("例如：Cursor 排查测试服务器 / Claude 调接口", "e.g. Cursor staging server ops");
          labelInput.maxLength = 80;

          // 2. 访问模式选择
          const modeBlock = document.createElement("div");
          modeBlock.className = "connection-field";
          const modeTitle = document.createElement("span");
          modeTitle.textContent = t("访问模式", "Access mode");
          const modeGrid = document.createElement("div");
          modeGrid.className = "mcp-mode-picker";
          const modeCards = [
            {
              id: "forward",
              title: t("安全转发（推荐）", "Secure forwarding (recommended)"),
              desc: t(
                "隔离所有敏感字段，AI 仅能通过终端代理执行 SSH / HTTP(S) 操作并接收脱敏结果。",
                "Isolates all secrets; AI invokes proxied SSH / HTTP(S) inside this terminal and receives redacted results.",
              ),
            },
            {
              id: "direct",
              title: t("直接读取", "Direct read"),
              desc: t(
                "AI 可按勾选范围直接读取凭据明文以自行登录或请求（若终端总开关已开启安全转发，密文仍会隔离）。",
                "AI reads authorized plaintext fields directly (if global terminal forwarding is ON, secrets remain isolated).",
              ),
            },
          ];
          const modeBtns = new Map();
          for (const mc of modeCards) {
            const cardBtn = document.createElement("button");
            cardBtn.type = "button";
            cardBtn.className = "mcp-mode-card";
            cardBtn.innerHTML = `<strong>${h(mc.title)}</strong><span>${h(mc.desc)}</span>`;
            cardBtn.addEventListener("click", () => {
              if (chosenMode === mc.id) return;
              chosenMode = mc.id;
              syncModeUI();
            });
            modeBtns.set(mc.id, cardBtn);
            modeGrid.append(cardBtn);
          }
          modeBlock.append(modeTitle, modeGrid);
          form.append(modeBlock);

          // 3. 授权期限快捷分段选择
          const durBlock = document.createElement("div");
          durBlock.className = "connection-field";
          const durTitle = document.createElement("span");
          durTitle.textContent = t("有效期限", "Duration");
          const durBar = document.createElement("div");
          durBar.className = "mcp-dur-pills";
          const durBtns = new Map();
          for (const [val, txt] of [
            [5, t("5 分钟", "5m")],
            [10, t("10 分钟", "10m")],
            [60, t("1 小时", "1h")],
            [180, t("3 小时", "3h")],
            [1440, t("24 小时", "24h")],
            [0, t("无限期", "Unlimited")],
          ]) {
            const b = document.createElement("button");
            b.type = "button";
            b.className = "mcp-cat-chip";
            b.textContent = txt;
            b.addEventListener("click", () => {
              chosenMinutes = val;
              for (const [k, btn] of durBtns)
                btn.setAttribute("aria-pressed", String(k === chosenMinutes));
            });
            b.setAttribute("aria-pressed", String(val === chosenMinutes));
            durBtns.set(val, b);
            durBar.append(b);
          }
          durBlock.append(durTitle, durBar);
          form.append(durBlock);

          // 4. 类型与字段范围选择器（默认带入已保存的统一策略）
          const scopeBlock = document.createElement("div");
          scopeBlock.className = "connection-field";
          const scopeHead = document.createElement("div");
          scopeHead.className = "mcp-scope-head-row";
          const scopeTitle = document.createElement("span");
          scopeTitle.textContent = t("本次授权的类型与字段范围", "Allowed types & fields for this auth code");
          const scopeCount = document.createElement("span");
          scopeCount.className = "muted mcp-scope-summary-text";
          scopeHead.append(scopeTitle, scopeCount);
          scopeBlock.append(scopeHead);
          message(scopeBlock, t("包含当前库内已有的匹配条目；后续从其他设备同步的新条目需单独确认。",
            "Covers matching items currently in this vault; future items synced from other devices require review.")).className = "muted";

          const updateScopeSummary = (st) => {
            const entries = Object.entries(st.typeScope);
            const totalFields = entries.reduce((sum, [, fs]) => sum + fs.length, 0);
            scopeCount.textContent = entries.length
              ? t(
                  `已选 ${entries.length} 个类型 · ${totalFields} 个字段`,
                  `${entries.length} type(s) · ${totalFields} field(s)`,
                )
              : t("尚未选择任何类型与字段", "No types/fields selected");
          };

          const editor = buildTypeScopeEditor({
            initialScope: initScope,
            initialCategories: initCats,
            forwardHint: chosenMode === "forward" || forwardEnabled,
            compact: true,
            onChange: updateScopeSummary,
          });
          updateScopeSummary(editor.state);
          scopeBlock.append(editor.el);
          form.append(scopeBlock);

          const approval = document.createElement("select");
          approval.className = "connection-input";
          approval.add(new Option(t("仅在本机确认", "Confirm locally"), ""));
          const approvalRow = document.createElement("label");
          approvalRow.className = "connection-field";
          approvalRow.append(t("确认方式", "Confirmation"), approval);
          const peers = new Map();
          approvalRow.append(button(t("选择已配对手机", "Select a paired phone"), async () => {
            const [devices, status] = await Promise.all([invoke("devices", {}), invoke("sync_status", {})]);
            peers.clear();
            approval.length = 1;
            for (const device of devices) {
              if (device.revoked || device.id === status.device_id || !device.sign_pk) continue;
              peers.set(device.id, device);
              approval.add(new Option(device.label + " · " + fpShort(device.fingerprint), device.id));
            }
            if (!peers.size) throw new Error(t("没有可用的联动设备，请检查配对及中继版本", "No paired phone available. Check pairing and relay version."));
            approval.selectedIndex = 1;
          }));
          form.append(approvalRow);

          // 5. 风险确认
          const acknowledge = document.createElement("label");
          acknowledge.className = "connection-check";
          const check = document.createElement("input");
          check.type = "checkbox";
          check.required = true;
          const warning = document.createElement("span");
          acknowledge.append(check, warning);
          form.append(acknowledge);

          const syncModeUI = () => {
            for (const [id, btn] of modeBtns) {
              btn.setAttribute("aria-pressed", String(id === chosenMode));
            }
            warning.textContent =
              chosenMode === "forward" || forwardEnabled
                ? t(
                    "我理解：AI 可在有效期内通过本机终端代为执行所选类型范围内的 SSH / HTTP(S) 操作；敏感凭据仅在终端内部使用且不暴露明文。",
                    "I understand: AI can invoke proxied SSH / HTTP(S) actions for the selected types within this duration; secrets stay isolated inside this terminal.",
                  )
                : t(
                    "我理解：直接读取模式下，所选类型与字段的明文凭据将返回给 AI 客户端，客户端可能将其发送至模型服务。",
                    "I understand: in direct mode, plaintext values of selected types and fields will be returned to the AI client.",
                  );
          };
          syncModeUI();

          submit(t("签发授权码", "Issue auth code"), async (close) => {
            if (!Object.keys(editor.state.typeScope).length) {
              throw new Error(
                t("请至少为一个条目类型勾选字段。", "Select fields for at least one item type."),
              );
            }
            const request = {
              type_scope: editor.state.typeScope,
              categories: editor.state.categories,
              mode: chosenMode,
              label: labelInput.value.trim(),
              minutes: chosenMinutes,
            };
            const peer = peers.get(approval.value);
            if (peer) {
              approval.disabled = true;
              message(form, t("请在手机「设备与联动」中核对并审批，90 秒后失效。", "Approve on your phone within 90 seconds."));
            }
            let grant;
            try {
              grant = peer
                ? await invoke("mcp_remote_issue", { peer, grant: request })
                : await invoke("mcp_issue", request);
            } finally {
              approval.disabled = false;
            }
            if (!alive()) return;
            close();
            showIssuedTokenModal(grant);
          });
        },
        { wide: true },
      );
    }

    function showIssuedTokenModal(grant) {
      modal(
        t("保存本次临时授权码", "Save your auth code"),
        ({ form, actions, dialog }) => {
          dialog.addEventListener(
            "close",
            () => {
              if (alive()) run(() => rerender({ tab: "grants" }));
            },
            { once: true },
          );
          const modeLabel =
            grant.mode === "forward" || forwardEnabled
              ? t("安全转发模式（密文隔离）", "Secure forwarding (secrets isolated)")
              : t("直接读取模式", "Direct read mode");
          const meta = document.createElement("p");
          meta.className = "sync-banner ok";
          meta.textContent = `${modeLabel} · ${t("授权编号", "ID")}: ${grant.id.slice(0, 8)} · ${t("到期", "Expires")}: ${grant.expires_at ? date(grant.expires_at) : t("无限期", "Unlimited")}`;
          form.append(meta);
          message(
            form,
            t(
              "可直接复制下方授权码粘贴到 AI 提示词中，也可稍后在「本机授权」列表卡片中一键复制；吊销后授权码将被立即清除。",
              "Copy the auth code below into your AI prompt, or copy it anytime from the Grants list while active; revoking wipes it immediately.",
            ),
          ).className = "muted";

          const token = document.createElement("input");
          token.type = "text";
          token.readOnly = true;
          token.className = "mcp-token-box";
          token.value = grant.token;
          token.setAttribute("aria-label", t("一次性授权码", "One-time auth code"));
          token.autocomplete = "off";
          token.addEventListener("focus", () => token.select());
          form.append(token);
          grant.token = "";

          actions.prepend(
            button(
              t("复制 AI 提示词模板", "Copy AI prompt snippet"),
              async () => {
                await invoke("copy_token", { token: token.value, prompt: true });
                if (alive())
                  ctx.toast(
                    t(
                      "已复制带授权码的提示词模板，30 秒后按条件清理剪贴板。",
                      "Copied prompt snippet with auth code. Clipboard auto-clears after 30s.",
                    ),
                  );
              },
            ),
          );
          actions.prepend(
            button(
              t("复制授权码", "Copy auth code"),
              async () => {
                await invoke("copy_token", { token: token.value });
                if (alive())
                  ctx.toast(
                    t(
                      "已复制授权码，剪贴板将在 30 秒后按条件清理。",
                      "Auth code copied. Clipboard will clear after 30s if unchanged.",
                    ),
                  );
              },
              "primary",
            ),
          );
        },
      );
    }
  }
}
