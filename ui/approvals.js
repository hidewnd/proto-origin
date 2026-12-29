// 本文件只负责展示和收集选择。时限、可选范围、最终决定由桌面核心校验。
import { IMPORT_TOOL, mountFileReview } from "./file-import.js";

const DEFAULT_POLICY = {
  enabled: false,
  ask_metadata: false,
  allow_organize: false,
  allow_notes: false,
  allow_import: false,
  import_roots: [],
  supplement: false,
  restore_after_unlock: false,
  exclude_types: [],
  exclude_categories: [],
  exclude_items: [],
  hidden: ["notes"],
  metadata_minutes: 15,
  read_minutes: 0,
  ssh_minutes: 15,
  http_minutes: 15,
  ssh_all: true,
  http_scope: "method",
  wait_seconds: 15,
  expires_seconds: 90,
  cooldown_seconds: 60,
  phone: null,
};

const POLICY_KEYS = Object.keys(DEFAULT_POLICY);
const BOOL_KEYS = POLICY_KEYS.filter((key) => typeof DEFAULT_POLICY[key] === "boolean");
const LIST_KEYS = POLICY_KEYS.filter((key) => Array.isArray(DEFAULT_POLICY[key]));
const NUM_RULES = {
  metadata_minutes: [0, 60],
  read_minutes: [0, 15],
  ssh_minutes: [0, 60],
  http_minutes: [0, 60],
  wait_seconds: [1, 30],
  expires_seconds: [10, 120],
  cooldown_seconds: [1, 3600],
};

function labels(t) {
  return {
    once: t("仅本次", "Once"),
    exact: t("仅相同操作", "Same operation"),
    metadata: t("允许范围内的元数据", "Visible metadata"),
    fields: t("仅已选字段", "Requested fields only"),
    method: t("同站点相同方法", "Same origin and method"),
    site: t("同站点所有请求（含删除）", "All requests on this origin, including DELETE"),
    server: t("当前服务器的基础查询", "Basic queries on this server"),
    read_fields: t("读取明文", "Read plaintext"),
    [IMPORT_TOOL]: t("本地文件导入", "Local file import"),
    run_task: t("任务审批", "Task approval"),
    forward_ssh: t("SSH 转发", "SSH forwarding"),
    elevation: t("SSH 提权", "SSH elevation"),
    review: t("SSH 命令复核", "SSH command review"),
    command: t("SSH 命令", "SSH command"),
    forward_http: t("HTTP 转发", "HTTP forwarding"),
    list_authorized_items: t("查询元数据", "Metadata search"),
  };
}

function formatCooldown(seconds, t) {
  if (seconds >= 60 && seconds % 60 === 0) {
    const mins = seconds / 60;
    return t(`${mins} 分钟`, `${mins} min`);
  }
  return t(`${seconds} 秒`, `${seconds} s`);
}

function formatLeft(expires, t) {
  const left = Math.max(0, expires - Math.floor(Date.now() / 1000));
  if (left === 0) return t("即将过期", "Expiring");
  const mins = Math.floor(left / 60);
  const secs = left % 60;
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    return t(`剩余 ${hrs} 小时 ${mins % 60} 分`, `${hrs}h ${mins % 60}m left`);
  }
  if (mins > 0) {
    return t(`剩余 ${mins} 分 ${String(secs).padStart(2, "0")} 秒`, `${mins}m ${String(secs).padStart(2, "0")}s left`);
  }
  return t(`剩余 ${secs} 秒`, `${secs}s left`);
}

function normalizeForCompare(v) {
  const sorted = (arr) => [...new Set(Array.isArray(arr) ? arr : [])].sort();
  return JSON.stringify({
    ...Object.fromEntries(BOOL_KEYS.map((key) => [key, Boolean(v[key])])),
    ...Object.fromEntries(LIST_KEYS.map((key) => [key, sorted(v[key])])),
    ...Object.fromEntries(Object.keys(NUM_RULES).map((key) => [key, Number(v[key])])),
    http_scope: v.http_scope,
    phone: v.phone?.id || null,
  });
}

function toolPill(row, names, esc) {
  let label = names[row.tool] || row.tool;
  let tone = row.tool === "read_fields" ? "bad" : ["forward_ssh", "forward_http"].includes(row.tool) ? "ok" : "neutral";
  if (row.command_review) {
    const routine = row.details?.separate === false;
    label = row.elevation ? names.elevation : routine ? names.command : names.review;
    tone = routine ? "ok" : "bad";
  }
  return `<span class="demand-tool-pill is-${tone}">${esc(label)}</span>`;
}

// 清单和单条命令共用后端给出的分类。是否另行确认、是否代填都由桌面核心决定。
function sshReviews(t) {
  const title = t("确认 SSH 命令", "Confirm SSH command");
  return {
    standard: { label: t("常规命令", "Standard command"), tone: "neutral", title },
    container: { label: t("容器操作", "Container operation"), tone: "neutral", title },
    middleware: { label: t("中间件操作", "Middleware operation"), tone: "neutral", title },
    deployment: { label: t("部署目录", "Deployment directory"), tone: "neutral", title },
    home: { label: t("用户目录", "User directory"), tone: "neutral", title },
    security: {
      label: t("系统安全操作", "Security-sensitive operation"),
      tone: "danger",
      title: t("复核系统安全操作", "Review security-sensitive operation"),
      warning: t(
        "此操作涉及受保护的资源或系统设置。请核对目标、账号和影响范围。",
        "This operation involves protected resources or system settings. Check the target, account, and scope.",
      ),
    },
    dynamic: {
      label: t("动态执行", "Dynamic execution"),
      tone: "danger",
      title: t("复核动态命令", "Review dynamic command"),
      warning: t(
        "实际执行的程序或参数由运行时决定。请核对输入来源和命令内容。",
        "The program or arguments are determined at runtime. Check the input source and command.",
      ),
    },
    script: {
      label: t("脚本执行", "Script execution"),
      tone: "danger",
      title: t("确认执行脚本", "Confirm script execution"),
      warning: t(
        "脚本可能执行其他命令。请核对脚本来源、内容和参数。",
        "Scripts can run other commands. Check the source, contents, and arguments.",
      ),
    },
    sudo_password: {
      label: t("sudo 提权", "sudo elevation"),
      tone: "danger",
      title: t("确认 sudo 提权与密码代填", "Confirm sudo and password use"),
      allow: t("仅本次允许提权和代填", "Allow sudo and password once"),
      warning: t(
        "请核对服务器、账号和命令。仅在受信服务器上允许 sudo 使用登录密码。",
        "Check the account and command. Allow password use only on a trusted server.",
      ),
    },
    elevated: {
      label: t("SSH 提权", "SSH elevation"),
      tone: "danger",
      title: t("确认 SSH 提权", "Confirm SSH elevation"),
      allow: t("仅本次允许提权", "Allow elevation once"),
      warning: t(
        "此命令可能以 root 或其他用户身份执行，请核对服务器、账号和完整命令。",
        "This command may run as root or another user. Check the server, account, and full command.",
      ),
    },
    missing_account: {
      label: t("未指定账号", "No explicit user"),
      tone: "danger",
      title: t("确认 SSH 登录身份", "Confirm SSH login identity"),
      warning: t(
        "服务器条目未填写用户名，或本次授权未包含用户名。请核对实际登录账号和完整命令。",
        "The server entry or this grant omits the username. Check the actual SSH login and full command.",
      ),
    },
    unverified: {
      label: t("语法未完整解析", "Incomplete shell parse"),
      tone: "danger",
      title: t("确认 SSH 命令", "Confirm SSH command"),
      warning: t(
        "无法完整解析 Shell 语法。请核对引号、重定向和完整命令。",
        "The shell syntax could not be fully parsed. Check the quotes, redirections, and full command.",
      ),
    },
  };
}

async function copyTextInDialog(dialog, text) {
  if (!text) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // 系统剪贴板不可用时退回 dialog 内临时文本框，避免被 showModal() top-layer 拦截。
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.readOnly = true;
  area.style.position = "fixed";
  area.style.opacity = "0";
  area.style.pointerEvents = "none";
  dialog.append(area);
  area.focus();
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } finally {
    area.remove();
  }
  return ok;
}

function renderCodePanel({ index, label, text, tone = "neutral", prompt = "$", t, esc }) {
  const raw = String(text ?? "").replace(/\r\n/g, "\n");
  const lines = raw.split("\n");
  const isMulti = lines.length > 1;
  const gutterDigits = Math.max(2, String(lines.length).length);
  const statText = isMulti
    ? t(`${lines.length} 行`, `${lines.length} lines`)
    : t("单行", "1 line");
  const statDetail =
    raw.length > 200 ? ` · ${raw.length} ${t("字符", "chars")}` : "";
  const defaultExpandable = lines.length > 6 || raw.length > 260;
  const showPrompt = !isMulti && prompt === "$";
  const lineRows = lines
    .map(
      (line, idx) =>
        `<div class="demand-cmd-line"><span class="demand-cmd-ln${showPrompt ? " is-prompt" : ""}" aria-hidden="true">${showPrompt ? esc(prompt) : idx + 1}</span><span class="demand-cmd-code">${esc(line)}</span></div>`,
    )
    .join("");
  const cueText = t(
    `向下滚动或点击「展开」查看全部 ${lines.length} 行`,
    `Scroll or expand to view all ${lines.length} lines`,
  );
  return {
    raw,
    html: `
      <div class="demand-cmd-panel is-${esc(tone)}" data-cmd-panel="${index}" data-lines="${lines.length}">
        <div class="demand-cmd-head">
          <div class="demand-cmd-title">
            <span class="demand-cmd-dot" aria-hidden="true"></span>
            <span class="demand-cmd-label">${esc(label)}</span>
            <span class="demand-cmd-stat">${esc(statText + statDetail)}</span>
          </div>
          <div class="demand-cmd-tools">
            <button type="button" class="demand-cmd-btn" data-cmd-wrap aria-pressed="true">${esc(t("换行", "Wrap"))}</button>
            <button type="button" class="demand-cmd-btn" data-cmd-expand aria-pressed="false"${defaultExpandable ? "" : " hidden"}>${esc(t("展开", "Expand"))}</button>
            <button type="button" class="demand-cmd-btn" data-cmd-copy="${index}"><span class="glyph" style="--glyph:url('icons/copy.png')" aria-hidden="true"></span><span data-copy-label>${esc(t("复制", "Copy"))}</span></button>
          </div>
        </div>
        <div class="demand-cmd-body" dir="ltr" data-wrap="true" style="--ln-ch:${gutterDigits}ch">${lineRows}</div>
        <button type="button" class="demand-cmd-cue" data-cmd-cue hidden>${esc(cueText)}</button>
      </div>`,
  };
}

function formatPreviewScalar(value) {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  return JSON.stringify(value);
}

function httpMethodTone(method) {
  const m = String(method || "").toUpperCase();
  if (m === "DELETE") return "danger";
  if (m === "POST" || m === "PUT" || m === "PATCH") return "warn";
  return "ok";
}

function sshTarget(d, { t, esc }) {
  const keyLabel = d.key_name || (d.login === "key" ? t("内嵌私钥", "Inline key") : t("密码登录", "Password login"));
  return `
    <div class="demand-overview-target">
      <span class="glyph demand-target-icon" style="--glyph:url('icons/server.png')" aria-hidden="true"></span>
      <strong class="demand-target-name">${esc(d.item_name)}</strong>
      <span class="demand-endpoint" dir="ltr"><span class="demand-endpoint-user">${esc(d.username)}</span><span class="demand-endpoint-sep">@</span><span class="demand-endpoint-host">${esc(d.host)}:${esc(d.port)}</span></span>
      <span class="demand-key-chip"><span class="glyph" style="--glyph:url('icons/${d.login === "password" ? "safe" : "rsa"}.png')" aria-hidden="true"></span><span>${esc(keyLabel)}</span></span>
    </div>`;
}

function renderRequestPreview(req, { t, esc, kinds }) {
  const codeBlocks = [];
  const d = req.details;
  const pushCode = (opts) => {
    const block = renderCodePanel({ ...opts, index: codeBlocks.length, t, esc });
    codeBlocks.push(block.raw);
    return block.html;
  };
  const badge = (text, tone = "neutral") =>
    `<span class="demand-badge is-${esc(tone)}">${esc(text)}</span>`;

  const renderHttp = (d, { inline = false } = {}) => {
    const methodTone = httpMethodTone(d.method);
    const fieldChips = d.fields
      .map(
        (f) =>
          `<span class="demand-kv-chip is-mono" dir="ltr">${esc(f.location)} → ${esc(f.field)}</span>`,
      )
      .join("");
    const queryChips = d.query
      .map(
        (q) =>
          `<span class="demand-kv-chip is-mono" dir="ltr">${esc(q.key)} = ${esc(formatPreviewScalar(q.value))}</span>`,
      )
      .join("");
    const headerChips = d.headers
      .map((hName) => `<span class="demand-kv-chip is-mono" dir="ltr">${esc(hName)}</span>`)
      .join("");
    const rows = [];
    if (d.item_name) {
      rows.push(`<dt>${esc(t("目标条目", "Target"))}</dt><dd>${esc(d.item_name)}</dd>`);
    }
    rows.push(`<dt>${esc(t("认证注入", "Auth"))}</dt><dd><div class="demand-chip-list">${badge(d.auth_mode)}${fieldChips}</div></dd>`);
    if (queryChips) {
      rows.push(`<dt>${esc(t("查询参数", "Query"))}</dt><dd><div class="demand-chip-list">${queryChips}</div></dd>`);
    }
    if (headerChips) {
      rows.push(`<dt>${esc(t("请求头", "Headers"))}</dt><dd><div class="demand-chip-list">${headerChips}</div></dd>`);
    }
    const httpLine = `
      <div class="demand-http-line" dir="ltr">
        <span class="demand-method-badge is-${esc(methodTone)}">${esc(d.method)}</span>
        <span class="demand-http-url"><span class="demand-http-origin">${esc(d.origin)}</span><strong class="demand-http-path">${esc(d.path)}</strong></span>
      </div>`;
    const kvHtml = rows.length ? `<dl class="demand-kv-grid">${rows.join("")}</dl>` : "";
    let bodyHtml = "";
    if (d.body !== null) {
      const bodyText =
        typeof d.body === "string" ? d.body : JSON.stringify(d.body, null, 2);
      bodyHtml = pushCode({
        label: t("请求体", "REQUEST BODY"),
        text: bodyText,
        tone: "neutral",
        prompt: "1",
      });
    }
    if (inline) {
      return `<div class="demand-task-http">${httpLine}${kvHtml}${bodyHtml}</div>`;
    }
    const overview = `
      <div class="demand-overview">
        ${httpLine}
        ${kvHtml}
      </div>`;
    return `<div class="demand-preview">${overview}${bodyHtml}</div>`;
  };

  if (d?.kind === "import") {
    return { html: "<div data-file-review></div>", codeBlocks };
  }

  const reasons = {
    administrator: t("管理员账号登录", "Administrator login"),
    switch_user: t("提权或切换身份", "Privilege or identity change"),
    missing_account: t("未指定账号", "No explicit user"),
    accounts: t("系统账号管理", "System account management"),
    permissions: t("修改访问权限", "Access permission change"),
    system_control: t("系统服务、网络或设备管理", "System services, network, or devices"),
    system_path: t("受保护的系统路径", "Protected system path"),
    credentials: t("凭据或认证配置", "Credentials or authentication settings"),
    host_access: t("容器访问宿主机", "Container access to host"),
    middleware_access: t("中间件授权或管理操作", "Middleware access or administration"),
    remote: t("连接其他主机", "Connection to another host"),
    dynamic_command: t("动态执行", "Dynamic execution"),
    dynamic_path: t("目标路径由运行时决定", "Target path determined at runtime"),
    inline_script: t("内联或输入脚本", "Inline or input script"),
    shell_syntax: t("语法未完整解析", "Incomplete shell parse"),
  };

  if (d?.kind === "task") {
    const { ssh, steps } = d;
    const reviews = steps.filter((step) => step.separate).length;
    const target = ssh
      ? sshTarget(ssh, { t, esc })
      : `<div class="demand-overview-target"><span class="glyph demand-target-icon" style="--glyph:url('icons/safe.png')" aria-hidden="true"></span><strong class="demand-target-name">${esc(d.item_name)}</strong></div>`;
    const rows = steps.map((step, index) => {
      let content;
      if (step.kind === "ssh") {
        const info = kinds[step.review] || kinds.unverified;
        const label = step.review === "sudo_password"
          ? t("sudo 密码代填", "sudo password")
          : reasons[step.reasons?.[0]] || info.label;
        const review = step.review
          ? badge(step.separate ? `${label} · ${t("另行确认", "Separate approval")}` : label, info.tone)
          : "";
        content = `<div class="demand-task-command"><code dir="ltr">${esc(step.command)}</code>${review}</div>`;
      } else if (step.kind === "read_fields") {
        content = `<div class="demand-task-read">
          <div class="demand-task-read-head">
            <strong>${esc(t("向 AI 返回明文", "Return plaintext to AI"))}</strong>
            ${badge(t(`${step.fields.length} 个字段`, `${step.fields.length} field(s)`), "warn")}
          </div>
          <div class="demand-chip-list">
            ${step.fields.map((key) => `<span class="demand-kv-chip is-mono" dir="ltr">${esc(key)}</span>`).join("")}
          </div>
        </div>`;
      } else {
        content = renderHttp(step, { inline: true });
      }
      return `<li><span class="demand-task-index">${index + 1}</span>${content}</li>`;
    }).join("");
    const note = reviews
      ? t(`其中 ${reviews} 条命令需要单独确认。全部获批后按顺序执行，任一步失败即停止。`, `${reviews === 1 ? "One command needs" : reviews + " commands need"} separate approval. After all approvals, steps run in order and stop on failure.`)
      : t("仅按清单顺序执行一次，任一步失败即停止。", "Run these steps once, in order. Stop on failure.");
    return {
      html: `<div class="demand-preview">
        <div class="demand-overview">
          <strong class="demand-task-goal">${esc(d.goal)}</strong>
          ${target}
          ${ssh ? `<span class="muted">${esc(t("由本机使用登录凭据，密码和私钥不会发给 AI。", "This device handles login. Passwords and private keys stay out of AI responses."))}</span>` : ""}
        </div>
        <div class="demand-task-caption">
          <strong>${esc(t(`共 ${steps.length} 步`, steps.length === 1 ? "1 step" : `${steps.length} steps`))}</strong>
          <span>${esc(note)}</span>
        </div>
        <ol class="demand-task-steps">${rows}</ol>
      </div>`,
      codeBlocks,
    };
  }

  if (d?.kind === "ssh") {
    const info = kinds[d.review] || kinds.unverified;
    let tone = info.tone;
    let badges;
    if (d.review === "none") {
      tone = "ok";
      badges = [badge(t("基础查询", "Basic query"), tone), badge(t("标准 PATH", "Standard PATH"))];
    } else if (d.review === "access_first") {
      tone = "warn";
      badges = [
        badge(t("第一步：SSH 访问", "Step 1: SSH access"), tone),
        badge(t("命令将另行确认", "Command confirmed separately")),
      ];
    } else {
      badges = [
        badge(info.label, tone),
        badge(t("仅本次", "Once only")),
        req.sudo_password
          ? badge(t("按需代填密码一次", "Password autofill once"), "warn")
          : badge(t("不代填密码", "No autofill")),
      ];
    }
    const signals = [...(d.scopes || []).map((key) => kinds[key]?.label), ...(d.reasons || []).map((key) => reasons[key])]
      .filter((label) => label && label !== info.label);
    const overview = `
      <div class="demand-overview">
        ${d.goal ? `<strong class="demand-task-goal">${esc(t(`第 ${d.step}/${d.total} 步`, `Step ${d.step}/${d.total}`))} · ${esc(d.goal)}</strong>` : ""}
        ${sshTarget(d, { t, esc })}
        <div class="demand-overview-badges">${badges.join("")}</div>
        ${signals.length ? `<span class="muted">${esc(signals.join(" · "))}</span>` : ""}
      </div>`;
    const cmdHtml = pushCode({
      label: t("待执行命令", "COMMAND"),
      text: d.command,
      tone,
      prompt: "$",
    });
    return {
      html: `<div class="demand-preview">${overview}${cmdHtml}</div>`,
      codeBlocks,
    };
  }

  if (d?.kind === "http") {
    return { html: renderHttp(d), codeBlocks };
  }

  if (d?.kind === "read_fields") {
    const fields = Array.isArray(d.fields) ? d.fields : [];
    const chips = fields
      .map((f) => `<span class="demand-kv-chip is-mono is-danger" dir="ltr">${esc(f)}</span>`)
      .join("");
    const overview = `
      <div class="demand-overview">
        <div class="demand-overview-target">
          <span class="glyph demand-target-icon" style="--glyph:url('icons/token.png')" aria-hidden="true"></span>
          <strong class="demand-target-name">${esc(d.item_name)}</strong>
          ${badge(t("读取明文", "Plaintext read"), "danger")}
          ${badge(t(`${fields.length} 个字段`, `${fields.length} field(s)`), "neutral")}
        </div>
        <div class="demand-chip-list">${chips}</div>
      </div>`;
    return { html: `<div class="demand-preview">${overview}</div>`, codeBlocks };
  }

  if (d?.kind === "metadata") {
    const modeTitle = {
      expand: t("扩大授权码查询范围", "Expand code search scope"),
      with_categories: t("查询元数据与全部分类目录（含空分类）", "Metadata and all visible categories"),
      standard: t("查询元数据", "Metadata search"),
    }[d.mode] || t("查询元数据", "Metadata search");
    const modeTone = d.mode === "expand" ? "warn" : "neutral";
    const anyLabel = `<span class="demand-kv-any">${esc(t("全部", "Any"))}</span>`;
    const filterVal = (v) =>
      v ? `<span class="demand-kv-chip is-mono" dir="ltr">${esc(v)}</span>` : anyLabel;
    const overview = `
      <div class="demand-overview">
        <div class="demand-overview-target">
          <span class="glyph demand-target-icon" style="--glyph:url('icons/search.png')" aria-hidden="true"></span>
          <strong class="demand-target-name">${esc(modeTitle)}</strong>
          ${d.mode === "expand" ? badge(t("仅本次", "Once only"), modeTone) : ""}
        </div>
        <dl class="demand-kv-grid">
          <dt>${esc(t("关键词", "Query"))}</dt><dd>${filterVal(d.query)}</dd>
          <dt>${esc(t("分类", "Category"))}</dt><dd>${filterVal(d.category)}</dd>
          <dt>${esc(t("类型", "Type"))}</dt><dd>${filterVal(d.item_type)}</dd>
        </dl>
      </div>`;
    return { html: `<div class="demand-preview">${overview}</div>`, codeBlocks };
  }

  // 向后兼容旧格式响应（无结构化 details 时直接呈现完整摘要）。
  return {
    html: `<div class="demand-preview">${pushCode({
      label: t("请求摘要", "REQUEST DETAILS"),
      text: req.summary,
      tone: "neutral",
      prompt: "1",
    })}</div>`,
    codeBlocks,
  };
}

function wirePreviewControls(dialog, codeBlocks, t, onResize) {
  dialog.querySelectorAll("[data-cmd-panel]").forEach((panel) => {
    const idx = Number(panel.dataset.cmdPanel);
    const bodyEl = panel.querySelector(".demand-cmd-body");
    const wrapBtn = panel.querySelector("[data-cmd-wrap]");
    const expandBtn = panel.querySelector("[data-cmd-expand]");
    const copyBtn = panel.querySelector("[data-cmd-copy]");
    const cueBtn = panel.querySelector("[data-cmd-cue]");
    const lineCount = Number(panel.dataset.lines || 1);
    let copyTimer = null;

    const syncOverflow = () => {
      if (!bodyEl.isConnected) return;
      const overflowing = bodyEl.scrollHeight - bodyEl.clientHeight > 6;
      const atBottom = bodyEl.scrollTop + bodyEl.clientHeight >= bodyEl.scrollHeight - 6;
      if (overflowing && expandBtn.hidden) expandBtn.hidden = false;
      const expanded = panel.classList.contains("is-expanded");
      if (cueBtn) {
        cueBtn.hidden = !(overflowing && !atBottom && !expanded);
        if (!cueBtn.hidden) {
          cueBtn.textContent = t(
            `向下滚动或点击「展开」查看全部 ${lineCount} 行`,
            `Scroll or expand to view all ${lineCount} lines`,
          );
        }
      }
    };

    const toggleExpand = () => {
      const next = !panel.classList.contains("is-expanded");
      panel.classList.toggle("is-expanded", next);
      dialog.classList.toggle("is-expanded", Boolean(dialog.querySelector("[data-cmd-panel].is-expanded")));
      expandBtn.setAttribute("aria-pressed", String(next));
      expandBtn.textContent = next ? t("收起", "Collapse") : t("展开", "Expand");
      requestAnimationFrame(syncOverflow);
      onResize?.(dialog);
    };

    wrapBtn.addEventListener("click", () => {
      const next = bodyEl.dataset.wrap !== "true";
      bodyEl.dataset.wrap = String(next);
      wrapBtn.setAttribute("aria-pressed", String(next));
      requestAnimationFrame(syncOverflow);
      onResize?.(dialog);
    });
    expandBtn.addEventListener("click", toggleExpand);
    if (cueBtn) {
      cueBtn.addEventListener("click", () => {
        if (!panel.classList.contains("is-expanded")) toggleExpand();
      });
    }
    bodyEl.addEventListener("scroll", syncOverflow, { passive: true });
    copyBtn.addEventListener("click", async () => {
      const ok = await copyTextInDialog(dialog, codeBlocks[idx] ?? "");
      const labelEl = copyBtn.querySelector("[data-copy-label]");
      if (!labelEl || !copyBtn.isConnected) return;
      clearTimeout(copyTimer);
      copyBtn.classList.toggle("is-copied", ok);
      labelEl.textContent = ok ? t("已复制", "Copied") : t("复制失败", "Failed");
      copyTimer = setTimeout(() => {
        if (!copyBtn.isConnected) return;
        copyBtn.classList.remove("is-copied");
        labelEl.textContent = t("复制", "Copy");
      }, 1500);
    });
    requestAnimationFrame(syncOverflow);
  });
}

export function renderDemandSettings({
  addPanel,
  policy,
  items,
  types,
  categories,
  t,
  h,
  invoke,
  button,
  rerender,
  toast,
  trackInterval,
  alive,
  run,
  date,
  showApproval,
  activateTab,
  setTabBadge,
}) {
  const names = labels(t);
  const panel = addPanel(t("按需授权", "On demand"), "demand");
  const active = addPanel(t("当前授权", "Current access"), "access");
  const p = { ...DEFAULT_POLICY, ...(policy.on_demand || {}) };
  const forwardEnabled = Boolean(policy.forward?.enabled);
  const typeMap = new Map(types);
  const categoryMap = new Map(categories);
  const baselineSignature = normalizeForCompare(p);
  // 隐藏项保留服务端已有但当前未展示在界面中的 ID，避免保存时静默丢失。
  const hiddenPresets = [
    ["name", t("名称", "Name")],
    ["alias", t("别名", "Alias")],
    ["category", t("分类", "Category")],
    ["notes", t("备注", "Notes")],
    ["host", t("主机地址", "Host")],
    ["port", t("端口", "Port")],
    ["username", t("用户名", "Username")],
    ["protocol", t("协议", "Protocol")],
    ...["url", "website", "service", "engine", "database", "account", "issuer", "ssid", "product"].map(
      (k) => [k, k],
    ),
  ];
  const groupDefs = [
    ["exclude_types", t("排除凭据类型", "Exclude types"), types],
    ["exclude_categories", t("排除分类", "Exclude categories"), categories],
    ["hidden", t("隐藏元数据字段", "Hide metadata fields"), hiddenPresets],
  ];
  const itemIdsShown = new Set(items.map((i) => i.id));
  const extraHiddenIds = {
    exclude_types: p.exclude_types.filter((id) => !types.some(([tid]) => tid === id)),
    exclude_categories: p.exclude_categories.filter((id) => !categories.some(([cid]) => cid === id)),
    exclude_items: p.exclude_items.filter((id) => !itemIdsShown.has(id)),
    hidden: p.hidden.filter((id) => !hiddenPresets.some(([fid]) => fid === id)),
  };

  const form = document.createElement("form");
  form.className = "connection-form demand-form";
  form.noValidate = true;

  const limitDefs = [
    {
      key: "metadata_minutes",
      title: t("元数据查询", "Metadata"),
      max: 60,
      presets: [0, 5, 15, 30, 60],
      hint: t("允许短时复用非敏感元数据搜索", "Reuse non-sensitive metadata searches"),
    },
    {
      key: "read_minutes",
      title: t("明文读取", "Plaintext"),
      max: 15,
      presets: [0, 5, 10, 15],
      hint: forwardEnabled
        ? t("全局安全转发已开启，敏感明文已被隔离", "Global forwarding isolates secrets")
        : t("最长 15 分钟，建议保持 0（仅本次）", "Max 15 min; 0 (once) recommended"),
      isolated: forwardEnabled,
    },
    {
      key: "ssh_minutes",
      title: "SSH",
      max: 60,
      presets: [0, 5, 15, 30, 60],
      hint: t("控制单次 SSH 审批可复用的最长时长", "Max reuse duration for SSH approvals"),
    },
    {
      key: "http_minutes",
      title: "HTTP",
      max: 60,
      presets: [0, 5, 15, 30, 60],
      hint: t("控制单次 HTTP 审批可复用的最长时长", "Max reuse duration for HTTP approvals"),
    },
  ];

  const httpScopeDefs = [
    {
      key: "exact",
      title: t("仅相同操作", "Same operation"),
      desc: t("仅复用完全一致的请求路径与参数", "Only identical request path and parameters"),
      tag: t("最严格", "Strictest"),
    },
    {
      key: "method",
      title: t("同站点相同方法", "Same origin & method"),
      desc: t("允许同源下相同 HTTP 方法的请求", "Same origin with matching HTTP method"),
      tag: t("推荐", "Recommended"),
    },
    {
      key: "site",
      title: t("同站点所有请求（含删除）", "All requests on origin"),
      desc: t("包含 DELETE 等高风险写操作", "Includes DELETE and other write actions"),
      tag: t("高风险", "High risk"),
      warn: true,
    },
  ];

  const switchRow = (key, title, desc, checked) => `
    <label class="mcp-switch-row demand-switch-row">
      <div><strong>${h(title)}</strong><p class="muted">${h(desc)}</p></div>
      <input type="checkbox" class="ef-switch" name="${key}" ${checked ? "checked" : ""}>
    </label>`;

  const renderRuleCard = ([key, title, pairs]) => {
    const selected = p[key] || [];
    const isHidden = key === "hidden";
    return `
      <details class="mcp-type-card demand-ex-card" data-group="${key}">
        <summary class="mcp-type-head">
          <div class="mcp-type-title">
            <strong>${h(title)}</strong>
          </div>
          <span class="mcp-type-count" data-count="${key}">0</span>
          <div class="mcp-type-quick">
            ${isHidden ? `<button type="button" class="mcp-mini-btn" data-reset-hidden>${h(t("默认仅备注", "Notes only"))}</button>` : ""}
            <button type="button" class="mcp-mini-btn" data-clear-group="${key}">${h(t("清空", "Clear"))}</button>
          </div>
        </summary>
        <div class="mcp-type-body">
          <div class="mcp-field-grid demand-pill-grid">
            ${
              pairs
                .map(
                  ([id, name]) => `
                <label class="mcp-field-pill demand-pill ${selected.includes(id) ? "is-checked" : ""}">
                  <input type="checkbox" name="${key}" value="${h(id)}" ${selected.includes(id) ? "checked" : ""}>
                  <span class="mcp-field-pill-text">${h(name)}${isHidden && name !== id ? ` <small>${h(id)}</small>` : ""}</span>
                </label>`,
                )
                .join("") || `<p class="muted demand-empty-inline">${h(t("暂无可选条目", "No options"))}</p>`
            }
          </div>
        </div>
      </details>`;
  };

  const renderItemRows = () =>
    items
      .map((item) => {
        const typeId = item.template || item.kind || "";
        const catId = item.category || "uncategorized";
        const typeName = typeMap.get(typeId) || typeId;
        const catName = categoryMap.get(catId) || catId;
        const checked = p.exclude_items.includes(item.id);
        return `
          <label class="demand-item-row ${checked ? "is-checked" : ""}" data-item-id="${h(item.id)}" data-type-id="${h(typeId)}" data-cat-id="${h(catId)}" data-expired="${item.expired ? "1" : "0"}" data-search="${h(`${item.name || ""} ${item.alias || ""} ${typeName} ${catName}`.toLowerCase())}">
            <input type="checkbox" name="exclude_items" value="${h(item.id)}" ${checked ? "checked" : ""}>
            <div class="demand-item-main">
              <strong>${h(item.name || item.id)}</strong>
              <span class="demand-item-meta">${h(typeName)} · ${h(catName)}</span>
            </div>
            <div class="demand-item-badges">
              <span class="mcp-gui-tag demand-item-rule-badge" hidden>${h(t("已按规则排除", "Excluded by rule"))}</span>
              ${item.expired ? `<span class="mcp-gui-tag demand-item-expired-badge">${h(t("已过期", "Expired"))}</span>` : ""}
            </div>
          </label>`;
      })
      .join("");

  const renderLimitCard = (def) => {
    const val = Number(p[def.key] ?? 0);
    return `
      <div class="demand-limit-card${def.isolated ? " is-isolated" : ""}" data-limit-card="${def.key}">
        <div class="demand-limit-head">
          <strong>${h(def.title)}</strong>
          <span class="mcp-type-count" data-limit-badge="${def.key}"></span>
        </div>
        <p class="muted demand-limit-hint">${h(def.hint)}</p>
        <div class="demand-limit-presets">
          ${def.presets
            .map(
              (m) =>
                `<button type="button" class="mcp-cat-chip" data-limit-set="${def.key}" data-limit-val="${m}" aria-pressed="${val === m}">${m === 0 ? h(t("仅本次", "Once")) : `${m}m`}</button>`,
            )
            .join("")}
        </div>
        <label class="demand-limit-input">
          <span class="sr-only">${h(def.title)}</span>
          <input type="number" required name="${def.key}" value="${val}" min="0" max="${def.max}" step="1">
          <span class="demand-unit">${h(t("分钟", "min"))} · 0–${def.max}</span>
        </label>
      </div>`;
  };

  form.innerHTML = `
    <div class="demand-hero ${p.enabled ? "active" : ""}" data-hero>
      <div class="demand-hero-text">
        <div class="demand-hero-title-row">
          <h3>${h(t("允许 AI 主动申请权限", "Let AI request access on demand"))}</h3>
          <span class="mcp-status ${p.enabled ? "active" : "inactive"}" data-hero-status>${h(p.enabled ? t("已启用", "Enabled") : t("未启用", "Disabled"))}</span>
        </div>
        <p class="muted">${h(t("已识别的客户端可跨任务共享短时授权。来源未确认时，每次操作都需审批。", "A recognized client can reuse short-lived access across tasks. Unverified sources require approval every time."))}</p>
      </div>
      <input type="checkbox" class="ef-switch" name="enabled" aria-label="${h(t("启用按需授权", "Enable on-demand access"))}" ${p.enabled ? "checked" : ""}>
    </div>

    <div class="mcp-forward-flow demand-flow">
      <span>${h(t("1. AI 发起按需请求", "1. AI requests access"))}</span>
      <em>→</em>
      <span>${h(t("2. 本机或联动手机审批范围与时限", "2. Approve scope & duration on desktop or phone"))}</span>
      <em>→</em>
      <span>${h(t("3. 仅本次或短时复用执行", "3. Run once or reuse briefly"))}</span>
    </div>

    <p class="sync-banner warn demand-off-banner" data-off-banner ${p.enabled ? "hidden" : ""}>
      ${h(t("按需授权当前处于关闭状态，以下规则可提前配置，将在开启开关并保存后生效。", "On-demand access is currently off. You can configure rules below; they take effect once enabled and saved."))}
    </p>

    <div class="demand-sections ${p.enabled ? "" : "is-muted"}" data-sections>
      <section class="demand-card">
        <div class="demand-card-head">
          <div>
            <h3>${h(t("元数据与排除范围", "Metadata and exclusions"))}</h3>
            <p class="muted">${h(t("排除的条目无法申请任何按需权限；隐藏字段不参与查询，备注默认隐藏。", "Excluded items cannot request on-demand access. Hidden fields are not searchable. Notes are hidden by default."))}</p>
          </div>
          <span class="mcp-type-count active" data-coverage-pill></span>
        </div>

        <div class="demand-coverage">
          <div class="demand-coverage-bar" aria-hidden="true"><span class="demand-coverage-fill" data-coverage-fill></span></div>
          <div class="demand-coverage-stats">
            <span data-preview></span>
            <span class="muted" data-preview-detail></span>
          </div>
        </div>

        ${switchRow(
          "ask_metadata",
          t("查询元数据前也需审批", "Require approval for metadata searches"),
          t("关闭时，AI 可直接检索未排除条目的非隐藏元信息（如名称、地址、用户名）以定位目标。", "When off, AI can search visible metadata of non-excluded items to locate targets."),
          p.ask_metadata,
        )}

        ${switchRow(
          "allow_organize",
          t("允许受信任客户端整理元数据", "Allow trusted clients to organize metadata"),
          t("受信任程序可直接新建或重命名分类、修改条目标题、别名和分类，不能删除条目或修改密文字段。分类可见时，获准的无筛选查询还会列出所有可见分类（含空分类）。", "Trusted programs can create or rename categories and update item names, aliases and categories. They cannot delete items or edit secrets. Approved searches without filters also list all visible categories, including empty ones."),
          p.allow_organize,
        )}

        ${switchRow(
          "allow_notes",
          t("允许整理已标记的非敏感备注", "Allow editing marked non-sensitive notes"),
          t("需开启元数据整理，并在导入或编辑时逐条勾选。允许填写、替换或清空多行用途说明，不授予读取权限。", "Requires metadata organization and per-item opt-in during import or editing. Allows setting, replacing, or clearing multiline notes. Grants no read access."),
          p.allow_notes,
        )}

        ${switchRow(
          "allow_import",
          t("允许受信任客户端申请导入本地文件", "Allow trusted clients to request local file imports"),
          t("仅限下方目录及其子目录，每批仍须在桌面确认。只新增条目，不回传文件内容。", "Only files in the folders below and their subfolders qualify. Review each batch on this desktop. New items only, no contents returned."),
          p.allow_import,
        )}
        <div class="demand-import-folders" data-import-folders>
          <div class="demand-import-folders-head">
            <div class="demand-import-folders-title">
              <span class="glyph" style="--glyph:url('icons/folder.png')" aria-hidden="true"></span>
              <strong>${h(t("允许导入的目录", "Allowed import folders"))}</strong>
              <span class="mcp-type-count" data-root-count>0</span>
            </div>
            <button type="button" class="mcp-mini-btn demand-add-root-btn" data-add-root>
              <span class="glyph" style="--glyph:url('icons/plus.png')" aria-hidden="true"></span>
              <span>${h(t("添加目录…", "Add folder…"))}</span>
            </button>
          </div>
          <div data-root-list aria-live="polite"></div>
          <p class="demand-import-folders-hint">${h(t("仅对本机当前协议库生效。请选择具体目录，不能使用磁盘根目录或链接。", "Applies to this vault on this device. Choose a specific folder, not a drive root or link."))}</p>
        </div>

        <div class="demand-exclusions-wrap" data-exclusions-wrap ${p.ask_metadata ? "" : "hidden"}>
          <div class="demand-exclusion-grid">
            ${groupDefs.map(renderRuleCard).join("")}
          </div>

          <details class="mcp-type-card demand-ex-card demand-items-card" data-group="exclude_items">
            <summary class="mcp-type-head">
              <div class="mcp-type-title">
                <strong>${h(t("排除指定条目", "Exclude specific items"))}</strong>
              </div>
              <span class="mcp-type-count" data-count="exclude_items">0</span>
              <div class="mcp-type-quick">
                <button type="button" class="mcp-mini-btn" data-only-excluded aria-pressed="false">${h(t("仅看已排除", "Excluded only"))}</button>
                <button type="button" class="mcp-mini-btn" data-clear-group="exclude_items">${h(t("清空", "Clear"))}</button>
              </div>
            </summary>
            <div class="mcp-type-body">
              <div class="demand-ex-toolbar">
                <div class="demand-search-wrap">
                  <span class="glyph" style="--glyph:url('icons/search.png')" aria-hidden="true"></span>
                  <input type="search" data-item-search autocomplete="off" spellcheck="false" placeholder="${h(t("按名称、别名、类型或分类搜索凭据…", "Search items by name, alias, type, or category…"))}">
                </div>
                <span class="muted demand-search-count" data-search-count></span>
              </div>
              <div class="demand-item-list" data-item-list>
                ${renderItemRows() || `<p class="muted demand-empty-inline">${h(t("当前协议库暂无条目", "No items in this vault"))}</p>`}
                <p class="muted demand-empty-inline" data-item-empty hidden>${h(t("没有匹配的凭据条目", "No matching items"))}</p>
              </div>
            </div>
          </details>
        </div>
      </section>

      <section class="demand-card">
        <div class="demand-card-head">
          <div>
            <h3>${h(t("授权上限与范围", "Access limits & scope"))}</h3>
            <p class="muted">${h(t("0 表示仅本次生效。明文最多 15 分钟，其他操作最多 60 分钟；启用全局安全转发后禁止读取敏感明文。", "0 means once. Plaintext is capped at 15 minutes, other actions at 60. Global forwarding blocks secret reads."))}</p>
          </div>
        </div>

        <div class="demand-limits-grid">
          ${limitDefs.map(renderLimitCard).join("")}
        </div>

        ${switchRow(
          "ssh_all",
          t("审批时可选当前服务器的基础查询", "Allow approving basic queries across a server"),
          t("关闭时仅复用相同基础查询的授权。常规操作随本次命令或任务清单确认，涉及系统安全或无法判断执行内容时另行复核。", "When off, only identical basic queries qualify. Approve routine operations with the command or task. Security-sensitive or unresolved execution needs separate approval."),
          p.ssh_all,
        )}

        <div class="demand-scope-block">
          <div class="demand-scope-label">
            <strong>${h(t("HTTP 最大范围", "Maximum HTTP scope"))}</strong>
            <span class="muted">${h(t("限制审批弹窗中可授予的 HTTP 复用上限", "Caps the HTTP scope selectable during approval"))}</span>
          </div>
          <input type="hidden" name="http_scope" value="${h(p.http_scope)}">
          <div class="demand-scope-picker" role="group" aria-label="${h(t("HTTP 最大范围", "Maximum HTTP scope"))}">
            ${httpScopeDefs
              .map(
                (opt) => `
              <button type="button" class="mcp-mode-card demand-scope-card${opt.warn ? " is-risky" : ""}" data-http-scope="${opt.key}" aria-pressed="${p.http_scope === opt.key}">
                <div class="demand-scope-card-head">
                  <strong>${h(opt.title)}</strong>
                  <span class="mcp-gui-tag${opt.warn ? " is-warn" : ""}">${h(opt.tag)}</span>
                </div>
                <span>${h(opt.desc)}</span>
              </button>`,
              )
              .join("")}
          </div>
        </div>
      </section>

      <section class="demand-card">
        <div class="demand-card-head">
          <div>
            <h3>${h(t("审批设备", "Approval devices"))}</h3>
            <p class="muted">${h(t("桌面端始终可审批。已绑定的手机需在前台解锁并开启远程审批，任一端处理后申请立即结束。", "The desktop is always available. Open and unlock the paired phone with remote approval enabled. The first decision wins."))}</p>
          </div>
        </div>

        <div class="demand-device-row">
          <div class="demand-device-info">
            <span class="glyph" style="--glyph:url('icons/safe.png')" aria-hidden="true"></span>
            <div>
              <strong>${h(t("本机桌面端", "This desktop"))}</strong>
              <p class="muted">${h(t("接收实时审批弹窗，锁库时自动清理未决敏感摘要", "Shows approval prompts locally and clears sensitive previews on lock"))}</p>
            </div>
          </div>
          <span class="mcp-status active">${h(t("始终可用", "Always available"))}</span>
        </div>

        <div class="demand-phone-box">
          <label class="connection-field">
            <span>${h(t("联动审批手机（可选）", "Paired approval phone (optional)"))}</span>
            <div class="demand-phone-row">
              <select name="phone">
                <option value="">${h(t("仅桌面端", "Desktop only"))}</option>
              </select>
              <button type="button" data-scan-phones>${h(t("查找已绑定手机", "Find paired phones"))}</button>
              <button type="button" data-clear-phone ${p.phone ? "" : "hidden"}>${h(t("切回仅桌面", "Desktop only"))}</button>
            </div>
          </label>
          <p class="muted demand-phone-hint" data-phone-hint></p>
        </div>
      </section>

      <details class="mcp-type-card demand-more" data-advanced>
        <summary class="mcp-type-head">
          <div class="mcp-type-title">
            <strong>${h(t("高级设置", "Advanced settings"))}</strong>
          </div>
          <span class="mcp-type-count" data-timing-summary></span>
        </summary>
        <div class="mcp-type-body">
          ${switchRow(
            "supplement",
            t("允许有效授权码补充申请", "Allow additional requests for valid codes"),
            t("权限不足时可发起补充审批；扩大元数据查询范围仍须逐次批准。", "Request extra access when a valid code lacks scope. Expanded searches always require approval."),
            p.supplement,
          )}
          ${switchRow(
            "restore_after_unlock",
            t("解锁同一密钥库后恢复未到期的短时授权", "Restore unexpired approvals after unlocking this vault"),
            t("仅在当前桌面进程内保留，重启应用后自动清空。", "Kept only in the current desktop process memory; cleared on app restart."),
            p.restore_after_unlock,
          )}
          <div class="demand-timing-grid">
            <label class="connection-field">
              <span>${h(t("同步等待（秒）", "Wait (s)"))}</span>
              <input type="number" required name="wait_seconds" value="${p.wait_seconds}" min="1" max="30" step="1">
              <small class="muted">${h(t("范围 1–30 秒，须短于申请有效期", "1–30 s, shorter than lifetime"))}</small>
            </label>
            <label class="connection-field">
              <span>${h(t("申请有效期（秒）", "Request lifetime (s)"))}</span>
              <input type="number" required name="expires_seconds" value="${p.expires_seconds}" min="10" max="120" step="1">
              <small class="muted">${h(t("范围 10–120 秒", "10–120 s"))}</small>
            </label>
            <label class="connection-field">
              <span>${h(t("拒绝冷却（秒）", "Denial cooldown (s)"))}</span>
              <input type="number" required name="cooldown_seconds" value="${p.cooldown_seconds}" min="1" max="3600" step="1">
              <small class="muted">${h(t("范围 1–3600 秒", "1–3600 s"))}</small>
            </label>
          </div>
          <p class="connection-error" data-timing-error role="alert" hidden></p>
        </div>
      </details>
    </div>

    <div class="demand-footer">
      <p class="sync-banner demand-save-notice" data-save-notice>
        ${h(t("保存此策略会结束当前按需授权和待审批请求，不影响手动授权码。", "Saving ends current on-demand access and pending requests. Manual codes remain unchanged."))}
      </p>
      <p class="connection-error demand-footer-error" data-form-error role="alert" hidden></p>
      <div class="demand-footer-bar">
        <span class="mcp-status inactive demand-dirty-badge" data-dirty-badge>${h(t("与当前生效配置一致", "No unsaved changes"))}</span>
        <div class="demand-footer-actions">
          <button type="button" data-reset-default>${h(t("恢复默认", "Reset defaults"))}</button>
          <button type="button" data-discard disabled>${h(t("放弃更改", "Discard changes"))}</button>
          <button type="button" class="primary" data-save>${h(t("保存按需授权设置", "Save on-demand settings"))}</button>
        </div>
      </div>
    </div>`;

  const peers = new Map();
  const phone = form.elements.namedItem("phone");
  const clearPhoneBtn = form.querySelector("[data-clear-phone]");
  const scanPhoneBtn = form.querySelector("[data-scan-phones]");
  const phoneHint = form.querySelector("[data-phone-hint]");
  const httpScopeInput = form.elements.namedItem("http_scope");
  const searchInput = form.querySelector("[data-item-search]");
  const onlyExcludedBtn = form.querySelector("[data-only-excluded]");
  const itemEmpty = form.querySelector("[data-item-empty]");
  const searchCountEl = form.querySelector("[data-search-count]");
  const saveBtn = form.querySelector("[data-save]");
  const discardBtn = form.querySelector("[data-discard]");
  const resetDefaultBtn = form.querySelector("[data-reset-default]");
  const dirtyBadge = form.querySelector("[data-dirty-badge]");
  const timingErrorEl = form.querySelector("[data-timing-error]");
  const formErrorEl = form.querySelector("[data-form-error]");
  const heroEl = form.querySelector("[data-hero]");
  const heroStatusEl = form.querySelector("[data-hero-status]");
  const offBannerEl = form.querySelector("[data-off-banner]");
  const sectionsEl = form.querySelector("[data-sections]");
  const advancedDetails = form.querySelector("[data-advanced]");
  let onlyExcluded = false;

  const rootList = form.querySelector("[data-root-list]");
  const addRoot = form.querySelector("[data-add-root]");
  const importFoldersEl = form.querySelector("[data-import-folders]");
  const rootCountBadge = form.querySelector("[data-root-count]");
  const renderRoots = (roots) => {
    rootList.innerHTML = roots.map((root) => `
      <div class="demand-root-row" data-root-row>
        <input type="hidden" name="import_roots" value="${h(root)}">
        <span class="glyph demand-root-icon" style="--glyph:url('icons/folder.png')" aria-hidden="true"></span>
        <code class="demand-root-path" dir="ltr">${h(root)}</code>
        <button type="button" class="mcp-mini-btn demand-root-remove" data-remove-root aria-label="${h(t("移除目录", "Remove folder") + " " + root)}">${h(t("移除", "Remove"))}</button>
      </div>`).join("") || `<div class="demand-root-empty" data-root-empty>${h(t("尚未添加目录，所有 MCP 文件导入申请都会被拒绝。", "No folders added. All MCP file import requests will be denied."))}</div>`;
  };
  renderRoots(p.import_roots);

  const ensurePhoneOption = (peerObj, selectIt = false) => {
    if (!peerObj?.id) return;
    peers.set(peerObj.id, peerObj);
    let opt = [...phone.options].find((o) => o.value === peerObj.id);
    if (!opt) {
      opt = new Option(
        peerObj.label ? `${peerObj.label} · ${peerObj.id.slice(0, 8)}` : peerObj.id,
        peerObj.id,
      );
      phone.add(opt);
    }
    if (selectIt) phone.value = peerObj.id;
  };
  if (p.phone) ensurePhoneOption(p.phone, true);

  const read = () => {
    const data = new FormData(form);
    const value = {};
    for (const k of POLICY_KEYS) {
      if (BOOL_KEYS.includes(k)) {
        value[k] = data.has(k);
      } else if (k in NUM_RULES) {
        value[k] = form.elements.namedItem(k).valueAsNumber;
      } else if (k === "http_scope") {
        value[k] = httpScopeInput.value || "method";
      } else if (k === "phone") {
        value[k] = peers.get(phone.value) || null;
      } else {
        value[k] = [...new Set([...data.getAll(k), ...(extraHiddenIds[k] || [])])];
      }
    }
    return value;
  };

  const validate = (v) => {
    const errors = [];
    for (const [k, [min, max]] of Object.entries(NUM_RULES)) {
      const n = v[k];
      if (!Number.isInteger(n) || n < min || n > max) {
        errors.push({ key: k, msg: t(`「${k}」须为 ${min}–${max} 的整数`, `${k} must be an integer between ${min} and ${max}`) });
      }
    }
    const timingErr =
      Number.isInteger(v.wait_seconds) &&
      Number.isInteger(v.expires_seconds) &&
      v.wait_seconds >= v.expires_seconds
        ? t("同步等待时间须短于申请有效期", "Wait time must be shorter than the request lifetime")
        : "";
    if (timingErr) errors.push({ key: "wait_seconds", msg: timingErr });
    if (!["exact", "method", "site"].includes(v.http_scope)) {
      errors.push({ key: "http_scope", msg: t("HTTP 最大范围无效", "Invalid HTTP scope") });
    }
    return { valid: errors.length === 0, errors, timingErr };
  };

  const applyPolicyToForm = (target) => {
    renderRoots(target.import_roots);
    for (const k of BOOL_KEYS) {
      form.elements.namedItem(k).checked = Boolean(target[k]);
    }
    for (const k of Object.keys(NUM_RULES)) {
      form.elements.namedItem(k).value = String(target[k]);
    }
    httpScopeInput.value = target.http_scope || "method";
    for (const key of ["exclude_types", "exclude_categories", "exclude_items", "hidden"]) {
      const chosen = new Set(target[key] || []);
      form.querySelectorAll(`input[type="checkbox"][name="${key}"]`).forEach((cb) => {
        cb.checked = chosen.has(cb.value);
      });
    }
    if (target.phone) {
      ensurePhoneOption(target.phone, true);
    } else {
      phone.value = "";
    }
    phone.dispatchEvent(new Event("change"));
    updateUI();
  };

  const filterItems = () => {
    const q = (searchInput?.value || "").trim().toLowerCase();
    const rows = [...form.querySelectorAll(".demand-item-row")];
    let visible = 0;
    for (const row of rows) {
      const cb = row.querySelector('input[type="checkbox"]');
      const matchesSearch = !q || row.dataset.search.includes(q);
      const matchesOnly = !onlyExcluded || cb.checked;
      const show = matchesSearch && matchesOnly;
      row.hidden = !show;
      if (show) visible += 1;
    }
    if (itemEmpty) itemEmpty.hidden = rows.length === 0 || visible > 0;
    if (searchCountEl) {
      searchCountEl.textContent = q || onlyExcluded
        ? t(`显示 ${visible} / ${rows.length} 条`, `Showing ${visible} of ${rows.length}`)
        : t(`共 ${rows.length} 条`, `${rows.length} total`);
    }
  };

  const updateUI = () => {
    const v = read();
    const { valid, errors, timingErr } = validate(v);
    const isDirty = normalizeForCompare(v) !== baselineSignature;

    // Hero 与全局禁用提示
    heroEl.classList.toggle("active", v.enabled);
    heroStatusEl.className = `mcp-status ${v.enabled ? "active" : "inactive"}`;
    heroStatusEl.textContent = v.enabled ? t("已启用", "Enabled") : t("未启用", "Disabled");
    offBannerEl.hidden = v.enabled;
    sectionsEl.classList.toggle("is-muted", !v.enabled);
    form.querySelector("[data-exclusions-wrap]").hidden = !v.ask_metadata;
    importFoldersEl.hidden = !v.allow_import && !v.import_roots.length;
    const rootCount = v.import_roots.length;
    const emptyWarn = v.allow_import && rootCount === 0;
    importFoldersEl.classList.toggle("is-empty-warn", emptyWarn);
    if (rootCountBadge) {
      if (rootCount > 0) {
        rootCountBadge.textContent = t(`已选 ${rootCount}`, `${rootCount}`);
        rootCountBadge.className = "mcp-type-count active";
      } else if (emptyWarn) {
        rootCountBadge.textContent = t("未配置", "Required");
        rootCountBadge.className = "mcp-type-count is-bad";
      } else {
        rootCountBadge.textContent = "0";
        rootCountBadge.className = "mcp-type-count";
      }
    }

    // 规则计数与 pill 高亮
    for (const key of ["exclude_types", "exclude_categories", "exclude_items", "hidden"]) {
      const count = v[key].length;
      const badge = form.querySelector(`[data-count="${key}"]`);
      if (badge) {
        badge.textContent = count ? t(`已选 ${count}`, `${count}`) : "0";
        badge.classList.toggle("active", count > 0);
      }
      form.querySelectorAll(`input[type="checkbox"][name="${key}"]`).forEach((cb) => {
        cb.closest(".mcp-field-pill, .demand-item-row")?.classList.toggle("is-checked", cb.checked);
      });
    }

    // 覆盖率可视化与条目规则提示
    const exTypes = new Set(v.exclude_types);
    const exCats = new Set(v.exclude_categories);
    const exItems = new Set(v.exclude_items);
    let availableCount = 0;
    let excludedCount = 0;
    let expiredCount = 0;
    for (const i of items) {
      if (i.expired) {
        expiredCount += 1;
        continue;
      }
      const blocked =
        exItems.has(i.id) ||
        exTypes.has(i.template || i.kind) ||
        exCats.has(i.category || "uncategorized");
      if (blocked) excludedCount += 1;
      else availableCount += 1;
    }
    const pct = items.length ? Math.round((availableCount / items.length) * 100) : 0;
    form.querySelector("[data-coverage-pill]").textContent = t(
      `可用 ${availableCount} / ${items.length} 条`,
      `${availableCount} / ${items.length} allowed`,
    );
    form.querySelector("[data-coverage-fill]").style.width = `${pct}%`;
    form.querySelector("[data-preview]").textContent = t(
      `当前范围包含 ${availableCount} / ${items.length} 条凭据（${pct}%）。新条目自动遵循排除规则。`,
      `Scope includes ${availableCount} of ${items.length} items (${pct}%). New items follow these exclusions.`,
    );
    form.querySelector("[data-preview-detail]").textContent = t(
      `已排除 ${excludedCount} 条 · 已过期 ${expiredCount} 条`,
      `${excludedCount} excluded · ${expiredCount} expired`,
    );
    form.querySelectorAll(".demand-item-row").forEach((row) => {
      const ruleHit = exTypes.has(row.dataset.typeId) || exCats.has(row.dataset.catId);
      const badge = row.querySelector(".demand-item-rule-badge");
      if (badge) badge.hidden = !ruleHit;
      row.classList.toggle("is-rule-excluded", ruleHit);
    });
    filterItems();

    // 时长上限卡片状态
    for (const def of limitDefs) {
      const n = v[def.key];
      const badge = form.querySelector(`[data-limit-badge="${def.key}"]`);
      if (badge) {
        if (!Number.isInteger(n) || n < 0 || n > def.max) {
          badge.textContent = t("数值无效", "Invalid");
          badge.className = "mcp-type-count is-bad";
        } else if (n === 0) {
          badge.textContent = t("仅本次", "Once");
          badge.className = "mcp-type-count";
        } else {
          badge.textContent = t(`≤ ${n} 分钟`, `≤ ${n} min`);
          badge.className = "mcp-type-count active";
        }
      }
      form.querySelectorAll(`[data-limit-set="${def.key}"]`).forEach((btn) => {
        btn.setAttribute("aria-pressed", String(Number(btn.dataset.limitVal) === n));
      });
    }

    // HTTP 范围单选卡
    form.querySelectorAll("[data-http-scope]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.httpScope === v.http_scope));
    });

    // 联动手机提示
    const activePhone = peers.get(phone.value);
    clearPhoneBtn.hidden = !activePhone;
    phoneHint.textContent = activePhone
      ? t(
          `已选择「${activePhone.label || activePhone.id.slice(0, 8)}」：桌面与手机将同时可审批，先到先得。`,
          `Selected “${activePhone.label || activePhone.id.slice(0, 8)}”: both desktop and phone can decide; first wins.`,
        )
      : t("当前仅在桌面端弹出审批请求。", "Approvals appear on this desktop only.");

    // 高级设置摘要与校验
    const advErr = errors.find((e) => ["wait_seconds", "expires_seconds", "cooldown_seconds"].includes(e.key));
    const timingSummaryEl = form.querySelector("[data-timing-summary]");
    const summaryText =
      Number.isInteger(v.wait_seconds) &&
      Number.isInteger(v.expires_seconds) &&
      Number.isInteger(v.cooldown_seconds)
        ? t(
            `等待 ${v.wait_seconds}s · 有效 ${v.expires_seconds}s · 冷却 ${v.cooldown_seconds}s`,
            `Wait ${v.wait_seconds}s · Life ${v.expires_seconds}s · Cool ${v.cooldown_seconds}s`,
          )
        : t("参数待修正", "Invalid timing");
    timingSummaryEl.textContent = summaryText;
    timingSummaryEl.className = `mcp-type-count${advErr ? " is-bad" : ""}`;
    timingErrorEl.textContent = timingErr || advErr?.msg || "";
    timingErrorEl.hidden = !timingErrorEl.textContent;
    formErrorEl.textContent = valid ? "" : errors[0].msg;
    formErrorEl.hidden = valid;

    // 同步数值输入框的 aria-invalid 状态，便于视觉高亮与读屏提示
    const invalidKeys = new Set(errors.map((e) => e.key));
    if (timingErr) invalidKeys.add("expires_seconds");
    for (const k of Object.keys(NUM_RULES)) {
      const inp = form.elements.namedItem(k);
      if (!inp) continue;
      if (invalidKeys.has(k)) inp.setAttribute("aria-invalid", "true");
      else inp.removeAttribute("aria-invalid");
    }

    // 底部脏状态与按钮
    const saveNoticeEl = form.querySelector("[data-save-notice]");
    if (saveNoticeEl) saveNoticeEl.classList.toggle("warn", isDirty);
    dirtyBadge.className = `mcp-status ${isDirty ? "warn" : "inactive"} demand-dirty-badge`;
    dirtyBadge.textContent = isDirty
      ? t("有未保存更改", "Unsaved changes")
      : t("与当前生效配置一致", "No unsaved changes");
    discardBtn.disabled = !isDirty;
    saveBtn.disabled = !valid;
  };

  // 事件绑定：快捷清空、默认备注、仅看已排除、搜索、时长预设、HTTP 范围卡、扫描手机
  form.addEventListener("click", (ev) => {
    const clearBtn = ev.target.closest("[data-clear-group]");
    if (clearBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const key = clearBtn.dataset.clearGroup;
      form.querySelectorAll(`input[type="checkbox"][name="${key}"]`).forEach((cb) => {
        cb.checked = false;
      });
      extraHiddenIds[key] = [];
      updateUI();
      return;
    }
    const resetHidden = ev.target.closest("[data-reset-hidden]");
    if (resetHidden) {
      ev.preventDefault();
      ev.stopPropagation();
      form.querySelectorAll('input[type="checkbox"][name="hidden"]').forEach((cb) => {
        cb.checked = cb.value === "notes";
      });
      extraHiddenIds.hidden = [];
      updateUI();
      return;
    }
    const onlyBtn = ev.target.closest("[data-only-excluded]");
    if (onlyBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      onlyExcluded = !onlyExcluded;
      onlyBtn.setAttribute("aria-pressed", String(onlyExcluded));
      const card = onlyBtn.closest("details");
      if (card) card.open = true;
      filterItems();
      return;
    }
    const limitBtn = ev.target.closest("[data-limit-set]");
    if (limitBtn) {
      const input = form.elements.namedItem(limitBtn.dataset.limitSet);
      input.value = limitBtn.dataset.limitVal;
      updateUI();
      return;
    }
    const scopeBtn = ev.target.closest("[data-http-scope]");
    if (scopeBtn) {
      httpScopeInput.value = scopeBtn.dataset.httpScope;
      updateUI();
    }
  });

  if (searchInput) {
    searchInput.addEventListener("input", filterItems);
  }

  addRoot.addEventListener("click", () =>
    run(async () => {
      addRoot.disabled = true;
      try {
        const root = await invoke("file_import_pick_root");
        if (!alive() || !root) return;
        const roots = Array.from(rootList.querySelectorAll("input"), (input) => input.value);
        if (roots.includes(root)) return toast(t("这个目录已添加", "Folder already added"));
        renderRoots([...roots, root]);
        updateUI();
      } catch (error) {
        if (String(error) === "IMPORT_ROOT") {
          throw new Error(t("请选择本地磁盘或 WSL 中的具体目录，不能选择根目录。", "Select a local or WSL folder below the filesystem root."));
        }
        throw error;
      } finally {
        addRoot.disabled = false;
      }
    }),
  );
  rootList.addEventListener("click", (event) => {
    const remove = event.target.closest("[data-remove-root]");
    if (!remove) return;
    remove.closest("[data-root-row]")?.remove();
    if (!rootList.querySelector("[data-root-row]")) renderRoots([]);
    updateUI();
  });

  scanPhoneBtn.addEventListener("click", () =>
    run(async () => {
      scanPhoneBtn.disabled = true;
      try {
        const [devices, status] = await Promise.all([invoke("devices"), invoke("sync_status")]);
        if (!alive()) return;
        const previous = phone.value;
        peers.clear();
        phone.length = 1;
        for (const d of devices) {
          if (d.revoked || d.id === status.device_id || !d.sign_pk || !d.box_pk) continue;
          ensurePhoneOption({ id: d.id, label: d.label, sign_pk: d.sign_pk, box_pk: d.box_pk });
        }
        if (previous && peers.has(previous)) phone.value = previous;
        else if (!previous && peers.size === 1) phone.value = [...peers.keys()][0];
        phone.dispatchEvent(new Event("change"));
        updateUI();
        if (!peers.size) toast(t("未找到可用手机", "No available phones"));
        else toast(t(`已发现 ${peers.size} 台可用手机`, `Found ${peers.size} available phone(s)`));
      } finally {
        if (scanPhoneBtn.isConnected) scanPhoneBtn.disabled = false;
      }
    }),
  );

  clearPhoneBtn.addEventListener("click", () => {
    phone.value = "";
    phone.dispatchEvent(new Event("change"));
    updateUI();
  });

  resetDefaultBtn.addEventListener("click", () => {
    applyPolicyToForm(DEFAULT_POLICY);
    toast(t("已填入默认配置，点击保存后生效", "Defaults loaded. Click Save to apply."));
  });

  discardBtn.addEventListener("click", () => {
    applyPolicyToForm(p);
    toast(t("已放弃未保存更改", "Changes discarded"));
  });

  saveBtn.addEventListener("click", () =>
    run(async () => {
      const v = read();
      const { valid, errors } = validate(v);
      if (!valid) {
        if (errors.some((e) => ["wait_seconds", "expires_seconds", "cooldown_seconds"].includes(e.key))) {
          advancedDetails.open = true;
        }
        formErrorEl.textContent = errors[0].msg;
        formErrorEl.hidden = false;
        throw new Error(errors[0].msg);
      }
      saveBtn.disabled = true;
      try {
        await invoke("mcp_policy_save", { on_demand: v });
        if (!alive()) return;
        toast(t("按需授权设置已保存", "On-demand settings saved"));
        await rerender({ tab: "demand" });
      } finally {
        if (saveBtn.isConnected) saveBtn.disabled = false;
      }
    }),
  );

  form.addEventListener("input", (ev) => {
    if (ev.target === searchInput) return;
    updateUI();
  });
  form.addEventListener("change", (ev) => {
    if (ev.target === searchInput) return;
    updateUI();
  });
  form.addEventListener("submit", (e) => e.preventDefault());

  panel.append(form);
  updateUI();

  // ─── Tab: 当前授权（实时待审批、有效短时授权与拒绝冷却） ───
  const bar = document.createElement("div");
  bar.className = "demand-access-bar";
  bar.innerHTML = `
    <div class="demand-access-metrics">
      <span class="mcp-status inactive" data-stat="pending">${h(t("待审批 0", "Pending 0"))}</span>
      <span class="mcp-status inactive" data-stat="active">${h(t("有效 0", "Active 0"))}</span>
      <span class="mcp-status inactive" data-stat="cooldowns">${h(t("冷却 0", "Cooldowns 0"))}</span>
    </div>`;
  const refreshBtn = button(t("刷新", "Refresh"), () => refresh(true));
  refreshBtn.classList.add("demand-refresh-btn");
  bar.append(refreshBtn);

  const list = document.createElement("div");
  list.className = "demand-access-list";
  active.append(bar, list);

  let lastState = null;

  const updateAccessCountdowns = () => {
    list.querySelectorAll("[data-expires-at]").forEach((el) => {
      const ts = Number(el.dataset.expiresAt);
      el.textContent = formatLeft(ts, t);
    });
  };

  const renderAccess = (state) => {
    lastState = state;
    const pendingRows = state.pending || [];
    const activeRows = state.active || [];
    const cooldownRows = state.cooldowns || [];

    const setStat = (key, count, label, tone) => {
      const el = bar.querySelector(`[data-stat="${key}"]`);
      if (!el) return;
      el.className = `mcp-status ${count > 0 ? tone : "inactive"}`;
      el.textContent = `${label} ${count}`;
    };
    setStat("pending", pendingRows.length, t("待审批", "Pending"), "warn");
    setStat("active", activeRows.length, t("有效", "Active"), "active");
    setStat("cooldowns", cooldownRows.length, t("冷却", "Cooldowns"), "error");

    if (pendingRows.length > 0) setTabBadge?.("access", pendingRows.length, "warn");
    else if (activeRows.length > 0) setTabBadge?.("access", activeRows.length, "info");
    else setTabBadge?.("access", 0, "warn");

    list.replaceChildren();
    if (!pendingRows.length && !activeRows.length && !cooldownRows.length) {
      const empty = document.createElement("div");
      empty.className = "mcp-empty";
      if (!p.enabled) {
        empty.innerHTML = `<span class="glyph" style="--glyph:url('icons/fingerprint.png')" aria-hidden="true"></span><h3>${h(t("按需授权尚未启用", "On-demand access is disabled"))}</h3><p class="muted">${h(t("启用按需授权后，AI 客户端发起的临时审批请求与有效短时授权将在此实时显示。", "Enable on-demand access to see live requests and short-lived approvals here."))}</p>`;
        if (activateTab) {
          const actions = document.createElement("div");
          actions.className = "sync-recovery-actions";
          actions.append(button(t("前往配置按需授权", "Configure on-demand"), () => activateTab("demand"), "primary"));
          empty.append(actions);
        }
      } else {
        empty.innerHTML = `<span class="glyph" style="--glyph:url('icons/safe.png')" aria-hidden="true"></span><h3>${h(t("当前暂无待审批或有效短时授权", "No pending or active approvals"))}</h3><p class="muted">${h(t("当 AI 发起按需权限申请时，桌面端会自动弹窗并同步至此列表。", "Incoming AI requests will prompt you automatically and appear here in real time."))}</p>`;
      }
      list.append(empty);
      return;
    }

    const groups = [
      ["pending", t("待审批", "Pending"), pendingRows, "warn"],
      ["active", t("有效短时授权", "Active approvals"), activeRows, "active"],
      ["cooldowns", t("拒绝冷却", "Cooldowns"), cooldownRows, "inactive"],
    ];

    for (const [key, title, rows, tone] of groups) {
      if (!rows.length) continue;
      const sectionWrap = document.createElement("div");
      sectionWrap.className = "demand-access-group";
      const heading = document.createElement("div");
      heading.className = "demand-access-group-head";
      heading.innerHTML = `<h3>${h(title)}</h3><span class="mcp-type-count ${tone === "warn" ? "is-warn" : tone === "active" ? "active" : ""}">${rows.length}</span>`;
      sectionWrap.append(heading);

      for (const row of rows) {
        const item = items.find((i) => i.id === row.item);
        const card = document.createElement("article");
        card.className = `demand-access-card is-${key}`;
        const deviceLabel = row.device
          ? row.device === "desktop"
            ? t("桌面端", "Desktop")
            : p.phone?.id === row.device
              ? p.phone.label || t("联动手机", "Phone")
              : t("联动手机", "Phone")
          : "";
        const head = document.createElement("div");
        head.className = "demand-access-card-head";
        head.innerHTML = `
          <div class="demand-access-title">
            <strong>${h(row.client)}</strong>
            ${toolPill(row, names, h)}
          </div>
          <span class="mcp-status ${tone}">${h(key === "pending" ? t("待审批", "Pending") : key === "active" ? t("有效", "Active") : t("冷却中", "Cooldown"))}</span>`;
        card.append(head);

        const meta = document.createElement("div");
        meta.className = "demand-access-meta";
        const tags = [
          `<span class="mcp-scope-tag"><strong>${h(t("目标", "Target"))}</strong><span>${h(item?.name || t("元数据", "Metadata"))}</span></span>`,
        ];
        if (row.scope && names[row.scope]) {
          tags.push(`<span class="mcp-scope-tag"><strong>${h(t("范围", "Scope"))}</strong><span>${h(names[row.scope])}</span></span>`);
        }
        if (deviceLabel) {
          tags.push(`<span class="mcp-scope-tag"><strong>${h(t("批准端", "Approved on"))}</strong><span>${h(deviceLabel)}</span></span>`);
        }
        meta.innerHTML = tags.join("");
        card.append(meta);

        const foot = document.createElement("div");
        foot.className = "demand-access-card-foot";
        const timeWrap = document.createElement("div");
        timeWrap.className = "demand-access-time";
        timeWrap.innerHTML = `<span class="demand-left-pill" data-expires-at="${h(row.expires)}">${h(formatLeft(row.expires, t))}</span><span class="muted">${h(t("到期 ", "Expires "))}${h(date(row.expires))}</span>`;
        foot.append(timeWrap);

        const acts = document.createElement("div");
        acts.className = "demand-access-actions";
        if (key === "pending") {
          acts.append(button(t("查看并审批", "Review & decide"), () => showApproval(row.id), "primary"));
        } else if (key === "active") {
          acts.append(
            button(
              t("撤销", "Revoke"),
              async () => {
                await invoke("mcp_withdraw", { id: row.id });
                await refresh(true);
              },
              "danger",
            ),
          );
        }
        foot.append(acts);
        card.append(foot);
        sectionWrap.append(card);
      }
      list.append(sectionWrap);
    }
  };

  const refresh = async (force = false) => {
    if (!alive()) return;
    if (!force && active.hidden && lastState !== null) return;
    const state = await invoke("mcp_approvals");
    if (!alive()) return;
    renderAccess(state);
  };

  trackInterval(() => {
    if (!active.hidden && lastState) updateAccessCountdowns();
  }, 1000);
  trackInterval(() => run(() => refresh(false)), 3000);
  active.parentElement
    .querySelector('[aria-controls="mcp-access"]')
    ?.addEventListener("click", () => run(() => refresh(true)));
  run(() => refresh(true));
}

// 监听器属于应用窗口，切换设置页时仍须接收审批。锁库统一销毁窗口里的敏感内容。
export function approvalPresenter({ invoke, t, esc, modal, error, unlocked, onPresented, onResize, onIdle }) {
  let current;
  let checking = false;
  let refreshRequested = false;
  let refreshOpenIfClosed = false;
  async function showApproval(id, { openIfClosed = true } = {}) {
    if (!unlocked()) {
      onIdle?.();
      return;
    }
    if (!openIfClosed && !current?.open) return;
    if (checking) {
      refreshRequested = true;
      refreshOpenIfClosed = refreshOpenIfClosed || openIfClosed;
      return;
    }
    checking = true;
    try {
      const { pending } = await invoke("mcp_approvals");
      if (!unlocked()) {
        onIdle?.();
        return;
      }
      if (current?.open) {
        if (pending.some((r) => r.id === current.dataset.id)) {
          if (openIfClosed) onPresented?.(current, { reposition: false });
          return;
        }
        // 替换失效弹窗前先清空引用，避免 close 回调误触发 onIdle 隐藏独立窗口。
        const prev = current;
        current = null;
        prev.close();
      }
      const req = openIfClosed ? (pending.find((r) => r.id === id) || pending[0]) : null;
      if (!req) {
        onIdle?.();
        return;
      }
      const names = labels(t);
      const minutes = [...new Set([1, 5, 15, 30, 60, req.max_minutes])]
        .filter((m) => m > 0 && m <= req.max_minutes)
        .sort((a, b) => a - b);
      let title = t("MCP 授权请求", "MCP approval");
      let allow = t("允许", "Allow");
      let warning = "";
      const kinds = sshReviews(t);
      if (req.command_review) {
        const info = kinds[req.details.review] || kinds.unverified;
        title = info.title;
        allow = info.allow || t("仅本次执行", "Run once");
        warning = info.warning || "";
      } else if (req.tool === IMPORT_TOOL) {
        title = req.details.revision ? t("核对导入清单", "Review selected files") : t("确认本地文件导入", "Review local files");
        warning = req.details.revision
          ? t("以下文件需要核对后才可导入；请改名、调整分类或取消勾选。", "These files need review before importing. Rename, recategorize, or uncheck them.")
          : t("仅读取所选路径并加密新增，原文件保留；若存在重复或冲突将进入二次核对。",
              "Reads only selected paths as new encrypted items. Originals stay in place; duplicates or conflicts require a second review.");
      } else if (req.tool === "run_task") {
        title = t("确认任务清单", "Review task");
        allow = t("批准本次任务", "Approve task once");
      } else if (req.tool === "read_fields") {
        allow = t("允许读取明文", "Allow plaintext");
        warning = t(
          "明文可能进入 AI 对话和日志。授权到期无法收回已发送的内容。",
          "Plaintext can enter AI conversations and logs. Expiry cannot recall it.",
        );
      } else if (req.expanded) {
        warning = t(
          "本次将查询授权码范围以外的元数据。批准查询不会授予使用权限。",
          "This search extends beyond the manual code. It grants no access to use credentials.",
        );
      }
      let fileReview;
      const decide = async (d, approved) => {
        const rawMin = d.querySelector("[name=minutes]")?.value;
        const mins = rawMin === undefined || rawMin === "" ? 0 : Number(rawMin);
        const scope = d.querySelector("[name=scope]")?.value || "once";
        if (approved && (!Number.isInteger(mins) || mins < 0 || mins > req.max_minutes)) {
          throw new Error(t(`授权时长须为 0–${req.max_minutes} 的整数分钟`, `Duration must be an integer from 0 to ${req.max_minutes} minutes`));
        }
        try {
          let selection;
          if (approved && req.tool === IMPORT_TOOL) {
            selection = await fileReview.decision();
            if (!selection) return false;
          }
          await invoke("mcp_decide", {
            id: req.id,
            ...selection,
            approved,
            minutes: mins,
            scope,
            cooldown: Number(d.querySelector("[name=cooldown]").value),
          });
        } catch (e) {
          if (req.tool === IMPORT_TOOL && String(e) === "IMPORT_WSL") {
            throw new Error(t(
              "已取消本次导入：无法从 WSL 读取目标文件，请确认发行版已安装 Python 3 且文件位于原生文件系统内、无链接。",
              "Import cancelled: cannot read from WSL. Ensure Python 3 is installed and the path is a regular file on the Linux filesystem without links.",
            ));
          }
          if (req.tool === IMPORT_TOOL && approved && String(e) === "INACCESSIBLE") {
            throw new Error(t(
              "已取消本次导入：请检查文件权限、大小限制及路径是否包含链接。",
              "Import cancelled: check file permissions, size limits, and ensure paths contain no links.",
            ));
          }
          throw e;
        }
      };
      const cooldownOptions = [req.cooldown, ...[300, 900, 3600].filter((v) => v > req.cooldown)];
      const cooldownOptionsHtml = cooldownOptions
        .map((v) => `<option value="${v}">${esc(formatCooldown(v, t))}</option>`)
        .join("");
      const preview = renderRequestPreview(req, { t, esc, kinds });
      const oncePolicy = req.details?.kind === "task"
        ? `<span class="demand-policy-note">${esc(t("本次任务仅单次执行", "Runs once for this task"))}</span>`
        : `<div class="demand-policy-item"><span class="demand-field-title">${esc(t("授权时长", "Approval duration"))}</span><span class="mcp-gui-tag">${esc(req.command_review ? names.once : t("仅本次生效", "Once only"))}</span></div>`;
      const d = modal(
        title,
        `
        <div class="demand-request">
          <div class="demand-dialog-head">
            <div class="demand-access-title">
              <strong>${esc(req.client)}</strong>
              ${toolPill(req, names, esc)}
            </div>
            <span class="demand-timer-pill" data-timer></span>
          </div>
          ${warning ? `<p class="demand-warning">${esc(warning)}</p>` : ""}
          ${preview.html}
          ${
            req.max_minutes
              ? `<div class="demand-dur-block">
                  <span class="demand-field-title">${esc(t("授权时长", "Approval duration"))}</span>
                  <div class="demand-durations">
                    ${[0, ...minutes]
                      .map(
                        (m) =>
                          `<button type="button" class="mcp-cat-chip" data-min="${m}" aria-pressed="${m === 0}">${m ? `${m}${t(" 分钟", " min")}` : esc(names.once)}</button>`,
                      )
                      .join("")}
                    <div class="demand-custom-min">
                      <input name="minutes" aria-label="${esc(t("自定义分钟", "Custom minutes"))}" type="number" min="0" max="${req.max_minutes}" step="1" value="0" placeholder="${esc(t("自定义", "Custom"))}">
                      <span>${esc(t("分钟", "min"))}</span>
                    </div>
                  </div>
                  <p class="connection-error demand-dur-error" data-dur-error role="alert" hidden></p>
                </div>
                <div class="demand-scope-panel" data-range hidden>
                  <label class="connection-field">${esc(t("授权范围", "Scope"))}<select name="scope">${req.scopes.map((s) => `<option value="${esc(s)}">${esc(names[s])}</option>`).join("")}</select></label>
                  <p class="muted">${esc(t("限时授权由此客户端的所有任务共享，使用不会延长有效期。", "All tasks in this client share the grant. Use does not extend expiry."))}</p>
                </div>
                <div class="demand-policy-bar">
                  <label class="demand-field-title" for="demand-cooldown">${esc(t("拒绝后冷却", "Cooldown if denied"))}</label>
                  <div class="demand-cooldown-control">
                    <select id="demand-cooldown" name="cooldown">${cooldownOptionsHtml}</select>
                  </div>
                </div>`
              : `<div class="demand-policy-bar">
                  ${oncePolicy}
                  <label class="demand-cooldown-inline">
                    <span>${esc(t("拒绝冷却", "If denied"))}</span>
                    <select name="cooldown">${cooldownOptionsHtml}</select>
                  </label>
                </div>`
          }
        </div>`,
        [
          [t("拒绝", "Deny"), "danger", (dialog) => decide(dialog, false)],
          [allow, "primary", (dialog) => decide(dialog, true)],
        ],
      );
      current = d;
      d.dataset.id = req.id;
      d.classList.add("connection-dialog", "demand-dialog");
      if (req.tool === IMPORT_TOOL) {
        fileReview = mountFileReview(d, req.details, { t, esc, invoke, requestId: req.id, onResize });
      }
      wirePreviewControls(d, preview.codeBlocks, t, onResize);
      const input = d.querySelector("[name=minutes]");
      const durErr = d.querySelector("[data-dur-error]");
      if (input) {
        const syncDuration = () => {
          const val = input.value === "" ? 0 : Number(input.value);
          const valid = Number.isInteger(val) && val >= 0 && val <= req.max_minutes;
          if (valid) input.removeAttribute("aria-invalid");
          else input.setAttribute("aria-invalid", "true");
          if (durErr) {
            durErr.textContent = valid
              ? ""
              : t(`请输入 0–${req.max_minutes} 的整数分钟`, `Enter an integer from 0 to ${req.max_minutes} min`);
            durErr.hidden = valid;
          }
          d.querySelector("[data-range]").hidden = !(valid && val > 0);
          d.querySelectorAll("[data-min]").forEach((b) =>
            b.setAttribute("aria-pressed", String(valid && Number(b.dataset.min) === val)),
          );
          onResize?.(d);
        };
        input.oninput = syncDuration;
        d.querySelectorAll("[data-min]").forEach(
          (b) =>
            (b.onclick = () => {
              input.value = b.dataset.min;
              syncDuration();
            }),
        );
        syncDuration();
      }
      let ticks = 0;
      const timerEl = d.querySelector("[data-timer]");
      const tick = () => {
        if (!d.isConnected || !d.open || !unlocked()) {
          clearInterval(timer);
          return;
        }
        const left = Math.max(0, req.expires - Math.floor(Date.now() / 1000));
        timerEl.textContent = `${left} s`;
        timerEl.classList.toggle("is-urgent", left <= 15);
        if (left <= 0) d.close();
        else if (++ticks % 3 === 0) showApproval.sync();
      };
      const timer = setInterval(tick, 1000);
      tick();
      onPresented?.(d, { reposition: true });
      d.addEventListener("close", () => {
        clearInterval(timer);
        if (current !== d) return;
        current = null;
        if (!unlocked()) {
          onIdle?.();
          return;
        }
        invoke("mcp_approvals")
          .then((s) => {
            // 仅关闭窗口时申请仍在“当前授权”中，不在多份待办之间循环弹窗。
            const same = s.pending.find(r => r.id === req.id);
            if (same && req.tool === IMPORT_TOOL && !req.details.revision && same.details.revision) {
              showApproval(req.id);
              return;
            }
            if (same) {
              onIdle?.();
              return;
            }
            const next = s.pending[0];
            if (next) showApproval(next.id);
            else onIdle?.();
          })
          .catch((e) => {
            error(e);
            if (!current?.open) onIdle?.();
          });
      });
    } catch (e) {
      error(e);
    } finally {
      checking = false;
      // 查询期间可能已收到另一份申请，旧快照为空时也需要再次读取。
      if (refreshRequested) {
        const reopen = refreshOpenIfClosed;
        refreshRequested = false;
        refreshOpenIfClosed = false;
        void showApproval(undefined, { openIfClosed: reopen });
      }
    }
  }
  showApproval.sync = () => showApproval(undefined, { openIfClosed: false });
  showApproval.dismiss = () => {
    if (current?.open) {
      const prev = current;
      current = null;
      prev.close();
    }
    onIdle?.();
  };
  return showApproval;
}
