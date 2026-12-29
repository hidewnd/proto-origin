// 两个入口共用核对表。正文、文件身份与内容摘要都只在 Rust 侧处理。
export const IMPORT_TOOL = "import_local_files";
export const FILE_IMPORT_LIMITS = { files: 16, name: 100 };
export const shortId = (id) => String(id ?? "").slice(0, 8);

function noteChoice(t, { selected = true, marked = false } = {}) {
  return `<label class="file-note-choice">
    <input type="checkbox" data-edit-notes ${selected ? "" : "disabled"} ${selected && marked ? "checked" : ""}>
    <span>${t("允许本机受信任客户端编辑或清空这条非敏感备注", "Allow trusted local clients to edit or clear this non-sensitive note")}
      <small>${t("需开启元数据和备注整理，不授予读取权限。", "Requires metadata and note editing. Grants no read access.")}</small>
    </span>
  </label>`;
}

function fileSelection(root) {
  const selected = [];
  const notes_editable = [];
  for (const pick of root.querySelectorAll("[data-pick]:checked")) {
    const index = Number(pick.value);
    selected.push(index);
    if (pick.closest("[data-file-row]").querySelector("[data-edit-notes]:checked")) notes_editable.push(index);
  }
  return { selected, notes_editable };
}

function syncHint(synced, t) {
  return synced
    ? t(
        "已开启同步，新凭据将加密同步至已配对设备；接收端已有授权码需单独确认后才可访问。",
        "Sync is on. New items sync encrypted to paired devices; existing grants there require separate approval.",
      )
    : t("未开启同步，新凭据仅保存在本机。", "Sync is off. New items stay on this device.");
}

export function describeGrantAccess(grant, { t, date, fieldLabel }) {
  const hasSecret = grant.fields.some(([, secret]) => secret);
  const directPlaintext = !grant.isolated && hasSecret;
  return {
    title: grant.label || t("授权码", "Auth code"),
    shortId: shortId(grant.grant_id),
    modeText: grant.mode === "direct" ? t("直接读取", "Direct") : t("安全转发", "Proxied"),
    hasSecret,
    directPlaintext,
    accessText: !hasSecret
      ? t("仅元数据", "Metadata only")
      : grant.isolated
        ? t("密文隔离", "Secrets isolated")
        : t("可读明文", "Plaintext"),
    fieldsText: grant.fields.map(([key]) => (fieldLabel ? fieldLabel(key) : key)).join(t("、", ", ")),
    statusText: grant.status === "paused" ? t("已暂停", "Paused") : t("生效中", "Active"),
    expiresText: grant.expires_at
      ? date
        ? date(grant.expires_at)
        : new Date(grant.expires_at * 1000).toLocaleString(t("zh-CN", "en-US"))
      : t("长期有效", "No expiry"),
    isolationWarning:
      grant.mode === "direct" && grant.isolated && hasSecret
        ? t("关闭全局安全转发后可读明文", "Can read plaintext if global forwarding is turned off")
        : "",
  };
}

function syncBanner(synced, t, esc) {
  const icon = synced ? "icons/sync.png" : "icons/safe.png";
  const cls = synced ? "is-synced" : "is-local";
  return `<p class="file-sync ${cls}">
    <span class="glyph file-sync-icon" style="--glyph:url('${icon}')" aria-hidden="true"></span>
    <span>${esc(syncHint(synced, t))}</span>
  </p>`;
}

function renderGrantCard(grant, t, esc) {
  const info = describeGrantAccess(grant, { t });
  const meta = [info.modeText, info.fieldsText, info.statusText, info.expiresText].filter(Boolean).join(" · ");
  const accessClass = info.directPlaintext ? "error" : info.hasSecret ? "warn" : "inactive";
  return `<div class="file-grant">
    <div class="file-grant-head">
      <strong>${esc(info.title)}</strong>
      <code class="file-grant-id">${esc(info.shortId)}</code>
      <span class="mcp-status ${accessClass}">${esc(info.accessText)}</span>
    </div>
    ${meta ? `<div class="file-grant-meta">${esc(meta)}</div>` : ""}
    ${info.isolationWarning ? `<div class="file-grant-warn">${esc(info.isolationWarning)}</div>` : ""}
  </div>`;
}

const NON_EDITABLE_PROBLEMS = new Set(["skipped", "unreadable", "wsl", "size", "text", "duplicate"]);

export function mountFileReview(dialog, initial, { t, esc, invoke, requestId, onResize }) {
  const root = dialog.querySelector("[data-file-review]");
  const primary = dialog.querySelector(".actions .primary");
  const kinds = {
    rsa: t("SSH 私钥", "SSH private key"),
    ssh_public_key: t("SSH 公钥", "SSH public key"),
    certificate: t("TLS 证书", "TLS certificate"),
    token: t("令牌", "Token"),
    note: t("安全笔记", "Secure note"),
    recovery: t("恢复码", "Recovery codes"),
  };
  const hints = {
    ssh_public_key: t("仅保存公钥主体，自动去除末尾注释。公钥为非密文字段。", "Only key data is stored. The comment is removed. The public key is a non-secret field."),
    certificate: t("仅接受纯 PEM 证书或证书链，写入非密文字段。请勿包含私钥。", "Only PEM certificates or chains are accepted. The certificate field is non-secret. Do not include private keys."),
  };
  let data = initial;
  let dirty = false;

  function syncButtons() {
    const n = root.querySelectorAll("[data-pick]:checked").length;
    primary.disabled = !dirty && !n;
    primary.dataset.unavailable = String(primary.disabled);
    if (!data.revision) {
      primary.textContent = t(`仅本次导入（${n} 个文件）`, `Import once (${n})`);
      return;
    }
    primary.textContent = dirty ? t("重新核对", "Review changes") : t(`确认导入（${n}）`, `Import selected (${n})`);
    root.querySelector("[role=status]").textContent = dirty
      ? t("修改后请重新核对。", "Review changes before importing.")
      : t(`已选 ${n} / ${data.files.length} 项`, `${n} of ${data.files.length} selected`);
  }

  root.addEventListener("change", ({ target }) => {
    if (!target.hasAttribute("data-pick")) return;
    const note = target.closest("[data-file-row]").querySelector("[data-edit-notes]");
    if (note) {
      note.disabled = !target.checked;
      if (!target.checked) note.checked = false;
    }
    syncButtons();
  });

  // 首次审批只展示客户端提交的路径和元数据，桌面确认读取后才有复核版本号。
  if (!initial.revision) {
    const rows = initial.files.map((file, index) => {
      const hint = hints[file.kind];
      const categoryLabel = file.category_name ?? t("未分类", "Uncategorized");
      return `<li class="file-entry is-preview" data-file-row>
        <div class="file-preview-head">
          <label class="file-preview-pick">
            <input type="checkbox" data-pick checked value="${index}" aria-label="${esc(t("读取", "Read") + " " + file.name)}">
            <strong class="file-entry-title">${esc(file.name)}</strong>
          </label>
          <div class="file-entry-tags">
            <span class="file-tag is-kind">${esc(kinds[file.kind])}</span>
            <span class="file-tag is-cat">${esc(categoryLabel)}</span>
          </div>
        </div>
        <div class="file-path-box"><code dir="ltr">${esc(file.path)}</code></div>
        ${file.purpose ? `<div class="file-purpose-box"><span class="file-purpose-label">${esc(t("用途", "Purpose"))}</span><span class="file-purpose-text">${esc(file.purpose)}</span></div>` : ""}
        ${hint ? `<p class="file-kind-hint">${esc(hint)}</p>` : ""}
        ${noteChoice(t)}
      </li>`;
    }).join("");
    root.innerHTML = `${syncBanner(initial.synced, t, esc)}<ol class="file-preview-list">${rows}</ol>`;
    syncButtons();
    return { decision: () => fileSelection(root) };
  }

  const problems = {
    skipped: t("本次未勾选读取", "Unchecked"),
    duplicate: t("同批重复选择同一文件，已跳过", "Duplicate file in batch; skipped"),
    name: t("同类型下已存在同名条目，请改名", "Name already exists for this type; rename it"),
    ssh_reference: t("已有服务器按此名称关联密钥，请改名", "Referenced as a server's SSH key name; rename it"),
    public_key: t(
      "需为单行 OpenSSH 公钥（支持 Ed25519、RSA、ECDSA）",
      "Requires a single-line OpenSSH public key (Ed25519, RSA, or ECDSA)",
    ),
    certificate: t(
      "请选择仅含 X.509 证书的 PEM 文件，不能包含私钥、说明或其他内容",
      "Choose a PEM file containing only X.509 certificates, with no private keys, comments, or other data",
    ),
    metadata: t(
      "名称、分类或用途为空、超长或含控制字符",
      "Name, category, or note is empty, too long, or has control characters",
    ),
    category: t("所选分类已不存在，请重新选择", "Category no longer exists; select another"),
    category_exists: t("同名分类已存在，请直接从列表选择", "Category already exists; select it from the list"),
    grants: t(
      "命中下方已有授权码，请换分类、取消勾选或先吊销对应授权",
      "Matches existing grants below; change category, uncheck, or revoke them first",
    ),
    unreadable: t("文件不可读，或路径包含符号链接/硬链接", "File is unreadable or path contains links"),
    wsl: t(
      "无法从 WSL 读取：请确认发行版已安装 Python 3 且目标为原生文件系统内的普通文件",
      "Cannot read from WSL: ensure Python 3 is installed and the path is a regular file on the Linux filesystem",
    ),
    size: t(`文件须非空且不超过 ${initial.limit} KiB`, `File must be non-empty and up to ${initial.limit} KiB`),
    text: t(
      "仅支持非空 UTF-8 文本文件（不含控制字符）",
      "Only non-empty UTF-8 text without control characters is supported",
    ),
  };
  const picker = (name, options) => `<span class="ef-select"><select data-native name="${name}">${options}</select>
    <span class="glyph ef-select-chevron" style="--glyph:url('icons/down.png')" aria-hidden="true"></span></span>`;

  function categoryOptions(file) {
    const list = data.categories.map(
      (c) => `<option value="${esc(c.id)}" ${c.id === file.category ? "selected" : ""}>${esc(c.name)}</option>`,
    );
    if (data.uncategorized) list.unshift(`<option value="">${t("未分类", "Uncategorized")}</option>`);
    if (!requestId) {
      list.push(
        `<option value="new" ${file.new_category != null ? "selected" : ""}>${t("新建分类…", "New category…")}</option>`,
      );
    }
    if (file.category && !data.categories.some((c) => c.id === file.category)) {
      list.unshift(`<option value="${esc(file.category)}" disabled selected>${t("请重新选择", "Choose a category")}</option>`);
    }
    return list.join("");
  }

  function renderFields(file, label) {
    const typeControl = requestId
      ? `<span class="file-readonly-val">${esc(label)}</span>`
      : picker(
          "kind",
          data.kinds
            .map((k) => `<option value="${esc(k)}" ${k === file.kind ? "selected" : ""}>${esc(kinds[k])}</option>`)
            .join(""),
        );
    const extraFields = !requestId
      ? `<label class="file-new" ${file.new_category == null ? "hidden" : ""}>${t("新分类名称", "New category name")}<input name="new_category" maxlength="${FILE_IMPORT_LIMITS.name}" autocomplete="off" value="${esc(file.new_category)}"></label>
         <label class="file-purpose">${t("非敏感用途说明（可选）", "Non-sensitive purpose (optional)")}<textarea name="purpose" rows="2" maxlength="${data.purpose_limit}" autocomplete="off">${esc(file.purpose)}</textarea></label>`
      : file.purpose
        ? `<div class="file-purpose file-purpose-box"><span class="file-purpose-label">${t("用途", "Purpose")}</span><span class="file-purpose-text">${esc(file.purpose)}</span></div>`
        : "";
    return `<div class="file-inputs">
      <label>${t("名称", "Name")}<input name="name" value="${esc(file.name)}" maxlength="${FILE_IMPORT_LIMITS.name}" autocomplete="off"></label>
      <label>${t("类型", "Type")}${typeControl}</label>
      <label>${t("分类", "Category")}${picker("category", categoryOptions(file))}</label>
      ${extraFields}
    </div>`;
  }

  function renderEntry(file, check, index, retain) {
    const pick = !check.problem && (retain ? retain.selected.includes(index) : !check.similar);
    const editable = !NON_EDITABLE_PROBLEMS.has(check.problem);
    const label = kinds[file.kind];
    const isSimilar = Boolean(check.similar && check.problem !== "duplicate");
    const stateClasses = [
      check.problem ? "is-blocked" : "",
      isSimilar ? "is-similar" : "",
    ]
      .filter(Boolean)
      .join(" ");
    const body = editable
      ? renderFields(file, label)
      : `<div class="file-readonly-summary"><strong class="file-entry-title">${esc(file.name)}</strong><span class="file-tag is-kind">${esc(label)}</span></div>`;
    const hint = hints[file.kind];
    const marked = (retain?.notes_editable ?? data.notes_editable).includes(index);
    const problemNote = check.problem ? `<p class="file-problem">${esc(problems[check.problem])}</p>` : "";
    const similarNote = isSimilar
      ? `<p class="file-warning">${t("与已有凭据内容相同，勾选可另存副本", "Content matches an existing item; check to save a copy")}</p>`
      : "";
    const grants = check.grants.length
      ? `<div class="file-grants-wrap">
          <div class="file-grants-title">${esc(t(`命中 ${check.grants.length} 项已有授权`, `Matches ${check.grants.length} existing grant(s)`))}</div>
          ${check.grants.map((grant) => renderGrantCard(grant, t, esc)).join("")}
        </div>`
      : "";
    return `<article class="file-entry ${stateClasses}" data-file-row>
      <label class="file-path"><input type="checkbox" data-pick value="${index}" ${check.problem ? "disabled" : ""} ${pick ? "checked" : ""}>
        <code dir="ltr">${esc(file.path)}</code></label>
      ${body}
      ${hint ? `<p class="file-kind-hint">${esc(hint)}</p>` : ""}
      ${editable ? noteChoice(t, { selected: pick, marked }) : ""}
      ${problemNote}
      ${similarNote}
      ${grants}
    </article>`;
  }

  function render(retain) {
    root.innerHTML = `${syncBanner(data.synced, t, esc)}
      <div class="file-count"><strong role="status"></strong><span class="file-immutable-pill">${t("原文件保持不变", "Originals unchanged")}</span></div>
      ${data.files.map((file, index) => renderEntry(file, data.checks[index], index, retain)).join("")}`;
    syncButtons();
    onResize?.(dialog);
  }

  root.addEventListener("input", (event) => {
    if (!event.target.name) return;
    if (event.target.name === "purpose") {
      event.target.closest("article").querySelector("[data-edit-notes]").checked = false;
    }
    dirty = true;
    syncButtons();
  });
  root.addEventListener("change", (event) => {
    if (!event.target.name) return;
    dirty = true;
    if (event.target.name === "category" && !requestId) {
      const extra = event.target.closest("article").querySelector(".file-new");
      extra.hidden = event.target.value !== "new";
      if (!extra.hidden) extra.querySelector("input").focus();
    }
    syncButtons();
  });
  render();

  return {
    get revision() {
      return data.revision;
    },
    async decision() {
      const selection = fileSelection(root);
      if (!dirty) {
        if (!selection.selected.length) throw t("请至少选择一个可导入文件", "Select at least one available file");
        return { revision: data.revision, ...selection };
      }
      const files = [...root.querySelectorAll("article")].map((row, i) => {
        const file = { ...data.files[i] };
        const input = (key) => row.querySelector(`[name="${key}"]`);
        if (!input("name")) return file;
        file.name = input("name").value.trim();
        const category = input("category").value;
        file.category = category && category !== "new" ? category : null;
        if (!requestId) {
          file.kind = input("kind").value;
          file.purpose = input("purpose").value.trim() || undefined;
          file.new_category = category === "new" ? input("new_category").value.trim() : undefined;
        }
        return file;
      });
      const next = await invoke(requestId ? "mcp_import_review" : "file_import_review", {
        id: requestId,
        revision: data.revision,
        files,
      });
      if (!dialog.open) return;
      // 修改后新增的重复提示必须重新勾选，避免沿用旧清单的选择。
      selection.selected = selection.selected.filter((i) => !next.checks[i].similar || data.checks[i].similar);
      data = next;
      dirty = false;
      render(selection);
    },
  };
}

export async function importLocalFiles(context) {
  const { t, invoke, modal, run, onImported } = context;
  const errors = {
    IMPORT_PATH: t("请选择绝对路径有效的本地文件。", "Choose local files with valid absolute paths."),
    IMPORT_LIMIT: t(
      `每批最多选择 ${FILE_IMPORT_LIMITS.files} 个文件。`,
      `Select up to ${FILE_IMPORT_LIMITS.files} files per batch.`,
    ),
    IMPORT_EXPIRED: t("预览已失效，请重新选择文件。", "Preview expired. Select the files again."),
    IMPORT_CHANGED: t(
      "文件、分类、同步状态或授权已变化，本次未导入，请重新选择。",
      "Files, categories, sync, or grants changed. Nothing was imported; select the files again.",
    ),
  };
  let preview;
  try {
    preview = await invoke("file_import_preview");
  } catch (error) {
    throw errors[error] ?? error;
  }
  if (!preview) return;
  let committed = false;
  const dialog = modal(
    t("从本地凭据文件导入", "Import local credentials"),
    `<p class="muted">${t(`支持非空 UTF-8 文本，单文件不超过 ${preview.limit} KiB。`, `Non-empty UTF-8 text, up to ${preview.limit} KiB per file.`)}</p><div data-file-review></div>`,
    [
      [t("取消", "Cancel"), "ghost", () => {}],
      [
        t("确认导入", "Import"),
        "primary",
        async () => {
          dialog.dataset.busy = "true";
          dialog.querySelector(".dialog-body").inert = true;
          cancel.disabled = true;
          try {
            const decision = await review.decision();
            if (!decision) return false;
            const result = await invoke("file_import", decision);
            committed = true;
            run(() =>
              onImported({
                nextCategory: "all",
                message: t(`已导入 ${result.count} 条凭据`, `Imported ${result.count} credentials`),
              }),
            );
          } catch (error) {
            throw errors[error] ?? error;
          } finally {
            delete dialog.dataset.busy;
            dialog.querySelector(".dialog-body").inert = false;
            cancel.disabled = false;
          }
        },
      ],
    ],
  );
  dialog.classList.add("file-dialog");
  const cancel = dialog.querySelector(".actions .ghost");
  const review = mountFileReview(dialog, preview, context);
  dialog.oncancel = (event) => {
    if (dialog.dataset.busy) event.preventDefault();
  };
  dialog.onclose = () => {
    if (!committed) run(() => invoke("file_import_cancel", { revision: review.revision }));
  };
}
