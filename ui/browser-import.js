import { importLocalFiles } from "./file-import.js";

const browsers = ["Edge", "Chrome", "Firefox"];

export function mountBrowserImport(root, context) {
  const { t, icon, modal, invoke, run } = context;
  const label = (name) => t(`从 ${name} 导入`, `Import from ${name}`);
  const help = t("如何导出密码？", "How to export passwords");
  const warning = t("CSV 文件含明文密码，请在导入后删除。", "The CSV contains plain-text passwords. Delete it after importing.");
  root.innerHTML = `<button type="button" class="import-main" data-browser="${browsers[0]}" aria-description="${label(browsers[0])}">
      <svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
        <path d="M8 1.5v8M4.5 6 8 9.5 11.5 6M2 9.5V14h12V9.5"/>
      </svg>${t("一键导入", "Import")}
    </button>
    <button type="button" class="import-toggle" aria-controls="import-sources" aria-expanded="false" aria-label="${t("选择导入来源", "Choose import source")}">${icon("down")}</button>
    <div id="import-sources" hidden>
      <div class="import-options">
        ${browsers.map((name, index) => `<button type="button" data-browser="${name}">${label(name)}${index === 0 ? `<small>${t("默认", "Default")}</small>` : ""}</button>`).join("")}
        <button type="button" data-local-files>${t("从本地凭据文件导入", "Import local credentials")}</button>
        <button type="button" class="import-help">${help}</button>
      </div>
    </div>`;

  const toggle = root.querySelector(".import-toggle");
  const menu = root.querySelector("#import-sources");
  const options = [...menu.querySelectorAll("button")];
  let closeTimer;
  const showMenu = (open) => {
    clearTimeout(closeTimer);
    menu.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
  };
  root.onpointerenter = (event) => {
    if (event.pointerType === "mouse" && !root.hasAttribute("aria-busy")) showMenu(true);
  };
  root.onpointerleave = () => {
    // 从圆角斜移到更宽的菜单时，指针可能短暂离开按钮的命中区域。
    if (!menu.hidden && !menu.contains(document.activeElement)) {
      closeTimer = setTimeout(() => showMenu(false), 180);
    }
  };
  root.addEventListener("focusout", (event) => {
    if (!root.contains(event.relatedTarget) && (event.relatedTarget || !root.matches(":hover"))) {
      showMenu(false);
    }
  });
  root.onkeydown = (event) => {
    if (event.key === "Escape" && !menu.hidden) {
      event.preventDefault();
      showMenu(false);
      toggle.focus();
    } else if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      showMenu(true);
      const index = options.indexOf(event.target);
      const next = event.key === "ArrowDown" ? index + 1 : (index < 0 ? -1 : index - 1);
      options[(next + options.length) % options.length].focus();
    }
  };
  root.onclick = (event) => {
    const button = event.target.closest("button");
    if (!button || root.hasAttribute("aria-busy")) return;
    if (button === toggle) {
      showMenu(true);
      if (event.detail === 0) options[0].focus();
      else toggle.focus();
      return;
    }
    showMenu(false);
    if (menu.contains(button)) toggle.focus();
    const browser = button.dataset.browser;
    if (button.classList.contains("import-help")) {
      modal(help, `<dl class="import-guide">
        <dt>Edge</dt><dd>${t("打开菜单 → 密码 → 更多选项 → 导出密码。", "Menu → Passwords → More options → Export passwords.")}</dd>
        <dt>Chrome</dt><dd>${t("打开 Google 密码管理工具 → 设置 → 导出密码 → 下载文件。", "Google Password Manager → Settings → Export passwords → Download file.")}</dd>
        <dt>Firefox</dt><dd>${t("打开菜单 → 密码 → 更多选项 → 导出密码。", "Menu → Passwords → More options → Export passwords.")}</dd>
      </dl><p class="muted">${t("按浏览器提示完成验证，再从「一键导入」选择导出的 CSV 文件。", "Follow the browser’s verification prompts, then choose the exported CSV under Import. ")}${warning}</p>`,
      [[t("知道了", "Got it"), "primary", () => {}]]);
      return;
    }
    run(async () => {
      root.setAttribute("aria-busy", "true");
      try {
        if (button.hasAttribute("data-local-files")) {
          await importLocalFiles(context);
          return;
        }
        const preview = await invoke("browser_import_preview", { browser });
        if (preview) showPreview(preview, label(browser), warning, context);
      } catch (cause) {
        const messages = {
          IMPORT_CSV_READ: t("无法读取文件，请选择浏览器导出的 UTF-8 CSV。", "Choose a readable UTF-8 CSV exported by your browser."),
          IMPORT_CSV_HEADER: t("需要包含 url、username 和 password 列的浏览器 CSV。", "The CSV must include url, username and password columns."),
          IMPORT_CSV_FORMAT: t("CSV 列数或引号格式有误，请重新导出。", "Invalid CSV columns or quotation marks. Export the file again."),
          IMPORT_CSV_EMPTY: t("没有可导入的记录。请检查网址、登录名和密码是否齐全。", "No logins found with a website, username and password."),
          IMPORT_CSV_LIMIT: t("一次最多导入 10,000 条，文件不能超过 16 MB。", "Choose a file up to 16 MB with at most 10,000 rows."),
        };
        throw messages[cause] ?? cause;
      } finally {
        root.removeAttribute("aria-busy");
      }
    });
  };
}

function showPreview({ id, rows, skipped }, title, warning, context) {
  const { t, esc, icon, modal, invoke, run, onImported, categoryOptions } = context;
  const duplicates = rows.filter((row) => row.duplicate).length;
  const filterLabel = t("筛选网站或登录名", "Filter sites or usernames");
  const body = `<div class="import-tools">
      <label for="import-category">${t("统一分类", "Category")}</label>
      <select id="import-category">${categoryOptions()}</select>
      <div class="searchbox">${icon("search")}<input type="search" autocomplete="off" placeholder="${filterLabel}" aria-label="${filterLabel}"></div>
    </div>
    <input class="import-new-category" maxlength="100" required hidden autocomplete="off" aria-label="${t("分类名称", "Category name")}" placeholder="${t("输入新分类名称", "New category name")}">
    <div class="import-list${duplicates ? " has-duplicates" : ""}">
      <div class="import-row import-heading">
        <input type="checkbox" aria-label="${t("全选筛选结果", "Select all matching logins")}">
        <span>${t("网站", "Website")}</span><span>${t("登录名", "Username")}</span>${duplicates ? `<span aria-hidden="true"></span>` : ""}
      </div>
      ${rows.map((row, i) => `<label class="import-row">
        <input type="checkbox" value="${i}" ${row.duplicate ? "" : "checked"}>
        <span><strong title="${esc(row.name)}">${esc(row.name)}</strong><small title="${esc(row.website)}">${esc(row.website)}</small></span>
        <span title="${esc(row.username)}">${esc(row.username)}</span>
        ${row.duplicate ? `<small class="import-duplicate">${t("可能重复", "Same login")}</small>` : ""}
      </label>`).join("")}
      <p class="muted" hidden>${t("未找到匹配的记录", "No matching logins")}</p>
    </div>
    <div class="import-hints">
      ${duplicates ? `<p>${t(`有 ${duplicates} 条记录的网址和登录名重复。勾选后将另存为新条目。`, `Matching website and username (${duplicates}). Select to save a separate copy.`)}</p>` : ""}
      ${skipped ? `<p>${t(`已跳过 ${skipped} 条缺少网址、登录名或密码的记录。`, `Skipped ${skipped} ${skipped === 1 ? "row" : "rows"} missing a website, username or password.`)}</p>` : ""}
      <p>${t("导入的条目沿用当前协议库的同步和 MCP 授权设置。", "Imported logins follow this vault’s sync and MCP permissions.")}</p>
      <p class="import-security-note">${icon("lock")}<span>${warning}</span></p>
    </div>`;

  let committed = false;
  const dialog = modal(title, body, [
    [t("取消", "Cancel"), "ghost", () => {}],
    [t("确认导入", "Import logins"), "primary", async () => {
      if (!categoryName.hidden && !categoryName.reportValidity()) return false;
      const target = picker.value === "new" ? { name: categoryName.value.trim() } : picker.value || null;
      const selected = checks.filter((box) => box.checked).map((box) => Number(box.value));
      dialog.dataset.busy = "true";
      dialog.querySelector(".dialog-body").inert = true;
      cancel.disabled = true;
      confirm.textContent = t("正在导入…", "Importing…");
      try {
        const result = await invoke("browser_import", { id, category: target, selected });
        committed = true;
        run(() =>
          onImported({
            nextCategory: result.category,
            message: t(`已导入 ${result.count} 条账号密码`, `Imported ${result.count} logins`),
          }),
        );
      } catch (cause) {
        delete dialog.dataset.busy;
        dialog.querySelector(".dialog-body").inert = false;
        cancel.disabled = false;
        confirm.textContent = t("确认导入", "Import logins");
        if (cause === "IMPORT_EXPIRED") throw t("预览已失效，请重新选择文件。", "Preview expired. Choose the file again.");
        throw cause;
      }
    }],
  ]);
  dialog.classList.add("import-dialog");
  dialog.setAttribute("aria-label", title);
  const picker = dialog.querySelector("#import-category");
  const categoryName = dialog.querySelector(".import-new-category");
  const search = dialog.querySelector('input[type="search"]');
  const list = dialog.querySelector(".import-list");
  const all = list.querySelector(".import-heading input");
  const checks = [...list.querySelectorAll("label input")];
  const [cancel, confirm] = dialog.querySelectorAll(".actions button");
  const count = document.createElement("span");
  count.setAttribute("role", "status");
  dialog.querySelector(".actions").prepend(count);
  const update = () => {
    const selected = checks.filter((box) => box.checked).length;
    const visible = checks.filter((box) => !box.parentElement.hidden);
    const checked = visible.filter((box) => box.checked).length;
    const hidden = selected - checked;
    count.textContent = t(`已选 ${selected} / ${rows.length} 项`, `${selected} of ${rows.length} selected`)
      + (hidden ? t(`（含筛选外 ${hidden} 项）`, ` (including ${hidden} hidden)`) : "");
    confirm.disabled = selected === 0;
    all.disabled = !visible.length;
    all.checked = visible.length > 0 && checked === visible.length;
    all.indeterminate = checked > 0 && !all.checked;
    list.querySelector("p").hidden = visible.length > 0;
  };
  picker.onchange = () => {
    categoryName.hidden = picker.value !== "new";
    // 等统一下拉控件关闭并还原焦点后，再将光标交给分类名称输入框。
    if (!categoryName.hidden) queueMicrotask(() => categoryName.focus());
  };
  list.onchange = (event) => {
    if (event.target === all) {
      for (const box of checks) if (!box.parentElement.hidden) box.checked = all.checked;
    }
    update();
  };
  search.oninput = () => {
    const term = search.value.trim().toLowerCase();
    rows.forEach((row, i) => {
      checks[i].parentElement.hidden = ![row.name, row.website, row.username].some((text) => text.toLowerCase().includes(term));
    });
    list.scrollTop = 0;
    update();
  };
  dialog.oncancel = (event) => {
    if (dialog.dataset.busy) event.preventDefault();
  };
  dialog.onclose = () => {
    if (!committed) run(() => invoke("browser_import_cancel", { id }));
  };
  update();
}
