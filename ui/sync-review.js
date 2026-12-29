// 复核标识只来自解锁后的桌面快照。刷新时仅保留版本和范围都没变的选择。
import { describeGrantAccess, shortId } from "./file-import.js";

async function fetchSyncReviews({ invoke, alive, scheduleAt }, summaryOnly, onRefresh) {
  const result = await invoke("mcp_sync_review_list", { summary_only: summaryOnly });
  if (!alive()) return null;
  if (result.refresh_at) scheduleAt(result.refresh_at, onRefresh);
  return result;
}

export function mountSyncReviewNotice(container, env) {
  const { t, esc, run } = env;
  container.dataset.syncReviews = "";
  container.hidden = true;
  container.className = "sync-review-controls sync-banner warn";
  const refresh = async () => {
    const result = await fetchSyncReviews(env, true, refresh);
    if (!result) return;
    const { pending, items } = result;
    container.hidden = pending === 0;
    container.innerHTML = pending
      ? `<span>${esc(t(`有 ${items} 条新同步凭据命中 ${pending} 项已有授权，暂未开放访问`, `${items} synced items match ${pending} existing grants (access held)`))}</span>
         <button type="button" data-page="mcp" data-tab="sync-review">${esc(t("前往确认", "Review"))}</button>`
      : "";
  };
  container.addEventListener("sync-refresh", () => run(refresh));
  return refresh;
}

export function mountSyncReviews(panel, env) {
  const {
    t,
    esc,
    invoke,
    alive,
    run,
    modal,
    button,
    setTabBadge,
    date,
    fieldDisplayLabel,
    typeLabel,
    activateTab,
    toast,
  } = env;
  panel.dataset.syncReviews = "";
  const controls = document.createElement("div");
  controls.className = "sync-review-controls";
  const segment = document.createElement("div");
  segment.className = "sync-review-segment";
  const list = document.createElement("div");
  list.className = "sync-review-list";
  const footer = document.createElement("div");
  footer.className = "sync-review-controls sync-review-footer";
  const count = document.createElement("span");
  count.className = "sync-review-count";
  count.setAttribute("role", "status");
  const intro = document.createElement("p");
  intro.className = "muted sync-review-intro";
  intro.textContent = t(
    "新同步的凭据已存入本机，在确认放行前对以下已有授权码隐藏。",
    "Synced items are saved locally and hidden from existing auth codes below until you allow access.",
  );
  panel.append(intro, controls, list, footer);

  let data;
  let excluded = false;
  let revision = 0;

  const describe = (row) =>
    describeGrantAccess(row, {
      t,
      date,
      fieldLabel: (key) => fieldDisplayLabel(row.kind, key),
    });

  function decide(decision) {
    const selected = checked();
    if (!selected.length) return;
    const allow = decision === "allow";
    const codes = new Set(selected.map((r) => r.grant_id)).size;
    const items = new Set(selected.map((r) => r.item_id)).size;
    const title = allow ? t("允许按原范围访问", "Allow access") : t("保持排除", "Keep excluded");
    modal(title, ({ form, submit }) => {
      const summary = document.createElement("p");
      summary.textContent = t(
        `已选 ${items} 条凭据、${codes} 张授权码（共 ${selected.length} 项权限）。`,
        `${selected.length} decisions across ${items} items and ${codes} auth codes.`,
      );
      form.append(summary);
      const summaryList = document.createElement("div");
      summaryList.className = "sync-review-summary-list";
      for (const row of selected) {
        const info = describe(row);
        const line = document.createElement("div");
        line.className = "sync-review-summary";
        line.innerHTML = `<div class="sync-review-summary-head"><strong>${esc(row.name)}</strong><code>${esc(info.shortId)}</code><span class="mcp-status ${info.directPlaintext ? "error" : "inactive"}">${esc(info.accessText)}</span></div>
          <div class="sync-review-summary-meta">${esc(info.title)} · ${esc(info.modeText)} · ${esc(info.fieldsText)}</div>`;
        summaryList.append(line);
      }
      form.append(summaryList);
      const hint = document.createElement("p");
      hint.className = "sync-banner warn";
      hint.textContent = allow
        ? t(
            "将按各授权码原有范围开放访问（不改变暂停状态或到期时间）；后续如需停止访问，可暂停或吊销对应授权码。",
            "Grants access within each code's original scope without changing pause state or expiry. Pause or revoke a code later to stop access.",
          )
        : t(
            "所选授权码将继续无法访问对应凭据，后续可在「已排除」中重新放行。",
            "Selected codes remain blocked from these items. You can allow them later under Excluded.",
          );
      form.append(hint);
      submit(
        allow ? t("允许访问", "Allow access") : t("保持排除", "Keep excluded"),
        async (close) => {
          await invoke("mcp_sync_review_decide", {
            decision,
            reviews: selected.map((r) => r.review_id),
          });
          if (!alive()) return;
          close();
          await refresh();
          if (alive()) toast(t(`已处理 ${selected.length} 项授权`, `Updated ${selected.length} permissions`));
        },
      );
    });
  }

  const allowButton = button(t("允许所选", "Allow selected"), () => decide("allow"), "primary");
  const blockButton = button(t("保持排除", "Keep excluded"), () => decide("exclude"));
  const later = button(t("稍后处理", "Later"), () => {
    list.querySelectorAll("input:checked").forEach((input) => {
      input.checked = false;
    });
    updateCount();
    activateTab("grants");
  });
  footer.append(count, later, blockButton, allowButton);
  const pendingTab = button("", () => {
    excluded = false;
    render();
  });
  const excludedTab = button("", () => {
    excluded = true;
    render();
  });
  segment.append(pendingTab, excludedTab);
  const refreshBtn = button(t("刷新", "Refresh"), refresh);
  refreshBtn.classList.add("sync-review-refresh");
  controls.append(segment, refreshBtn);

  function checked() {
    return [...list.querySelectorAll("input:checked")].map((box) => data.rows[Number(box.value)]);
  }
  function updateCount() {
    const n = checked().length;
    count.textContent = t(`已选 ${n} 项`, `${n} selected`);
    allowButton.disabled = blockButton.disabled = n === 0;
  }
  list.addEventListener("change", updateCount);

  function render(retain = new Set()) {
    setTabBadge("sync-review", data.pending);
    const excludedCount = data.rows.length - data.pending;
    pendingTab.textContent = t(`待确认 · ${data.pending}`, `Pending · ${data.pending}`);
    excludedTab.textContent = t(`已排除 · ${excludedCount}`, `Excluded · ${excludedCount}`);
    pendingTab.setAttribute("aria-pressed", String(!excluded));
    excludedTab.setAttribute("aria-pressed", String(excluded));
    blockButton.hidden = later.hidden = excluded;
    const groups = new Map();
    data.rows.forEach((row, index) => {
      if ((row.state === "excluded") !== excluded) return;
      if (!groups.has(row.item_id)) groups.set(row.item_id, []);
      groups.get(row.item_id).push({ row, index });
    });
    list.replaceChildren();
    for (const entries of groups.values()) {
      const item = entries[0].row;
      const card = document.createElement("article");
      card.className = "mcp-grant sync-review-card";
      card.innerHTML = `<div class="sync-review-item-head">
          <div class="sync-review-item-title">
            <h3>${esc(item.name)}</h3>
            <code>${esc(shortId(item.item_id))}</code>
          </div>
          <div class="file-entry-tags">
            <span class="file-tag is-kind">${esc(typeLabel(item.kind))}</span>
            <span class="file-tag is-cat">${esc(item.category ?? t("未分类", "Uncategorized"))}</span>
          </div>
        </div>`;
      for (const { row, index } of entries) {
        const info = describe(row);
        const label = document.createElement("label");
        label.className = "sync-review-entry";
        label.innerHTML = `<input type="checkbox" value="${index}" ${retain.has(row.review_id) ? "checked" : ""}>
          <span><strong>${esc(info.title)}</strong> <code>${esc(info.shortId)}</code>
          <small>${esc(info.modeText)} · ${esc(info.fieldsText)}</small>
          <small>${esc(info.statusText)} · ${esc(info.expiresText)}</small>
          ${info.isolationWarning ? `<small class="error">${esc(info.isolationWarning)}</small>` : ""}</span>
          <span class="mcp-status ${info.directPlaintext ? "error" : "inactive"}">${esc(info.accessText)}</span>`;
        card.append(label);
      }
      list.append(card);
    }
    if (!groups.size) {
      const empty = document.createElement("p");
      empty.className = "mcp-empty";
      empty.textContent = excluded
        ? t("暂无已排除的授权", "No excluded permissions")
        : t("暂无待确认的同步授权", "No synced permissions to review");
      list.append(empty);
    }
    footer.hidden = groups.size === 0;
    updateCount();
  }

  async function refresh() {
    const current = ++revision;
    const next = await fetchSyncReviews(env, false, refresh);
    if (!next || current !== revision) return;
    const selected = new Set(checked().map((row) => row.review_id));
    data = next;
    render(selected);
  }
  panel.addEventListener("sync-refresh", () => run(refresh));
  return refresh;
}
