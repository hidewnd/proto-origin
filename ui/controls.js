// 全站统一终末地风格表单控件增强：
// 1. 自定义下拉选择框（<select>）
// 2. 自定义日期时间选择器（<input type="datetime-local">）
// 零依赖，100% 兼容原生 FormData、input/change 事件与 <dialog> Top Layer。

let activeMenu = null;
let activeTrigger = null;
let activeDtPopover = null;
let activeDtTrigger = null;
let openedAt = 0;
let initialized = false;

const isEn = () => document.documentElement.lang.startsWith("en");
const tr = (zh, en) => (isEn() ? en : zh);
const pad2 = (n) => String(n).padStart(2, "0");

export function closeSelectMenu() {
  if (activeMenu) {
    activeMenu.remove();
    activeMenu = null;
  }
  if (activeTrigger) {
    activeTrigger.setAttribute("aria-expanded", "false");
    activeTrigger = null;
  }
  if (activeDtPopover) {
    activeDtPopover.remove();
    activeDtPopover = null;
  }
  if (activeDtTrigger) {
    activeDtTrigger.setAttribute("aria-expanded", "false");
    activeDtTrigger = null;
  }
}

function selectedText(select) {
  const opt = select.options[select.selectedIndex] || select.options[0];
  return opt ? opt.textContent : "";
}

function positionFloating(trigger, panel, minWidth = 136, maxH = 260) {
  const rect = trigger.getBoundingClientRect();
  const w = Math.max(rect.width, minWidth);
  const actualH = Math.min(panel.scrollHeight || maxH, maxH);
  const spaceBelow = window.innerHeight - rect.bottom - 10;
  const spaceAbove = rect.top - 10;
  const openUp = spaceBelow < actualH && spaceAbove > spaceBelow;
  // 在紧凑独立窗口内限制浮层最大高度，避免下拉菜单超出窗口上下边界被裁剪。
  const avail = Math.max(112, (openUp ? spaceAbove : spaceBelow) - 6);

  panel.style.width = w + "px";
  panel.style.maxHeight = Math.min(maxH, avail) + "px";
  panel.style.left =
    Math.max(8, Math.min(rect.left, window.innerWidth - w - 8)) + "px";
  if (openUp) {
    panel.style.top = "auto";
    panel.style.bottom = window.innerHeight - rect.top + 5 + "px";
    panel.classList.add("ef-popover--up");
  } else {
    panel.style.bottom = "auto";
    panel.style.top = rect.bottom + 5 + "px";
    panel.classList.remove("ef-popover--up");
  }
}

/* =========================================================
   1. SELECT DROPDOWN
   ========================================================= */
function openSelectMenu(select, trigger) {
  const wasSame = activeTrigger === trigger;
  closeSelectMenu();
  if (wasSame || select.disabled) return;

  const menu = document.createElement("div");
  menu.className = "ef-select-menu";
  menu.setAttribute("role", "listbox");

  const options = [...select.options];
  options.forEach((opt, idx) => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "ef-select-option";
    item.setAttribute("role", "option");
    const isSelected = idx === select.selectedIndex;
    item.setAttribute("aria-selected", String(isSelected));
    item.disabled = opt.disabled;
    item.innerHTML = `<span class="ef-select-opt-label"></span><span class="ef-select-opt-mark" aria-hidden="true">${isSelected ? "✓" : ""}</span>`;
    item.querySelector(".ef-select-opt-label").textContent = opt.textContent;
    item.onclick = (e) => {
      e.stopPropagation();
      if (opt.disabled) return;
      if (select.selectedIndex !== idx) {
        select.selectedIndex = idx;
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
      trigger.querySelector(".ef-select-value").textContent = selectedText(select);
      closeSelectMenu();
      trigger.focus();
    };
    menu.append(item);
  });

  const host = select.closest("dialog[open]") || document.body;
  host.append(menu);
  positionFloating(trigger, menu, 136, 240);

  trigger.setAttribute("aria-expanded", "true");
  activeMenu = menu;
  activeTrigger = trigger;
  openedAt = performance.now();

  menu.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
}

function enhanceSelect(select) {
  // 标记为原生的选择器由系统处理键盘焦点和辅助功能，不能隐藏或替换。
  if (select.dataset.efEnhanced === "1" || select.multiple || select.hasAttribute("data-native")) return;
  select.dataset.efEnhanced = "1";

  const wrapper = document.createElement("div");
  wrapper.className = "ef-select";
  select.parentNode.insertBefore(wrapper, select);
  wrapper.append(select);
  select.classList.add("ef-select-native");
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "ef-select-trigger";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.disabled = select.disabled;
  if (select.id) {
    const label = document.querySelector(`label[for="${CSS.escape(select.id)}"]`);
    if (label) {
      if (!label.id) label.id = `lbl-${select.id}`;
      trigger.setAttribute("aria-labelledby", label.id);
    }
  }
  trigger.innerHTML = `<span class="ef-select-value"></span><svg class="ef-select-chevron" viewBox="0 0 12 12" fill="none" aria-hidden="true"><path d="M2.5 4.25L6 7.75L9.5 4.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="square"/></svg>`;
  trigger.querySelector(".ef-select-value").textContent = selectedText(select);

  trigger.addEventListener("click", (e) => {
    e.stopPropagation();
    openSelectMenu(select, trigger);
  });

  trigger.addEventListener("keydown", (e) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
      e.preventDefault();
      if (!activeMenu || activeTrigger !== trigger) openSelectMenu(select, trigger);
      if (activeMenu) {
        const opts = [...activeMenu.querySelectorAll(".ef-select-option:enabled")];
        const idx = opts.findIndex((o) => o.getAttribute("aria-selected") === "true");
        opts[Math.max(0, idx)]?.focus();
      }
    }
  });

  select.addEventListener("change", () => {
    trigger.querySelector(".ef-select-value").textContent = selectedText(select);
    trigger.disabled = select.disabled;
  });

  const optObserver = new MutationObserver(() => {
    trigger.querySelector(".ef-select-value").textContent = selectedText(select);
    trigger.disabled = select.disabled;
  });
  optObserver.observe(select, { childList: true, attributes: true, subtree: true });

  wrapper.append(trigger);
}

/* =========================================================
   2. DATETIME-LOCAL PICKER
   ========================================================= */
function parseLocalValue(val) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(val || "");
  if (!m) return null;
  return {
    year: Number(m[1]),
    month: Number(m[2]) - 1,
    day: Number(m[3]),
    hour: Number(m[4]),
    minute: Number(m[5]),
  };
}

function formatLocalValue(parts) {
  return `${parts.year}-${pad2(parts.month + 1)}-${pad2(parts.day)}T${pad2(parts.hour)}:${pad2(parts.minute)}`;
}

function formatDisplayDate(val) {
  const p = parseLocalValue(val);
  if (!p) return "";
  return `${p.year} / ${pad2(p.month + 1)} / ${pad2(p.day)}  ${pad2(p.hour)}:${pad2(p.minute)}`;
}

function emitNativeValue(input, nextVal) {
  if (input.value === nextVal) return;
  input.value = nextVal;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function syncDtDisplay(input, trigger, clearBtn) {
  const valEl = trigger.querySelector(".ef-dt-value");
  const formatted = formatDisplayDate(input.value);
  const host = trigger.closest(".ef-dt");
  if (formatted) {
    valEl.textContent = formatted;
    valEl.classList.remove("is-empty");
    clearBtn.hidden = false;
    host?.classList.add("has-value");
  } else {
    valEl.textContent = tr("未设置到期时间", "Not set");
    valEl.classList.add("is-empty");
    clearBtn.hidden = true;
    host?.classList.remove("has-value");
  }
}

function openDtPopover(input, trigger, clearBtn) {
  const wasSame = activeDtTrigger === trigger;
  closeSelectMenu();
  if (wasSame || input.disabled) return;

  const now = new Date();
  const initial = parseLocalValue(input.value) || {
    year: now.getFullYear(),
    month: now.getMonth(),
    day: now.getDate(),
    hour: 23,
    minute: 59,
  };
  let viewYear = initial.year;
  let viewMonth = initial.month;
  let sel = parseLocalValue(input.value);

  const pop = document.createElement("div");
  pop.className = "ef-dt-popover";
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", tr("选择日期与时间", "Select date & time"));

  const applyParts = (parts) => {
    sel = { ...parts };
    viewYear = parts.year;
    viewMonth = parts.month;
    emitNativeValue(input, formatLocalValue(parts));
    syncDtDisplay(input, trigger, clearBtn);
  };

  const renderPop = () => {
    const firstDay = new Date(viewYear, viewMonth, 1).getDay();
    const daysInMonth = new Date(viewYear, viewMonth + 1, 0).getDate();
    const prevDays = new Date(viewYear, viewMonth, 0).getDate();
    const weekdays = isEn()
      ? ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"]
      : ["日", "一", "二", "三", "四", "五", "六"];

    const cells = [];
    for (let i = firstDay - 1; i >= 0; i--) {
      const d = prevDays - i;
      const m = viewMonth === 0 ? 11 : viewMonth - 1;
      const y = viewMonth === 0 ? viewYear - 1 : viewYear;
      cells.push({ y, m, d, outside: true });
    }
    for (let d = 1; d <= daysInMonth; d++) {
      cells.push({ y: viewYear, m: viewMonth, d, outside: false });
    }
    const rest = 42 - cells.length;
    for (let d = 1; d <= rest; d++) {
      const m = viewMonth === 11 ? 0 : viewMonth + 1;
      const y = viewMonth === 11 ? viewYear + 1 : viewYear;
      cells.push({ y, m, d, outside: true });
    }

    const curHour = sel ? sel.hour : 23;
    const curMin = sel ? sel.minute : 59;

    pop.innerHTML = `
      <div class="ef-dt-head">
        <strong class="ef-dt-month">${viewYear}.${pad2(viewMonth + 1)}</strong>
        <div class="ef-dt-nav">
          <button type="button" data-dt="prev" aria-label="${tr("上个月", "Previous month")}">‹</button>
          <button type="button" data-dt="today">${tr("今天", "Today")}</button>
          <button type="button" data-dt="next" aria-label="${tr("下个月", "Next month")}">›</button>
        </div>
      </div>
      <div class="ef-dt-presets">
        <button type="button" data-days="7">+7${tr("天", "d")}</button>
        <button type="button" data-days="30">+30${tr("天", "d")}</button>
        <button type="button" data-days="90">+90${tr("天", "d")}</button>
        <button type="button" data-days="365">+1${tr("年", "y")}</button>
      </div>
      <div class="ef-dt-weekdays">${weekdays.map((w) => `<span>${w}</span>`).join("")}</div>
      <div class="ef-dt-grid">
        ${cells
          .map((c) => {
            const isToday =
              c.y === now.getFullYear() && c.m === now.getMonth() && c.d === now.getDate();
            const isSel =
              sel && c.y === sel.year && c.m === sel.month && c.d === sel.day;
            const cls = [
              "ef-dt-day",
              c.outside ? "is-outside" : "",
              isToday ? "is-today" : "",
              isSel ? "is-selected" : "",
            ]
              .filter(Boolean)
              .join(" ");
            return `<button type="button" class="${cls}" data-y="${c.y}" data-m="${c.m}" data-d="${c.d}">${c.d}</button>`;
          })
          .join("")}
      </div>
      <div class="ef-dt-time">
        <span class="ef-dt-time-label">${tr("时间", "TIME")}</span>
        <div class="ef-dt-stepper">
          <button type="button" data-step="h-">-</button>
          <input type="text" inputmode="numeric" maxlength="2" class="ef-dt-num" data-part="hour" value="${pad2(curHour)}" aria-label="${tr("小时", "Hour")}">
          <button type="button" data-step="h+">+</button>
        </div>
        <span class="ef-dt-colon">:</span>
        <div class="ef-dt-stepper">
          <button type="button" data-step="m-">-</button>
          <input type="text" inputmode="numeric" maxlength="2" class="ef-dt-num" data-part="minute" value="${pad2(curMin)}" aria-label="${tr("分钟", "Minute")}">
          <button type="button" data-step="m+">+</button>
        </div>
      </div>
      <div class="ef-dt-foot">
        <button type="button" class="ghost" data-dt="clear">${tr("清除", "Clear")}</button>
        <button type="button" class="primary" data-dt="done">${tr("确定", "Done")}</button>
      </div>
    `;
  };

  renderPop();
  const host = input.closest("dialog[open]") || document.body;
  host.append(pop);
  positionFloating(trigger, pop, 304, 380);

  trigger.setAttribute("aria-expanded", "true");
  activeDtPopover = pop;
  activeDtTrigger = trigger;
  openedAt = performance.now();

  pop.addEventListener("click", (e) => {
    e.stopPropagation();
    const btn = e.target.closest("button");
    if (!btn) return;

    if (btn.dataset.dt === "prev") {
      if (viewMonth === 0) { viewYear--; viewMonth = 11; }
      else viewMonth--;
      renderPop();
    } else if (btn.dataset.dt === "next") {
      if (viewMonth === 11) { viewYear++; viewMonth = 0; }
      else viewMonth++;
      renderPop();
    } else if (btn.dataset.dt === "today") {
      const d = new Date();
      applyParts({
        year: d.getFullYear(),
        month: d.getMonth(),
        day: d.getDate(),
        hour: sel ? sel.hour : d.getHours(),
        minute: sel ? sel.minute : d.getMinutes(),
      });
      renderPop();
    } else if (btn.dataset.days) {
      const d = new Date();
      d.setDate(d.getDate() + Number(btn.dataset.days));
      applyParts({
        year: d.getFullYear(),
        month: d.getMonth(),
        day: d.getDate(),
        hour: sel ? sel.hour : 23,
        minute: sel ? sel.minute : 59,
      });
      renderPop();
    } else if (btn.dataset.d) {
      applyParts({
        year: Number(btn.dataset.y),
        month: Number(btn.dataset.m),
        day: Number(btn.dataset.d),
        hour: sel ? sel.hour : 23,
        minute: sel ? sel.minute : 59,
      });
      renderPop();
    } else if (btn.dataset.step) {
      const base = sel || {
        year: viewYear,
        month: viewMonth,
        day: now.getDate(),
        hour: 23,
        minute: 59,
      };
      if (btn.dataset.step === "h+") base.hour = (base.hour + 1) % 24;
      if (btn.dataset.step === "h-") base.hour = (base.hour + 23) % 24;
      if (btn.dataset.step === "m+") base.minute = (base.minute + 5) % 60;
      if (btn.dataset.step === "m-") base.minute = (base.minute + 55) % 60;
      applyParts(base);
      renderPop();
    } else if (btn.dataset.dt === "clear") {
      sel = null;
      emitNativeValue(input, "");
      syncDtDisplay(input, trigger, clearBtn);
      closeSelectMenu();
      trigger.focus();
    } else if (btn.dataset.dt === "done") {
      if (!sel) {
        applyParts({
          year: viewYear,
          month: viewMonth,
          day: now.getDate(),
          hour: 23,
          minute: 59,
        });
      }
      closeSelectMenu();
      trigger.focus();
    }
  });

  pop.addEventListener("change", (e) => {
    const numInput = e.target.closest(".ef-dt-num");
    if (!numInput) return;
    const base = sel || {
      year: viewYear,
      month: viewMonth,
      day: now.getDate(),
      hour: 23,
      minute: 59,
    };
    const v = parseInt(numInput.value, 10);
    if (numInput.dataset.part === "hour" && !Number.isNaN(v)) {
      base.hour = Math.max(0, Math.min(23, v));
    } else if (numInput.dataset.part === "minute" && !Number.isNaN(v)) {
      base.minute = Math.max(0, Math.min(59, v));
    }
    applyParts(base);
    renderPop();
  });
}

function enhanceDatetime(input) {
  if (input.dataset.efEnhanced === "1") return;
  input.dataset.efEnhanced = "1";

  const wrapper = document.createElement("div");
  wrapper.className = "ef-dt";
  input.parentNode.insertBefore(wrapper, input);
  wrapper.append(input);
  input.classList.add("ef-select-native");
  input.tabIndex = -1;
  input.setAttribute("aria-hidden", "true");

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "ef-dt-trigger";
  trigger.setAttribute("aria-haspopup", "dialog");
  trigger.setAttribute("aria-expanded", "false");
  trigger.disabled = input.disabled;
  trigger.innerHTML = `<span class="ef-dt-value"></span>
    <span class="ef-dt-icons" aria-hidden="true">
      <svg class="ef-dt-cal" viewBox="0 0 16 16" fill="none">
        <rect x="2" y="3" width="12" height="11" rx="1" stroke="currentColor" stroke-width="1.3"/>
        <path d="M2 6.5H14M5.5 1.5V4M10.5 1.5V4" stroke="currentColor" stroke-width="1.3"/>
      </svg>
    </span>`;

  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.className = "ef-dt-clear icon-button";
  clearBtn.setAttribute("aria-label", tr("清除到期时间", "Clear expiration"));
  clearBtn.title = tr("清除", "Clear");
  clearBtn.textContent = "×";
  clearBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    emitNativeValue(input, "");
    syncDtDisplay(input, trigger, clearBtn);
    closeSelectMenu();
    trigger.focus();
  });

  syncDtDisplay(input, trigger, clearBtn);

  trigger.addEventListener("click", (e) => {
    e.stopPropagation();
    openDtPopover(input, trigger, clearBtn);
  });

  input.addEventListener("change", () => syncDtDisplay(input, trigger, clearBtn));

  wrapper.append(trigger, clearBtn);
}

export function scanControls(root = document) {
  for (const sel of root.querySelectorAll("select")) {
    enhanceSelect(sel);
  }
  for (const dt of root.querySelectorAll('input[type="datetime-local"]')) {
    enhanceDatetime(dt);
  }
}

export function initControls() {
  if (initialized) return;
  initialized = true;
  scanControls(document);

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType !== 1) continue;
        if (node.tagName === "SELECT") enhanceSelect(node);
        else if (node.tagName === "INPUT" && node.type === "datetime-local") enhanceDatetime(node);
        else if (node.querySelectorAll) scanControls(node);
      }
    }
  });
  observer.observe(document.body, { childList: true, subtree: true });

  document.addEventListener("pointerdown", (e) => {
    if (
      activeMenu &&
      !e.target.closest(".ef-select-menu") &&
      !e.target.closest(".ef-select-trigger")
    ) {
      closeSelectMenu();
    }
    if (
      activeDtPopover &&
      !e.target.closest(".ef-dt-popover") &&
      !e.target.closest(".ef-dt-trigger")
    ) {
      closeSelectMenu();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (!activeMenu && !activeDtPopover) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      const t = activeTrigger || activeDtTrigger;
      closeSelectMenu();
      t?.focus();
    } else if (activeMenu && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      const opts = [...activeMenu.querySelectorAll(".ef-select-option:enabled")];
      if (!opts.length) return;
      const pos = opts.indexOf(document.activeElement);
      const next =
        e.key === "ArrowDown"
          ? opts[(pos + 1) % opts.length]
          : opts[(pos - 1 + opts.length) % opts.length];
      next?.focus();
    }
  });

  window.addEventListener("resize", closeSelectMenu);
  window.addEventListener("blur", closeSelectMenu);
  document.addEventListener(
    "scroll",
    (e) => {
      if (performance.now() - openedAt < 180) return;
      if (
        (activeMenu || activeDtPopover) &&
        !e.target.closest?.(".ef-select-menu, .ef-dt-popover")
      ) {
        closeSelectMenu();
      }
    },
    true,
  );
}
