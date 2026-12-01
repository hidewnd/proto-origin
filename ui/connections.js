// 该模块只持有当前连接页；导航或锁定时销毁整页，避免一次性码和已显示密值留在 DOM。
let current = null;
const defaultRelayUrl = "https://192.168.3.61:8743";

export function clearConnections() {
  if (!current) return;
  current.active = false;
  for (const el of current.el.querySelectorAll("input,textarea")) el.value = "";
  for (const el of current.el.querySelectorAll("dialog")) {
    if (el.open) el.close();
  }
  current.el.replaceChildren();
  current = null;
}

export async function renderConnections(ctx, page = "sync") {
  clearConnections();
  const session = { el: ctx.el, active: true };
  current = session;
  const { el, invoke: nativeInvoke, t, escape: esc } = ctx;
  const explanations = {
    AUTH_INVALID: t(
      "设备认证无效。请通过另一台已授权设备重新配对。",
      "Device authentication is invalid. Pair again through another authorized device.",
    ),
    DEVICE_REVOKED: t(
      "此设备已被撤销，已停止同步。请在另一台已授权设备核对后重新配对。",
      "This device was revoked and syncing has stopped. Verify it on another authorized device and pair again.",
    ),
    ALREADY_BOUND: t(
      "中继已绑定已有库。请改用「加入另一台设备的库」；恢复的备份可选择核对当前库差异。",
      "The relay already holds a vault. Use Join another device’s vault; restored backups can choose to reconcile the current vault.",
    ),
    RELAY_ALREADY_BOUND_JOIN: t(
      "此中继已有库，本机尚无匹配设备身份。请通过已授权设备发起加入；恢复的副本可在领取时勾选核对当前库差异。",
      "This relay already holds a vault and this device has no matching identity. Request to join through an authorized device; a restored copy can select reconciliation when claiming.",
    ),
    EXISTING_VAULT_MISMATCH: t(
      "当前本地库与批准加入的库标识不同，未进行对账。请选择正确的恢复副本，或取消对账选项后加入独立库。",
      "The current local vault identity differs from the approved vault. Reconciliation was refused. Select the correct restored copy, or leave reconciliation unchecked to join a separate vault.",
    ),
    EXISTING_KEY_MISMATCH: t(
      "当前库的密钥与批准库不匹配，未进行对账。请核对是否恢复了正确备份；也可取消对账选项后加入独立库。",
      "The current vault key does not match the approved vault. Reconciliation was refused. Check that you restored the correct backup, or leave reconciliation unchecked to join a separate vault.",
    ),
    UNBIND_BEFORE_RECONCILE: t(
      "当前库仍绑定中继。请先在设备与同步中核对待同步数量并确认解绑，再选择用当前库对账。",
      "The current vault is still bound. Review pending operations in Devices & sync and confirm unbinding before reconciling this vault.",
    ),
    NOT_BOUND: t(
      "中继尚未绑定库。请先在原设备使用一次性首绑凭据绑定。",
      "The relay has no bound vault. First bind it from the original device using the one-time bootstrap credential.",
    ),
    RELAY_NOT_READY: t(
      "中继尚未就绪。请检查服务器与数据库健康状态，恢复后重试；本机内容保留。",
      "The relay is not ready. Check its server and database health, then retry. Local contents are preserved.",
    ),
    DATABASE_UNAVAILABLE: t(
      "中继数据库不可用。请恢复所选数据库连接后重试，本机待同步更改保留。",
      "The relay database is unavailable. Restore the selected database connection and retry. Local pending changes are preserved.",
    ),
    PROTOCOL_INCOMPATIBLE: t(
      "桌面与中继协议不兼容。请升级到相互兼容的版本后重试。",
      "Desktop and relay protocol versions are incompatible. Update them to compatible versions and retry.",
    ),
    CURSOR_INVALID: t(
      "同步游标已失效，需要重新核对两端记录。请重试同步，在冲突区确认差异；不会自动覆盖本机内容。",
      "The sync cursor is invalid. Retry sync to reconcile both sides, then review differences under conflicts. Local contents are not overwritten automatically.",
    ),
    PAIRING_EXPIRED: t(
      "配对请求已过期。请重新发起加入，并重新核对双方指纹。",
      "The pairing request expired. Request to join again and compare both fingerprints again.",
    ),
    PAIRING_CANCELLED: t(
      "配对请求已取消。需要加入时请重新发起并核对指纹。",
      "The pairing request was canceled. Create a new request and compare fingerprints to join.",
    ),
    PAIRING_NOT_FOUND: t(
      "找不到此配对请求。请重新发起加入并核对指纹。",
      "This pairing request was not found. Create a new request and compare fingerprints.",
    ),
    FINGERPRINT_MISMATCH: t(
      "对端公钥指纹不匹配，未交付或接受密钥。请在对端屏幕重新逐字核对，不能仅凭设备名批准。",
      "The peer public key fingerprint does not match. No key was delivered or accepted. Compare it again on the peer screen; do not approve by device label alone.",
    ),
    BOOTSTRAP_INVALID: t(
      "首绑凭据无效或已使用。请核对随交付保存的凭据文件；已绑定的中继请改走加入流程。",
      "The bootstrap credential is invalid or already used. Check the separately delivered credential file. Use the join flow if the relay is already bound.",
    ),
    ALREADY_CLAIMED: t(
      "此请求已被领取，不能再次领取或取消。请打开已加入的库，或从已授权设备撤销其设备身份。",
      "This request was already claimed and cannot be claimed or canceled again. Open the joined vault, or revoke its device from an authorized device.",
    ),
    ALREADY_DECIDED: t(
      "此配对请求已有决定。请在申请端检查领取结果；需要重试时发起新请求。",
      "This pairing request already has a decision. Check the result on the applicant device, or create a new request.",
    ),
    VAULT_MISMATCH: t(
      "库标识不一致，已拒绝覆盖或对账。请选择对应的本地库，或以独立库方式加入。",
      "Vault identities do not match. Overwriting or reconciliation was refused. Select the matching local vault, or join as a separate vault.",
    ),
    PROOF_INVALID: t(
      "设备身份验证失败。请重新发起配对并核对双方指纹。",
      "Device identity verification failed. Create a new pairing request and compare both fingerprints.",
    ),
    PACKET_MISMATCH: t(
      "配对交付与请求不匹配，未接受密钥。请取消并重新配对，核对双方指纹。",
      "The pairing delivery does not match the request. No key was accepted. Cancel and pair again, comparing both fingerprints.",
    ),
    DEVICE_NOT_FOUND: t(
      "设备记录不存在。请刷新设备列表；需要同步时重新配对。",
      "The device record was not found. Refresh the device list and pair again if needed.",
    ),
    OP_REUSED: t(
      "此操作标识已用于不同内容。请刷新当前页面，再重新执行操作。",
      "This operation ID was used for different contents. Refresh this page and try the operation again.",
    ),
    CHANGE_LOG_INCOMPLETE: t(
      "中继变更记录不完整。请检查并恢复中继备份，再核对两端差异；本机内容保留。",
      "The relay change log is incomplete. Check and restore the relay backup, then reconcile both sides. Local contents are preserved.",
    ),
    REQUEST_TOO_LARGE: t(
      "请求超过中继大小限制。请缩小单条内容，或检查中继的请求限制后重试。",
      "The request exceeds the relay size limit. Reduce the item size or check relay request limits and retry.",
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
  const statusText = (value) =>
    ({
      active: t("有效", "Active"),
      revoked: t("已撤销", "Revoked"),
      expired: t("已过期", "Expired"),
      pending: t("待批准", "Pending"),
      rejected: t("已拒绝", "Rejected"),
      joined: t("已加入", "Joined"),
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
  const modal = (title, build) => {
    if (!alive()) return;
    const dialog = document.createElement("dialog");
    dialog.className = "connection-dialog";
    const header = document.createElement("h2");
    header.textContent = title;
    const form = document.createElement("form");
    form.className = "connection-form";
    const feedback = document.createElement("p");
    feedback.setAttribute("role", "alert");
    feedback.className = "connection-error";
    const actions = document.createElement("div");
    actions.className = "connection-actions";
    const close = () => {
      for (const input of dialog.querySelectorAll("input,textarea"))
        input.value = "";
      dialog.close();
      dialog.remove();
    };
    actions.append(button(t("关闭", "Close"), close));
    dialog.append(header, form, feedback, actions);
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
    build({ form, actions, submit, close, dialog });
    dialog.showModal();
  };
  const rerender = async () => {
    if (alive()) await renderConnections(ctx, page);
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
  el.innerHTML = `<header class="connection-heading"><p class="eyebrow">${h(t("协议源石 / 连接", "PROTOORIGIN / CONNECTIONS"))}</p><h1>${h(page === "mcp" ? t("MCP 授权", "MCP access") : page === "join" ? t("加入已有设备的库", "Join an existing vault") : t("设备与同步", "Devices & sync"))}</h1></header>`;

  function joinForm(parent) {
    message(
      parent,
      t(
        "两端分别展示自己的公钥指纹。请通过可信渠道逐字核对；设备名称不能证明身份。",
        "Each device shows its own public key fingerprint. Compare both through a trusted channel; a device label does not prove identity.",
      ),
    );
    parent.append(
      button(t("发起加入请求", "Request to join"), () =>
        modal(t("加入已有库", "Join an existing vault"), ({ form, submit }) => {
          const url = formField(
            form,
            t("中继 HTTPS 地址", "Relay HTTPS URL"),
            "url",
            "url",
            defaultRelayUrl,
          );
          const label = formField(
            form,
            t("本机设备名称", "This device label"),
            "label",
          );
          submit(t("生成配对请求", "Create pairing request"), async (close) => {
            const result = await invoke("pair_start", {
              url: url.value,
              label: label.value,
            });
            if (!alive()) return;
            close();
            await showPairing(result);
          });
        }),
      ),
    );
    parent.append(
      button(
        t("继续领取已发起的请求", "Continue an existing request"),
        async () => {
          const pair = await invoke("pair_status", {});
          if (!alive()) return;
          if (pair) await showPairing(pair);
          else
            ctx.toast(
              t(
                "本机没有待领取的请求，请先发起加入。",
                "No pairing request on this device. Request to join first.",
              ),
            );
        },
      ),
    );
  }

  async function showPairing(pair) {
    const canReconcile =
      ctx.status.unlocked && !(await invoke("sync_status", {})).bound;
    if (!alive()) return;
    modal(
      t("核对双端指纹并领取", "Compare both fingerprints & claim"),
      ({ form, submit, actions, close }) => {
        if (pair) {
          message(form, `${t("请求标识", "Request ID")}: ${pair.id}`);
          message(
            form,
            `${t("本机申请公钥指纹", "This applicant public key fingerprint")}: ${pair.fingerprint}`,
          ).className = "connection-fingerprint";
          message(
            form,
            `${t("请求到期", "Request expires")}: ${date(pair.expires_at)}`,
          );
        }
        message(
          form,
          t(
            "先把本机指纹交给批准端核对，再手工输入批准端在「设备与同步」展示的公钥指纹。请勿把本机指纹填入此处。",
            "First give this device fingerprint to the approving device. Then manually type the approving device public key fingerprint shown on its Devices & sync page. Do not enter this applicant fingerprint here.",
          ),
        );
        const fp = formField(
          form,
          t(
            "批准端公钥指纹（手工输入）",
            "Approving device public key fingerprint (type manually)",
          ),
          "fingerprint",
        );
        fp.autocomplete = "off";
        fp.spellcheck = false;
        const password = formField(
          form,
          t(
            "为加入的库设置本机主密码",
            "Set a local master password for the joined vault",
          ),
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
          choice.className = "connection-check";
          reconcile = document.createElement("input");
          reconcile.type = "checkbox";
          reconcile.name = "reconcile_existing";
          reconcile.checked = false;
          const description = document.createElement("span");
          description.textContent = t(
            "用当前库核对中继差异（用于恢复的备份）",
            "Reconcile the current vault with the relay (for a restored backup)",
          );
          choice.append(reconcile, description);
          form.append(choice);
          message(
            form,
            t(
              "仅在当前库与已批准库的标识和密钥一致时对账。保留当前库、现有条目及本机主密码；不同内容进入冲突区，由你选择。默认不勾选，按独立新库加入。",
              "Reconciliation requires the same vault identity and key as the approved vault. Your current vault, items and local master password are preserved. Review differing contents under conflicts. Leave unchecked to join as a separate new vault.",
            ),
          );
          reconcile.addEventListener("change", () => {
            for (const input of [password, confirm]) {
              input.disabled = reconcile.checked;
              input.required = !reconcile.checked;
              input.closest("label").hidden = reconcile.checked;
              if (reconcile.checked) input.value = "";
            }
          });
        }
        const resultText = message(form, "");
        resultText.setAttribute("role", "status");
        submit(t("检查批准并领取", "Check approval & claim"), async () => {
          const args = reconcile?.checked
            ? { fingerprint: fp.value, reconcile_existing: true }
            : {
                fingerprint: fp.value,
                password: password.value,
                confirm: confirm.value,
              };
          password.value = "";
          confirm.value = "";
          let result;
          try {
            result = await invoke("pair_claim", args);
          } finally {
            if (!args.reconcile_existing) {
              args.password = "";
              args.confirm = "";
            }
          }
          if (!alive()) return;
          resultText.textContent = statusText(result.status);
          if (result.status === "joined") {
            close();
            await ctx.refresh();
          }
        });
        actions.append(
          button(
            t("取消此配对请求", "Cancel this pairing request"),
            async () => {
              await invoke("pair_cancel", {});
              if (alive()) close();
            },
          ),
        );
      },
    );
  }

  if (page === "join") {
    joinForm(section(t("在新设备上加入", "Join on a new device")));
    return;
  }

  if (page === "sync") {
    const sync = await invoke("sync_status", {});
    if (!alive()) return;
    const overview = section(t("同步状态", "Sync status"));
    overview.innerHTML += `<dl class="connection-facts"><dt>${h(t("绑定状态", "Binding"))}</dt><dd>${h(sync.bound ? t("已绑定", "Bound") : t("仅本地保存", "Local only"))}</dd><dt>${h(t("待同步操作", "Pending operations"))}</dt><dd>${h(sync.pending)}</dd><dt>${h(t("待解决冲突", "Conflicts"))}</dt><dd>${h(sync.conflicts)}</dd><dt>${h(t("最后成功同步", "Last successful sync"))}</dt><dd>${h(date(sync.last_success))}</dd>${sync.url ? `<dt>${h(t("中继地址", "Relay URL"))}</dt><dd>${h(sync.url)}</dd>` : ""}</dl>`;
    if (sync.message) message(overview, explainError(sync.message));
    if (sync.bound) {
      message(
        overview,
        `${t("本机批准公钥指纹", "This approving device public key fingerprint")}: ${sync.device_fp || t("暂不可用，请重试", "Unavailable; retry")}`,
      ).className = "connection-fingerprint";
      overview.append(
        button(t("立即同步", "Sync now"), async () => {
          await invoke("sync_now", {});
          await rerender();
        }),
      );
      overview.append(
        button(
          t("解绑此库", "Unbind this vault"),
          () =>
            confirmAction(
              t("确认解绑", "Confirm unbinding"),
              t(
                `还有 ${sync.pending} 项操作待同步。解绑停止同步并保留本机内容。`,
                `There are ${sync.pending} pending operations. Unbinding stops sync and keeps local contents.`,
              ),
              t("确认解绑", "Unbind"),
              () => invoke("sync_unbind", { confirm: true }),
            ),
          "danger",
        ),
      );
      const [devices, requests, conflicts] = await Promise.all([
        invoke("devices", {}),
        invoke("pair_requests", {}),
        invoke("conflicts", {}),
      ]);
      if (!alive()) return;
      const deviceSection = section(
        t("已授权设备", "Authorized devices"),
        t(
          "撤销会阻止后续同步，无法收回此前下载的内容。",
          "Revoking blocks future sync; it cannot remove previously downloaded contents.",
        ),
      );
      for (const device of devices) {
        const row = document.createElement("article");
        row.className = "connection-row";
        row.innerHTML = `<strong>${h(device.label)}</strong><code>${h(device.id)}</code><p class="connection-fingerprint">${h(device.fingerprint)}</p><p>${h(device.revoked ? t("已撤销", "Revoked") : t("有效", "Active"))}${device.id === sync.device_id ? ` · ${h(t("本机", "This device"))}` : ""}</p>`;
        if (!device.revoked)
          row.append(
            button(
              t("撤销设备", "Revoke device"),
              () =>
                confirmAction(
                  t("撤销设备", "Revoke device"),
                  `${device.label}\n${device.fingerprint}\n${t("该设备将不能继续同步或批准配对。", "This device will no longer sync or approve pairing requests.")}`,
                  t("确认撤销", "Revoke"),
                  () => invoke("device_revoke", { id: device.id }),
                ),
              "danger",
            ),
          );
        deviceSection.append(row);
      }
      const requestsSection = section(
        t("待批准的配对请求", "Pending pairing requests"),
      );
      requestsSection.append(
        button(t("刷新请求", "Refresh requests"), rerender),
      );
      if (!requests.length)
        message(
          requestsSection,
          t(
            "暂无请求。新设备可从首次打开页面发起加入。",
            "No requests. New devices can request to join from the welcome screen.",
          ),
        );
      for (const request of requests) {
        const row = document.createElement("article");
        row.className = "connection-row";
        row.innerHTML = `<strong>${h(request.label)}</strong><code>${h(request.id)}</code><p class="connection-fingerprint">${h(request.fingerprint)}</p><p>${h(t("到期", "Expires"))}: ${h(date(request.expires_at))}</p>`;
        row.append(
          button(t("核对并批准", "Compare & approve"), () =>
            modal(
              t("核对申请设备", "Verify applicant device"),
              ({ form, submit }) => {
                message(
                  form,
                  `${t("本机批准公钥指纹", "This approving device public key fingerprint")}: ${sync.device_fp || ""}`,
                ).className = "connection-fingerprint";
                message(
                  form,
                  t(
                    "请让申请端手工输入上方本机指纹；同时在此输入申请端屏幕显示的公钥指纹。不要仅依赖设备名称。",
                    "Ask the applicant to type the fingerprint above. Here, type the applicant public key fingerprint from its screen. Do not rely on device labels.",
                  ),
                );
                const fp = formField(
                  form,
                  t(
                    "申请端公钥指纹（手工输入）",
                    "Applicant public key fingerprint (type manually)",
                  ),
                  "fingerprint",
                );
                fp.autocomplete = "off";
                fp.spellcheck = false;
                submit(
                  t("批准并交付加密密钥", "Approve & deliver encrypted key"),
                  async (close) => {
                    await invoke("pair_decide", {
                      id: request.id,
                      approve: true,
                      fingerprint: fp.value,
                    });
                    if (alive()) {
                      close();
                      await rerender();
                    }
                  },
                );
              },
            ),
          ),
        );
        row.append(
          button(t("拒绝", "Reject"), async () => {
            await invoke("pair_decide", {
              id: request.id,
              approve: false,
              fingerprint: "",
            });
            await rerender();
          }),
        );
        requestsSection.append(row);
      }
      const conflictSection = section(
        t("本机解密处理冲突", "Resolve conflicts on this device"),
        t(
          "两份内容均保留。密值默认遮盖；选择一侧或逐字段合并。其他条目继续同步。",
          "Both versions are preserved. Secrets stay masked until revealed. Choose a version or merge fields; other items continue syncing.",
        ),
      );
      if (!conflicts.length)
        message(
          conflictSection,
          t("没有待解决冲突。", "No conflicts to resolve."),
        );
      for (const conflict of conflicts)
        renderConflict(conflictSection, conflict);
    } else {
      overview.append(
        button(t("绑定空中继", "Bind an empty relay"), () =>
          modal(
            t("首次绑定中继", "First relay binding"),
            ({ form, submit, dialog }) => {
              message(
                form,
                t(
                  "首绑凭据只用于空中继；已有库请使用加入流程。",
                  "The bootstrap credential is for an empty relay. Use the join flow for an existing vault.",
                ),
              );
              const url = formField(
                form,
                t("中继 HTTPS 地址", "Relay HTTPS URL"),
                "url",
                "url",
                defaultRelayUrl,
              );
              const bootstrap = formField(
                form,
                t("一次性首绑凭据", "One-time bootstrap credential"),
                "bootstrap",
                "password",
              );
              const file = formField(
                form,
                t(
                  "或选择首绑凭据文件（不超过 16 KiB）",
                  "Or choose a bootstrap credential file (up to 16 KiB)",
                ),
                "bootstrap_file",
                "file",
                "",
                false,
              );
              const fileStatus = message(
                form,
                t(
                  "文件只在本次绑定中使用，不发送文件名或路径；取消选择不会更改已填凭据。",
                  "The file is used only for this binding. Its name and path are never sent; canceling the picker leaves the current credential unchanged.",
                ),
              );
              fileStatus.setAttribute("role", "status");
              const label = formField(
                form,
                t("本机设备名称", "This device label"),
                "label",
              );
              const bindButton = submit(
                t("绑定并同步本机库", "Bind & sync this vault"),
                async (close) => {
                  const args = {
                    url: url.value,
                    bootstrap: bootstrap.value,
                    label: label.value,
                  };
                  try {
                    await invoke("sync_bind", args);
                  } finally {
                    args.bootstrap = "";
                  }
                  if (alive()) {
                    close();
                    await rerender();
                  }
                },
              );
              file.addEventListener("change", async () => {
                const selected = file.files[0];
                if (!selected) return;
                if (selected.size > 16 * 1024) {
                  file.value = "";
                  fileStatus.textContent = t(
                    "凭据文件超过 16 KiB，请选择小文本文件。",
                    "The credential file exceeds 16 KiB. Choose a small text file.",
                  );
                  return;
                }
                file.disabled = true;
                bindButton.disabled = true;
                try {
                  // 只去掉文件末尾换行，保留凭据中其他字符；不缓存文件名、路径或文件对象。
                  const credential = (await selected.text()).replace(
                    /[\r\n]+$/,
                    "",
                  );
                  if (!alive() || !dialog.isConnected) return;
                  if (!credential) {
                    fileStatus.textContent = t(
                      "凭据文件为空，请重新选择。",
                      "The credential file is empty. Choose another file.",
                    );
                    return;
                  }
                  bootstrap.value = credential;
                  fileStatus.textContent = t(
                    "已载入本次首绑凭据。绑定失败时可直接重试；关闭或锁定会清除。",
                    "Bootstrap credential loaded for this binding. Retry directly if binding fails; closing or locking clears it.",
                  );
                } catch {
                  if (alive() && dialog.isConnected)
                    fileStatus.textContent = t(
                      "无法读取凭据文件，请重新选择或手工输入。",
                      "Cannot read the credential file. Choose it again or enter the credential manually.",
                    );
                } finally {
                  file.value = "";
                  if (alive() && dialog.isConnected) {
                    file.disabled = false;
                    bindButton.disabled = false;
                  }
                }
              });
            },
          ),
        ),
      );
    }
    joinForm(
      section(
        t("加入另一台设备的库", "Join another device’s vault"),
        t(
          "默认加入独立库并保留本机现有库。恢复的备份可在领取时明确选择核对当前库差异。",
          "By default, join as a separate vault and preserve existing local vaults. A restored backup can explicitly choose to reconcile the current vault when claiming.",
        ),
      ),
    );
    return;
  }

  function renderConflict(parent, conflict) {
    const card = document.createElement("article");
    card.className = "connection-row";
    card.innerHTML = `<h3>${h(conflict.local?.name || conflict.remote?.name || conflict.id)}</h3><p>${h(t("来源设备", "Source device"))}: ${h(conflict.source)}</p>`;
    const fields =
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
    if (!conflict.remote)
      message(
        card,
        t(
          "中继不存在此记录。确认上传本机版本，或明确放弃这份本机记录；不会自动覆盖或上传。",
          "This record is absent from the relay. Explicitly upload the local version or discard this local record; nothing is uploaded automatically.",
        ),
      );
    if (!conflict.local)
      message(
        card,
        t(
          "本机不存在此记录，可保留远端版本。",
          "This record is absent locally. You can keep the remote version.",
        ),
      );
    const table = document.createElement("table");
    table.className = "connection-compare";
    table.innerHTML = `<thead><tr><th>${h(t("字段", "Field"))}</th><th>${h(t("本机", "Local"))}</th><th>${h(t("远端", "Remote"))}</th>${hasBoth ? `<th>${h(t("合并来源", "Merge source"))}</th>` : ""}</tr></thead>`;
    const tbody = document.createElement("tbody");
    table.append(tbody);
    const choices = {};
    for (const id of fields) {
      const left = conflict.local?.fields?.find((f) => f.id === id);
      const right = conflict.remote?.fields?.find((f) => f.id === id);
      const tr = document.createElement("tr");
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
          ? t("此侧不存在记录", "No record on this side")
          : field?.mode === "secret"
            ? field.present
              ? "••••••••"
              : t("未填写", "Missing")
            : value === null || value === undefined
              ? t("未填写", "Missing")
              : typeof value === "boolean"
                ? value
                  ? id === "deleted"
                    ? t("已删除", "Deleted")
                    : t("已移入回收站", "In trash")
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
            const value = await invoke("conflict_field", {
              id: conflict.id,
              side,
              field: id,
            });
            if (alive() && card.isConnected) {
              view.textContent = value ?? t("未填写", "Missing");
              revealed = true;
              b.textContent = t("遮盖", "Hide");
            }
          });
          td.append(b);
        }
        tr.append(td);
      }
      if (!hasBoth) {
        tbody.append(tr);
        continue;
      }
      const td = document.createElement("td");
      const select = document.createElement("select");
      select.setAttribute(
        "aria-label",
        `${title.textContent} ${t("合并来源", "merge source")}`,
      );
      for (const [value, label] of [
        ["", t("请选择", "Choose")],
        ["local", t("本机", "Local")],
        ["remote", t("远端", "Remote")],
      ]) {
        const o = document.createElement("option");
        o.value = value;
        o.textContent = label;
        select.append(o);
      }
      choices[id] = select;
      td.append(select);
      tr.append(td);
      tbody.append(tr);
    }
    card.append(table);
    const resolve = (choice) =>
      confirmAction(
        t("确认解决冲突", "Confirm resolution"),
        !conflict.remote
          ? choice === "remote"
            ? t(
                "这会移除本机独有记录且不会上传。请确认确实要放弃此记录。",
                "This removes the local-only record without uploading it. Confirm you want to discard it.",
              )
            : t(
                "确认后将把本机记录上传为新版本。",
                "The local record will be uploaded as a new version.",
              )
          : t(
              "所选内容将作为新版本提交；删除状态也按所选结果处理。",
              "The selected contents will be submitted as a new version, including the selected deletion state.",
            ),
        t("提交解决结果", "Submit resolution"),
        () => invoke("resolve", { id: conflict.id, choice }),
      );
    if (conflict.local)
      card.append(
        button(
          conflict.remote
            ? t("保留本机整份", "Keep local version")
            : t("确认上传本机记录", "Upload local record"),
          () => resolve("local"),
        ),
      );
    card.append(
      button(
        conflict.remote
          ? t("保留远端整份", "Keep remote version")
          : t("放弃本机独有记录", "Discard local-only record"),
        () => resolve("remote"),
        conflict.remote ? "" : "danger",
      ),
    );
    if (hasBoth)
      card.append(
        button(t("提交逐字段合并", "Submit field merge"), async () => {
          if (Object.values(choices).some((select) => !select.value))
            throw new Error(
              t("请为每个字段选择来源。", "Choose a source for every field."),
            );
          const fields = Object.fromEntries(
            Object.entries(choices).map(([id, select]) => [id, select.value]),
          );
          confirmAction(
            t("确认逐字段合并", "Confirm field merge"),
            t(
              "将按每个字段选择的来源生成新版本。",
              "A new version will use the source selected for each field.",
            ),
            t("提交合并", "Submit merge"),
            () =>
              invoke("resolve", { id: conflict.id, choice: "merge", fields }),
          );
        }),
      );
    parent.append(card);
  }

  if (page === "mcp") {
    const connect = section(
      t("连接 AI 客户端", "Connect an AI client"),
      t(
        "桌面运行且当前库解锁时，桥接才提供已授权内容。授权码仅在本机当前库有效。",
        "The bridge serves authorized data only while this desktop is running with this vault unlocked. Grants apply only to this local device and vault.",
      ),
    );
    message(connect, t("实际桥接程序路径", "Actual bridge executable path"));
    const config = document.createElement("pre");
    config.className = "connection-config";
    config.textContent = JSON.stringify(
      {
        mcpServers: {
          protoorigin: { command: ctx.status.bridge_path, args: [] },
        },
      },
      null,
      2,
    );
    connect.append(config);
    message(
      connect,
      t(
        "在宿主的安全凭据设置中绑定环境变量 PROTOORIGIN_MCP_TOKEN。不要把授权码放入对话、命令行参数或工具参数。",
        "Bind PROTOORIGIN_MCP_TOKEN in the host’s secure credential settings. Keep the token out of conversations, command-line arguments, and tool arguments.",
      ),
    );
    connect.append(
      button(t("新建逐字段授权", "Create field-level grant"), () =>
        showGrant(),
      ),
    );
    const [grants, audits] = await Promise.all([
      invoke("mcp_list", {}),
      invoke("audit", {}),
    ]);
    if (!alive()) return;
    const grantsSection = section(
      t("本机授权", "Local grants"),
      t(
        "锁库会暂停授权。无限期授权仍受锁定、撤销、回收站和条目到期限制。",
        "Locking pauses grants. Unlimited grants still enforce lock, revocation, trash and item expiration.",
      ),
    );
    if (!grants.length)
      message(grantsSection, t("尚未签发授权。", "No grants issued."));
    for (const grant of grants) {
      const row = document.createElement("article");
      row.className = "connection-row";
      row.innerHTML = `<strong>${h(grant.id)}</strong><p>${h(statusText(grant.status))}</p><dl class="connection-facts"><dt>${h(t("签发", "Issued"))}</dt><dd>${h(date(grant.created_at))}</dd><dt>${h(t("到期", "Expires"))}</dt><dd>${h(grant.expires_at ? date(grant.expires_at) : t("无限制", "Unlimited"))}</dd><dt>${h(t("最近使用", "Last used"))}</dt><dd>${h(date(grant.last_used))}</dd></dl>`;
      const scope = document.createElement("pre");
      scope.textContent = JSON.stringify(grant.scope, null, 2);
      row.append(scope);
      if (grant.status === "active")
        row.append(
          button(
            t("立即撤销", "Revoke now"),
            () =>
              confirmAction(
                t("撤销授权", "Revoke grant"),
                t(
                  "后续请求将立即被拒绝。AI 已收到的明文无法收回。",
                  "Future requests will be denied immediately. Plaintext already received by AI cannot be recalled.",
                ),
                t("确认撤销", "Revoke"),
                () => invoke("mcp_revoke", { id: grant.id }),
              ),
            "danger",
          ),
        );
      grantsSection.append(row);
    }
    const auditSection = section(
      t("本机访问记录", "Local access log"),
      t(
        "仅含时间、授权标识、工具名和结果，不含字段值和完整授权码。",
        "Contains time, grant ID, tool and result; no field values or full tokens.",
      ),
    );
    auditSection.append(
      button(t("清理访问记录", "Clear access log"), () =>
        confirmAction(
          t("清理访问记录", "Clear access log"),
          t(
            "清除本机现有访问记录。",
            "Remove existing access records from this device.",
          ),
          t("清理", "Clear"),
          () => invoke("audit_clear", {}),
        ),
      ),
    );
    const table = document.createElement("table");
    table.className = "connection-audit";
    table.innerHTML = `<thead><tr>${[t("时间", "Time"), t("授权标识", "Grant ID"), t("工具", "Tool"), t("结果", "Result")].map((label) => `<th>${h(label)}</th>`).join("")}</tr></thead><tbody>${audits.map((a) => `<tr><td>${h(date(a.at))}</td><td>${h(a.grant_id || "—")}</td><td>${h(a.tool)}</td><td>${h(a.result)}</td></tr>`).join("")}</tbody>`;
    auditSection.append(table);
  }

  async function showGrant() {
    const result = await invoke("list", { category: "all", query: "" });
    if (!alive()) return;
    const items = result.items.filter((item) => !item.trashed && !item.expired);
    const details = await Promise.all(
      items.map((item) => invoke("detail", { id: item.id })),
    );
    if (!alive()) return;
    modal(
      t("选择 AI 可读取的字段", "Choose fields AI can read"),
      ({ form, submit }) => {
        message(
          form,
          t(
            "默认未勾选任何字段。名称与备注也需要单独授权；新字段不会自动加入。",
            "No fields are selected by default. Name and notes require separate permission; new fields are never added automatically.",
          ),
        );
        const selected = [];
        for (const item of details) {
          const group = document.createElement("fieldset");
          const legend = document.createElement("legend");
          legend.textContent = item.name;
          group.append(legend);
          const fields = [
            ["name", t("名称", "Name")],
            ["alias", t("别名", "Alias")],
            ["category", t("分类", "Category")],
            ["notes", t("备注", "Notes")],
            ["expires", t("到期时间", "Expires")],
            ...item.fields.map((field) => [
              field.id,
              ctx.fieldLabel(item, field),
            ]),
          ];
          for (const [id, label] of fields) {
            const row = document.createElement("label");
            row.className = "connection-check";
            const check = document.createElement("input");
            check.type = "checkbox";
            check.checked = false;
            const text = document.createElement("span");
            text.textContent = `${label} · ${id}`;
            row.append(check, text);
            group.append(row);
            selected.push({
              item: item.id,
              id,
              check,
              label,
              itemName: item.name,
            });
          }
          form.append(group);
        }
        if (!items.length)
          message(
            form,
            t(
              "没有可授权的有效条目。请先新建条目或更新已过期条目。",
              "No active items to authorize. Create an item or update expired items first.",
            ),
          );
        const durationLabel = document.createElement("label");
        durationLabel.textContent = t("授权期限", "Grant duration");
        const duration = document.createElement("select");
        for (const [value, label] of [
          [10, t("10 分钟", "10 minutes")],
          [180, t("3 小时", "3 hours")],
          [1440, t("24 小时", "24 hours")],
          [0, t("无限制", "Unlimited")],
        ]) {
          const o = document.createElement("option");
          o.value = String(value);
          o.textContent = label;
          duration.append(o);
        }
        duration.value = String(ctx.status.preferences.grant_minutes);
        durationLabel.append(duration);
        form.append(durationLabel);
        const preview = document.createElement("pre");
        preview.className = "connection-scope";
        preview.textContent = t("未选择字段", "No fields selected");
        form.append(preview);
        form.addEventListener("change", () => {
          preview.textContent =
            selected
              .filter((f) => f.check.checked)
              .map((f) => `${f.itemName} / ${f.label} [${f.id}]`)
              .join("\n") || t("未选择字段", "No fields selected");
        });
        const acknowledge = document.createElement("label");
        acknowledge.className = "connection-check";
        const check = document.createElement("input");
        check.type = "checkbox";
        check.required = true;
        const warning = document.createElement("span");
        warning.textContent = t(
          "我理解：所选字段将以明文返回给 AI 客户端，客户端可能将其发送给模型服务。",
          "I understand: selected fields are returned as plaintext to the AI client, which may send them to a model service.",
        );
        acknowledge.append(check, warning);
        form.append(acknowledge);
        submit(
          t("生成一次性显示的授权码", "Issue a token shown only once"),
          async (close) => {
            const scope = {};
            for (const field of selected)
              if (field.check.checked)
                (scope[field.item] ||= []).push(field.id);
            if (!Object.keys(scope).length)
              throw new Error(
                t("请至少选择一个字段。", "Select at least one field."),
              );
            const grant = await invoke("mcp_issue", {
              scope,
              minutes: Number(duration.value),
            });
            if (!alive()) return;
            close();
            modal(
              t("保存本次授权码", "Save this grant token"),
              ({ form, actions, dialog }) => {
                dialog.addEventListener(
                  "close",
                  () => {
                    if (alive()) run(rerender);
                  },
                  { once: true },
                );
                message(
                  form,
                  t(
                    "授权码仅在此界面显示。关闭、离开或锁定后不会再次显示；遗失请撤销重发。",
                    "This token is shown only here. Closing, leaving or locking removes it; revoke and reissue if lost.",
                  ),
                );
                message(form, `${t("授权标识", "Grant ID")}: ${grant.id}`);
                const token = document.createElement("textarea");
                token.readOnly = true;
                token.value = grant.token;
                token.setAttribute(
                  "aria-label",
                  t("一次性显示的授权码", "Token shown only once"),
                );
                token.autocomplete = "off";
                form.append(token);
                grant.token = "";
                actions.append(
                  button(t("复制授权码", "Copy token"), async () => {
                    await invoke("copy_token", { token: token.value });
                    if (alive())
                      ctx.toast(
                        t(
                          "已复制，剪贴板将在 30 秒后按条件清理。",
                          "Copied. Clipboard will be cleared after 30 seconds if unchanged.",
                        ),
                      );
                  }),
                );
              },
            );
          },
        );
      },
    );
  }
}
