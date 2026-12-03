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
      revoked: t("已吊销", "Revoked"),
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
  el.innerHTML = `<header class="connection-heading"><p class="eyebrow">${h(t("协议源石 / 协议连接", "PROTOORIGIN / CONNECTIONS"))}</p><h1>${h(page === "mcp" ? t("MCP 协议授权", "MCP access") : page === "join" ? t("接入已有协议库", "Join an existing vault") : t("终端与同步", "Terminals & sync"))}</h1></header>`;

  function joinForm(parent) {
    message(
      parent,
      t(
        "双端将分别展示各自的公钥指纹。请通过可信渠道逐字核对；终端代号不能证明身份。",
        "Each terminal shows its own public key fingerprint. Compare both through a trusted channel; a terminal label does not prove identity.",
      ),
    );
    parent.append(
      button(t("发起接入申请", "Request terminal access"), () =>
        modal(t("接入已有协议库", "Join an existing vault"), ({ form, submit }) => {
          const url = formField(
            form,
            t("协议中继 HTTPS 地址", "Protocol relay HTTPS URL"),
            "url",
            "url",
            defaultRelayUrl,
          );
          const label = formField(
            form,
            t("本机终端代号", "This terminal label"),
            "label",
          );
          submit(t("提交接入申请", "Submit access request"), async (close) => {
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
        t("继续待核验申请", "Resume pending request"),
        async () => {
          const pair = await invoke("pair_status", {});
          if (!alive()) return;
          if (pair) await showPairing(pair);
          else
            ctx.toast(
              t(
                "当前终端没有待核验的接入申请，请先发起接入。",
                "No pending access request on this terminal. Submit a request first.",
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
      t("双端指纹核验与接入", "Verify fingerprints & join"),
      ({ form, submit, actions, close }) => {
        if (pair) {
          message(form, `${t("申请编号", "Request ID")}: ${pair.id}`);
          message(
            form,
            `${t("本机申请端指纹", "Applicant terminal fingerprint")}: ${pair.fingerprint}`,
          ).className = "connection-fingerprint";
          message(
            form,
            `${t("申请有效期至", "Request expires")}: ${date(pair.expires_at)}`,
          );
        }
        message(
          form,
          t(
            "请先将本机指纹交给授权端核对，再手工录入授权端在「终端与同步」页面展示的公钥指纹。切勿将本机指纹填入此处。",
            "First give this terminal fingerprint to the authorizing terminal. Then manually type the authorizing terminal public key fingerprint shown on its Terminals & sync page. Do not enter this applicant fingerprint here.",
          ),
        );
        const fp = formField(
          form,
          t(
            "授权端公钥指纹（手工录入）",
            "Authorizing terminal fingerprint (type manually)",
          ),
          "fingerprint",
        );
        fp.autocomplete = "off";
        fp.spellcheck = false;
        const password = formField(
          form,
          t(
            "为接入的协议库设置本机主密码",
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
            "与当前协议库核对中继差异（用于已恢复备份）",
            "Reconcile the current vault with the relay (for a restored backup)",
          );
          choice.append(reconcile, description);
          form.append(choice);
          message(
            form,
            t(
              "仅在当前协议库与已批准协议库的编号和密钥一致时允许核对。将保留当前协议库、现有条目及本机主密码；差异内容进入同步冲突仲裁区，由你选择。默认不勾选，按独立协议库接入。",
              "Reconciliation requires the same vault identity and key as the approved vault. Your current vault, items and local master password are preserved. Review differing contents under conflict resolution. Leave unchecked to join as a separate vault.",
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
        submit(t("核验并完成接入", "Verify & complete join"), async () => {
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
            t("撤回接入申请", "Withdraw request"),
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
    joinForm(section(t("新终端接入", "Join on a new terminal")));
    return;
  }

  if (page === "sync") {
    const sync = await invoke("sync_status", {});
    if (!alive()) return;
    const overview = section(t("协议同步状态", "Protocol sync status"));
    overview.innerHTML += `<dl class="connection-facts"><dt>${h(t("中继绑定", "Relay binding"))}</dt><dd>${h(sync.bound ? t("已绑定", "Bound") : t("仅本机存储", "Local only"))}</dd><dt>${h(t("待同步操作", "Pending operations"))}</dt><dd>${h(sync.pending)}</dd><dt>${h(t("待仲裁冲突", "Conflicts"))}</dt><dd>${h(sync.conflicts)}</dd><dt>${h(t("最近同步完成", "Last successful sync"))}</dt><dd>${h(date(sync.last_success))}</dd>${sync.url ? `<dt>${h(t("协议中继地址", "Protocol relay URL"))}</dt><dd>${h(sync.url)}</dd>` : ""}</dl>`;
    if (sync.message) message(overview, explainError(sync.message));
    if (sync.bound) {
      message(
        overview,
        `${t("本机授权端指纹", "Authorizing terminal fingerprint")}: ${sync.device_fp || t("暂不可用，请重试", "Unavailable; retry")}`,
      ).className = "connection-fingerprint";
      overview.append(
        button(t("立即同步", "Sync now"), async () => {
          await invoke("sync_now", {});
          await rerender();
        }),
      );
      overview.append(
        button(
          t("断开中继绑定", "Unbind relay"),
          () =>
            confirmAction(
              t("确认断开中继绑定", "Confirm relay unbinding"),
              t(
                `还有 ${sync.pending} 项操作待同步。断开绑定将停止同步，并保留当前终端本地协议库内容。`,
                `There are ${sync.pending} pending operations. Unbinding stops sync and keeps local contents on this terminal.`,
              ),
              t("确认断开", "Unbind"),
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
        t("已授权终端", "Authorized terminals"),
        t(
          "吊销终端会阻止后续同步，但无法收回该终端此前已下载的离线内容。",
          "Revoking blocks future sync; it cannot remove previously downloaded contents.",
        ),
      );
      for (const device of devices) {
        const row = document.createElement("article");
        row.className = "connection-row";
        row.innerHTML = `<strong>${h(device.label)}</strong><code>${h(device.id)}</code><p class="connection-fingerprint">${h(device.fingerprint)}</p><p>${h(device.revoked ? t("已吊销", "Revoked") : t("有效", "Active"))}${device.id === sync.device_id ? ` · ${h(t("当前终端", "This terminal"))}` : ""}</p>`;
        if (!device.revoked)
          row.append(
            button(
              t("吊销终端", "Revoke terminal"),
              () =>
                confirmAction(
                  t("吊销终端", "Revoke terminal"),
                  `${device.label}\n${device.fingerprint}\n${t("该终端将无法继续同步或批准新的接入申请。", "This terminal will no longer sync or approve access requests.")}`,
                  t("确认吊销", "Revoke"),
                  () => invoke("device_revoke", { id: device.id }),
                ),
              "danger",
            ),
          );
        deviceSection.append(row);
      }
      const requestsSection = section(
        t("待核验的接入申请", "Pending access requests"),
      );
      requestsSection.append(
        button(t("刷新申请", "Refresh requests"), rerender),
      );
      if (!requests.length)
        message(
          requestsSection,
          t(
            "暂无待核验申请。新终端可在初始化界面发起接入申请。",
            "No requests. New terminals can submit an access request from the welcome screen.",
          ),
        );
      for (const request of requests) {
        const row = document.createElement("article");
        row.className = "connection-row";
        row.innerHTML = `<strong>${h(request.label)}</strong><code>${h(request.id)}</code><p class="connection-fingerprint">${h(request.fingerprint)}</p><p>${h(t("有效期至", "Expires"))}: ${h(date(request.expires_at))}</p>`;
        row.append(
          button(t("核验并授权", "Verify & authorize"), () =>
            modal(
              t("核验申请终端", "Verify applicant terminal"),
              ({ form, submit }) => {
                message(
                  form,
                  `${t("本机授权端指纹", "Authorizing terminal fingerprint")}: ${sync.device_fp || ""}`,
                ).className = "connection-fingerprint";
                message(
                  form,
                  t(
                    "请让申请端手工录入上方本机指纹；同时在此录入申请端屏幕显示的公钥指纹。切勿仅凭终端代号判断。",
                    "Ask the applicant to type the fingerprint above. Here, type the applicant public key fingerprint from its screen. Do not rely on terminal labels.",
                  ),
                );
                const fp = formField(
                  form,
                  t(
                    "申请端公钥指纹（手工录入）",
                    "Applicant fingerprint (type manually)",
                  ),
                  "fingerprint",
                );
                fp.autocomplete = "off";
                fp.spellcheck = false;
                submit(
                  t("授权并下发密钥", "Authorize & deliver key"),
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
        t("同步冲突仲裁", "Sync conflict resolution"),
        t(
          "两端版本均已完整保留，密值字段默认遮盖。可整份采用或逐字段合并；其余未冲突条目将继续同步。",
          "Both versions are preserved. Secrets stay masked until revealed. Choose a version or merge fields; other items continue syncing.",
        ),
      );
      if (!conflicts.length)
        message(
          conflictSection,
          t("当前没有待仲裁的同步冲突。", "No conflicts to resolve."),
        );
      for (const conflict of conflicts)
        renderConflict(conflictSection, conflict);
    } else {
      overview.append(
        button(t("初始化协议中继", "Initialize protocol relay"), () =>
          modal(
            t("初始化协议中继", "Initialize protocol relay"),
            ({ form, submit, dialog }) => {
              message(
                form,
                t(
                  "初始化凭据仅用于空白协议中继；若中继已绑定协议库，请改用接入流程。",
                  "The bootstrap credential is for an empty protocol relay. Use the join flow if the relay already holds a vault.",
                ),
              );
              const url = formField(
                form,
                t("协议中继 HTTPS 地址", "Protocol relay HTTPS URL"),
                "url",
                "url",
                defaultRelayUrl,
              );
              const bootstrap = formField(
                form,
                t("一次性初始化凭据", "One-time bootstrap credential"),
                "bootstrap",
                "password",
              );
              const file = formField(
                form,
                t(
                  "或载入初始化凭据文件（不超过 16 KiB）",
                  "Or load a bootstrap credential file (up to 16 KiB)",
                ),
                "bootstrap_file",
                "file",
                "",
                false,
              );
              const fileStatus = message(
                form,
                t(
                  "凭据文件仅用于本次初始化，不上传文件名或路径；取消选择不会更改已填凭据。",
                  "The file is used only for this initialization. Its name and path are never sent; canceling the picker leaves the current credential unchanged.",
                ),
              );
              fileStatus.setAttribute("role", "status");
              const label = formField(
                form,
                t("本机终端代号", "This terminal label"),
                "label",
              );
              const bindButton = submit(
                t("绑定并启动同步", "Bind & start sync"),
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
                    "已载入本次初始化凭据。绑定失败时可直接重试；关闭或锁定会清除。",
                    "Bootstrap credential loaded for this initialization. Retry directly if binding fails; closing or locking clears it.",
                  );
                } catch {
                  if (alive() && dialog.isConnected)
                    fileStatus.textContent = t(
                      "无法读取凭据文件，请重新选择或手工录入。",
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
        t("接入已有协议库", "Join an existing vault"),
        t(
          "默认以独立协议库接入并保留当前终端现有协议库。已恢复的备份可在完成接入时明确选择核对当前协议库差异。",
          "By default, join as a separate vault and preserve existing local vaults. A restored backup can explicitly choose to reconcile the current vault when joining.",
        ),
      ),
    );
    return;
  }

  function renderConflict(parent, conflict) {
    const card = document.createElement("article");
    card.className = "connection-row";
    card.innerHTML = `<h3>${h(conflict.local?.name || conflict.remote?.name || conflict.id)}</h3><p>${h(t("来源终端", "Source terminal"))}: ${h(conflict.source)}</p>`;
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
        t("确认冲突仲裁", "Confirm conflict resolution"),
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
              "所选内容将作为新版本提交；删除状态也按所选结果处理。",
              "The selected contents will be submitted as a new version, including the selected deletion state.",
            ),
        t("确认仲裁结果", "Confirm resolution"),
        () => invoke("resolve", { id: conflict.id, choice }),
      );
    if (conflict.local)
      card.append(
        button(
          conflict.remote
            ? t("采用本机版本", "Keep local version")
            : t("上传本机记录", "Upload local record"),
          () => resolve("local"),
        ),
      );
    card.append(
      button(
        conflict.remote
          ? t("采用远端版本", "Keep remote version")
          : t("舍弃本机独有记录", "Discard local-only record"),
        () => resolve("remote"),
        conflict.remote ? "" : "danger",
      ),
    );
    if (hasBoth)
      card.append(
        button(t("应用逐字段合并", "Apply field merge"), async () => {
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
            t("确认合并", "Confirm merge"),
            () =>
              invoke("resolve", { id: conflict.id, choice: "merge", fields }),
          );
        }),
      );
    parent.append(card);
  }

  if (page === "mcp") {
    const [grants, audits] = await Promise.all([
      invoke("mcp_list", {}),
      invoke("audit", {}),
    ]);
    if (!alive()) return;
    const active = grants.filter((grant) => grant.status === "active");
    const overview = section("ProtoOrigin MCP");
    overview.classList.add("mcp-overview");
    overview.innerHTML = `<div class="mcp-service"><img src="icons/mcp.png" alt="" class="mcp-service-icon"><div><h2>ProtoOrigin MCP</h2><p class="muted">${h(t("将指定字段交付给你的 AI 客户端", "Share selected fields with your AI client"))}</p></div><span class="mcp-status active">${h(t("协议库已解锁", "Vault unlocked"))}</span></div><dl class="mcp-metrics"><div><dt>${h(t("有效授权", "Active grants"))}</dt><dd>${active.length}<span> / ${grants.length}</span></dd></div><div><dt>${h(t("本机访问", "Local requests"))}</dt><dd>${audits.length}</dd></div><div><dt>${h(t("传输方式", "Transport"))}</dt><dd>STDIO</dd></div></dl>`;
    const toolbar = document.createElement("div");
    toolbar.className = "mcp-toolbar";
    const nav = document.createElement("nav");
    nav.className = "mcp-tabs";
    nav.setAttribute("aria-label", t("MCP 页面", "MCP pages"));
    toolbar.append(nav, button(t("签发字段授权", "Issue field grant"), showGrant, "primary"));
    el.append(toolbar);
    const panels = [];
    const tabs = [];
    const addPanel = (label, id) => {
      const panel = section(label);
      panel.classList.add("mcp-panel");
      panel.id = `mcp-${id}`;
      panel.hidden = panels.length > 0;
      const tab = button(label, () => {
        overview.hidden = id === "setup";
        for (const other of panels) other.hidden = other !== panel;
        for (const other of tabs) other.setAttribute("aria-pressed", String(other === tab));
      });
      tab.setAttribute("aria-controls", panel.id);
      tab.setAttribute("aria-pressed", String(panels.length === 0));
      nav.append(tab);
      panels.push(panel);
      tabs.push(tab);
      return panel;
    };
    const grantsSection = addPanel(t("本机授权", "Local grants"), "grants");
    message(grantsSection, t(
      "锁库会暂停访问。授权范围、有效期和条目状态会在每次请求时核对。",
      "Locking pauses access. Scope, expiration and item availability are checked on every request.",
    )).className = "muted";
    if (!grants.length) {
      const empty = document.createElement("div");
      empty.className = "mcp-empty";
      empty.innerHTML = `<span class="glyph" style="--glyph:url('icons/safe.png')" aria-hidden="true"></span><h3>${h(t("暂无外部授权", "No grants yet"))}</h3><p class="muted">${h(t("选择条目与字段，签发供 AI 客户端使用的授权令牌。", "Choose items and fields to issue a grant token for your AI client."))}</p>`;
      empty.append(button(t("配置可读取字段", "Configure readable fields"), showGrant));
      grantsSection.append(empty);
    }
    for (const grant of [...grants].reverse()) {
      const row = document.createElement("article");
      row.className = "mcp-grant";
      const scopes = Object.entries(grant.scope);
      const fieldCount = scopes.reduce((sum, [, fields]) => sum + fields.length, 0);
      row.innerHTML = `<div class="mcp-grant-heading"><div><h3>${h(t("字段授权", "Field access"))} <code>${h(grant.id.slice(0, 8))}</code></h3><p class="muted">${h(t(`${scopes.length} 个条目 · ${fieldCount} 个字段`, `${scopes.length} items · ${fieldCount} fields`))}</p></div><span class="mcp-status ${grant.status === "active" ? "active" : "inactive"}">${h(statusText(grant.status))}</span></div><dl class="mcp-grant-facts"><div><dt>${h(t("签发时间", "Issued"))}</dt><dd>${h(date(grant.created_at))}</dd></div><div><dt>${h(t("授权到期", "Expires"))}</dt><dd>${h(grant.expires_at ? date(grant.expires_at) : t("无限期", "Unlimited"))}</dd></div><div><dt>${h(t("最近使用", "Last used"))}</dt><dd>${h(date(grant.last_used))}</dd></div></dl>`;
      const footer = document.createElement("div");
      footer.className = "mcp-grant-footer";
      const details = document.createElement("details");
      details.className = "mcp-scope";
      const summary = document.createElement("summary");
      summary.textContent = t("查看授权范围与编号", "View scope & ID");
      const scope = document.createElement("pre");
      scope.textContent = JSON.stringify({ id: grant.id, scope: grant.scope }, null, 2);
      details.append(summary, scope);
      footer.append(details);
      if (grant.status === "active") footer.append(button(
        t("吊销授权", "Revoke grant"),
        () => confirmAction(
          t("吊销授权", "Revoke grant"),
          t("后续请求将立即被拒绝。AI 客户端已收到的明文无法收回。", "Future requests will be denied immediately. Plaintext already received by AI cannot be recalled."),
          t("确认吊销", "Revoke"),
          () => invoke("mcp_revoke", { id: grant.id }),
        ),
        "danger",
      ));
      row.append(footer);
      grantsSection.append(row);
    }
    const connect = addPanel(t("接入配置", "Client setup"), "setup");
    const clients = {
      cursor: { name: "Cursor", location: t("项目 .cursor/mcp.json 或用户目录 ~/.cursor/mcp.json", "Project .cursor/mcp.json or user ~/.cursor/mcp.json") },
      claude: { name: "Claude Code", location: t("项目根目录的 .mcp.json", ".mcp.json in the project root") },
      vscode: { name: "VS Code", location: t("项目 .vscode/mcp.json，或运行「MCP: Open User Configuration」打开用户配置", "Project .vscode/mcp.json, or run “MCP: Open User Configuration” for user settings"),
        token: t("首次启动此服务时，在 VS Code 的密码提示中输入授权令牌。", "Enter your grant token at the VS Code password prompt when the server first starts.") },
      codex: { name: "Codex", location: t("用户目录 ~/.codex/config.toml 或项目 .codex/config.toml", "User ~/.codex/config.toml or project .codex/config.toml"), format: "TOML" },
      opencode: { name: "OpenCode 2", location: t("项目根目录的 opencode.json 或 opencode.jsonc", "opencode.json or opencode.jsonc in the project root") },
      cherry: { name: "Cherry Studio", location: t("设置 → MCP → MCP 服务器 → 添加 → 从 JSON 导入", "Settings → MCP → MCP Servers → Add → Import from JSON"),
        token: t("导入后，在服务的环境变量设置中添加 PROTOORIGIN_MCP_TOKEN，值为当前终端签发的授权令牌。", "After importing, add PROTOORIGIN_MCP_TOKEN to the server’s environment settings and enter the token issued on this terminal.") },
      generic: { name: t("通用 JSON", "Generic JSON"), location: t("将片段合并到客户端的 mcpServers 配置中", "Merge this snippet into the client’s mcpServers configuration"),
        token: t("在客户端为此服务设置环境变量 PROTOORIGIN_MCP_TOKEN，值为当前终端签发的授权令牌。", "Set PROTOORIGIN_MCP_TOKEN in the client’s environment for this server to the token issued on this terminal.") },
    };
    const copyLabel = t("复制配置", "Copy config");
    connect.insertAdjacentHTML("beforeend", `
      <p class="mcp-setup-intro muted">${h(t("选择客户端，将下方片段合并到对应配置。连接时请保持 ProtoOrigin 运行并解锁当前协议库。", "Choose a client and merge the snippet into its configuration. Keep ProtoOrigin running with this vault unlocked."))}</p>
      <div class="mcp-client-tabs" role="tablist" aria-label="${h(t("选择 MCP 客户端", "Choose MCP client"))}">
        ${Object.entries(clients).map(([id, client]) => `<button type="button" role="tab" data-client="${id}" id="mcp-client-${id}" aria-controls="mcp-client-config" aria-selected="false" tabindex="-1">${h(client.name)}</button>`).join("")}
      </div>
      <div id="mcp-client-config" role="tabpanel" tabindex="0">
        <p class="mcp-config-location"></p>
        <div class="mcp-snippet">
          <div class="mcp-snippet-tools"><span class="mcp-format"></span>
            <button type="button" class="mcp-copy" disabled><span class="glyph" style="--glyph:url('icons/copy.png')" aria-hidden="true"></span><span>${h(copyLabel)}</span></button>
          </div>
          <pre class="mcp-config"><code></code></pre>
        </div>
        <p class="mcp-token-note muted"></p>
      </div>`);
    const tablist = connect.querySelector('[role="tablist"]');
    const clientTabs = [...tablist.querySelectorAll('[role="tab"]')];
    const panel = connect.querySelector('[role="tabpanel"]');
    const config = panel.querySelector("code");
    const copy = panel.querySelector(".mcp-copy");
    const copyText = copy.lastElementChild;
    let revision = 0;
    let selectedTab;
    const selectClient = async (tab) => {
      // 切换时先撤下旧片段，忽略较慢请求的返回，保证复制与当前预览一致。
      const currentRevision = ++revision;
      selectedTab = tab;
      const id = tab.dataset.client;
      const client = clients[id];
      for (const other of clientTabs) {
        other.setAttribute("aria-selected", String(other === tab));
        other.tabIndex = other === tab ? 0 : -1;
      }
      panel.setAttribute("aria-labelledby", tab.id);
      panel.querySelector(".mcp-config-location").textContent = client.location;
      panel.querySelector(".mcp-format").textContent = client.format || "JSON";
      panel.querySelector(".mcp-token-note").textContent = client.token || t(
        "启动客户端前，在其环境中设置 PROTOORIGIN_MCP_TOKEN，值为当前终端签发的授权令牌。",
        "Before starting the client, set PROTOORIGIN_MCP_TOKEN in its environment to the token issued on this terminal.",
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
        config.textContent = t("未能读取配置。再次选择此客户端可重试。", "Could not load the configuration. Select this client again to retry.");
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
      const next = { ArrowLeft: index === 0 ? last : index - 1, ArrowRight: index === last ? 0 : index + 1, Home: 0, End: last }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      clientTabs[next].focus();
      selectClient(clientTabs[next]);
    });
    copy.addEventListener("click", () => run(async () => {
      const currentRevision = revision;
      await invoke("copy_mcp_config", { client: selectedTab.dataset.client });
      if (alive() && currentRevision === revision) {
        copyText.textContent = t("已复制", "Copied");
        ctx.toast(t("已复制接入配置", "Client configuration copied"));
      }
    }));
    const setupTab = nav.querySelector('[aria-controls="mcp-setup"]');
    setupTab.addEventListener("click", () => selectClient(clientTabs[0]), { once: true });
    const auditSection = addPanel(t("访问记录", "Access log"), "activity");
    const auditHeader = document.createElement("div");
    auditHeader.className = "mcp-config-heading";
    message(auditHeader, t("记录调用时间、工具和结果。", "Request times, tools and results.")).className = "muted";
    if (audits.length) auditHeader.append(button(t("清理访问记录", "Clear access log"), () => confirmAction(
      t("清理访问记录", "Clear access log"),
      t("清除本机现有访问记录。", "Remove existing access records from this device."),
      t("清理", "Clear"),
      () => invoke("audit_clear", {}),
    )));
    auditSection.append(auditHeader);
    if (!audits.length) {
      const empty = message(auditSection, t("尚无访问记录。客户端调用后会在这里显示结果。", "No requests yet. Client calls will appear here."));
      empty.className = "mcp-empty muted";
    } else {
      const table = document.createElement("table");
      table.className = "connection-audit";
      table.innerHTML = `<thead><tr>${[t("时间", "Time"), t("授权编号", "Grant ID"), t("工具", "Tool"), t("结果", "Result")].map((label) => `<th>${h(label)}</th>`).join("")}</tr></thead><tbody>${audits.map((a) => `<tr><td>${h(date(a.at))}</td><td><code title="${h(a.grant_id || "")}">${h(a.grant_id?.slice(0, 8) || "—")}</code></td><td>${h(a.tool)}</td><td>${h(a.result)}</td></tr>`).join("")}</tbody>`;
      auditSection.append(table);
    }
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
          t("签发一次性授权令牌", "Issue one-time grant token"),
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
              t("保存本次授权令牌", "Save grant token"),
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
                    "授权令牌仅在此界面显示。关闭、离开或锁定后不会再次显示；遗失请吊销后重新签发。",
                    "This token is shown only here. Closing, leaving or locking removes it; revoke and reissue if lost.",
                  ),
                );
                message(form, `${t("授权编号", "Grant ID")}: ${grant.id}`);
                const token = document.createElement("textarea");
                token.readOnly = true;
                token.value = grant.token;
                token.setAttribute(
                  "aria-label",
                  t("一次性授权令牌", "One-time grant token"),
                );
                token.autocomplete = "off";
                form.append(token);
                grant.token = "";
                actions.append(
                  button(t("复制授权令牌", "Copy token"), async () => {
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
