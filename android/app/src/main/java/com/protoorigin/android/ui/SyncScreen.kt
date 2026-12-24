package com.protoorigin.android

import android.os.Build
import android.content.ClipboardManager
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import kotlinx.serialization.json.*

@Composable
fun SyncScreen(vm: VaultViewModel, activity: FragmentActivity) {
    val vault = vm.vault
    val sync = vm.sync
    var endpoint by remember { mutableStateOf("") }
    var pairing by remember { mutableStateOf(false) }
    var disconnect by remember { mutableStateOf(false) }
    var revoke by remember { mutableStateOf<Device?>(null) }
    val session = vault.session
    val current = vault.devices.firstOrNull { it.id == (session?.deviceId ?: vault.pairing?.deviceId) }
    LaunchedEffect(session?.deviceId) {
        if (session != null) sync.refreshRequests()
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp, 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Title("SYNC", "RELAY", tr("设备与联动","Devices & Sync","CONTINUITY"), action = {
            Action(if (session == null) tr("＋ 配对设备","+ Pair Device") else "本机接入码", primary = true) { pairing = true }
        })
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(tr("个人加密中继","Personal Relay"), Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                val status = when {
                    vault.endpoint.isEmpty() -> "未绑定" to p.muted
                    sync.reachable == true -> "已连接" to p.ok
                    sync.reachable == false -> "连接失败" to p.danger
                    else -> "待验证" to p.warn
                }
                Text("● " + status.first, Modifier.background(p.soft, CircleShape).padding(9.dp, 4.dp),
                    fontSize = 11.sp, color = status.second)
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (vault.endpoint.isEmpty()) {
                    PoInput(endpoint, { endpoint = it }, "输入个人中继 HTTPS 地址", modifier = Modifier.weight(1f))
                    Action("绑定", primary = true, enabled = endpoint.isNotBlank()) { sync.configure(endpoint) }
                } else {
                    Text(vault.endpoint, Modifier.weight(1f), fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = p.muted)
                    Action(if (sync.syncing) "同步中" else "同步", enabled = !sync.syncing) { sync.sync() }
                    Action("断开", danger = true) { disconnect = true }
                }
            }
            if (vault.endpoint.isNotEmpty() && session == null && vault.pairing == null)
                Text("请扫码或输入接入码完成配对", color = p.muted, fontSize = 12.sp)
            sync.detail?.let { Text(it, color = p.danger, fontSize = 12.sp) }
        }
        if (vault.pairing != null) WaitingPanel(vm, current)
        for ((id, record) in vault.journal.conflicts) key(id) { ConflictPanel(vm, record) }
        if (session != null) {
            Action("刷新配对请求") { sync.refreshRequests() }
            sync.requests.forEach { peer ->
                var verified by remember(peer) { mutableStateOf(false) }
                Panel {
                    Text(peer.label, fontWeight = FontWeight.Bold)
                    Fingerprint(peer.fingerprint)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(verified, { verified = it })
                        Text("已与新设备核对完整指纹")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action("拒绝", danger = true) { sync.decide(activity, peer, false) }
                        Action("批准访问保险库", primary = true, enabled = verified && !vm.busy) { sync.decide(activity, peer, true) }
                    }
                }
            }
        }
        if (vault.approvals) {
            sync.pending.forEach { message ->
                Panel(border = p.marker) {
                    Text("待审批多端请求 · " + (vm.linked?.label ?: ""), color = p.marker, fontWeight = FontWeight.Bold)
                    val request = message.demand
                    if (request != null) key(message.id) {
                        ApprovalControls(vm, activity, message, request)
                    } else {
                        Text(message.payload.getValue("summary").jsonPrimitive.content)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Action("批准", Modifier.weight(1f), primary = true, enabled = !vm.busy) { sync.approve(activity, message, true) }
                            Action("拒绝", danger = true) { sync.approve(activity, message, false) }
                        }
                    }
                }
            }
            sync.grants.forEach { grant ->
                Panel {
                    Text((grant.label ?: "MCP") + " · " + grant.id.take(8))
                    Text(grant.expires_at?.let(::dateText) ?: "无限期", fontSize = 12.sp, color = p.muted)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val paused = grant.status == "paused"
                        Action(if (paused) "恢复" else "暂停") { sync.manage(activity, grant, if (paused) "resume" else "pause") }
                        Action("撤销", danger = true) { sync.manage(activity, grant, "revoke") }
                    }
                }
            }
        }
        Text(tr("多端联动能力","Continuity Capabilities"), fontSize = 12.sp, color = p.faint)
        Panel(padding = 0) {
            Row(Modifier.padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(tr("跨端密文推送","Cross-Device Push"), Modifier.weight(1f))
                Switch(vault.push, { enabled -> vm.update("SETTING_PUSH") { it.copy(push = enabled) } })
            }
            HorizontalDivider(color = p.line)
            Row(Modifier.padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(tr("远程审批","Remote Approval"), Modifier.weight(1f))
                Switch(vault.approvals, { enabled ->
                    if (vm.update("SETTING_APPROVAL") { it.copy(approvals = enabled) }) {
                        if (enabled) sync.receive(true) else { sync.pending = emptyList(); sync.grants = emptyList() }
                    }
                })
            }
        }
        Text(tr("已联动设备", "Linked Devices") + " (${vault.devices.size.coerceAtLeast(1)})", fontSize = 12.sp, color = p.faint)
        if (vault.devices.isEmpty()) Panel(border = p.marker) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("本机", fontWeight = FontWeight.Bold)
                Text("本机", Modifier.background(p.selected, CircleShape).padding(7.dp, 2.dp), color = p.marker, fontSize = 10.sp)
            }
            Row {
                Text("指纹", color = p.muted, fontSize = 12.sp, modifier = Modifier.weight(1f))
                Text("尚未配对", color = p.faint, fontSize = 12.sp)
            }
        }
        for (device in vault.devices) {
            val own = device == current
            var expanded by remember(device) { mutableStateOf(false) }
            Panel(Modifier.clickable { expanded = !expanded }, border = if (own) p.marker else p.line) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(device.label + if (own) " · 本机" else "", Modifier.weight(1f), fontWeight = FontWeight.Bold)
                    if (!own) Action("撤销", danger = true) { revoke = device }
                }
                if (expanded) Fingerprint(device.fingerprint)
                else Text("指纹  " + device.fingerprint.take(8) + " … " + device.fingerprint.takeLast(4),
                    color = p.muted, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            }
        }
    }
    if (pairing) PairingSheet(vm, current, activity) { pairing = false }
    if (disconnect) Confirm("断开中继", "保留本地内容，清除配对凭据和同步记录。", { disconnect = false }) { sync.disconnect() }
    revoke?.let { peer -> Confirm("撤销设备", "停止「${peer.label}」后续同步。已下载的副本仍保留在该设备上。",
        { revoke = null }) { sync.revoke(peer) } }
    sync.certificate?.let { cert ->
        Confirm("核对中继证书", "请通过可信渠道核对 ${cert.host} 的 SHA-256 指纹后再确认。\n\n" +
            Relay.formatFingerprint(cert.sha256), { sync.certificate = null }) { sync.trust(cert.sha256) }
    }
}

@Composable
private fun Fingerprint(value: String) {
    Text(Relay.formatFingerprint(value), fontFamily = FontFamily.Monospace, color = p.ink, fontSize = 14.sp)
}

@Composable
private fun WaitingPanel(vm: VaultViewModel, current: Device?) {
    Panel(border = p.marker) {
        Text("正在等待授权端批准配对", color = p.marker, fontWeight = FontWeight.Bold)
        Text("请在授权端核对本机完整指纹后批准", color = p.muted)
        if (current != null) Fingerprint(current.fingerprint)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action("立即检查", enabled = !vm.sync.syncing) { vm.sync.sync() }
            Action("取消配对", danger = true) { vm.sync.cancelPairing() }
        }
    }
}

@Composable
private fun PairingSheet(vm: VaultViewModel, current: Device?, activity: FragmentActivity, close: () -> Unit) {
    var raw by remember { mutableStateOf("") }
    var scanner by remember { mutableStateOf(true) }
    var invite by remember { mutableStateOf<Invite?>(null) }
    var label by remember { mutableStateOf(Build.MODEL) }
    var peer by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    fun parseCode(value: String) {
        raw = value
        try {
            invite = Relay.parseInvite(value)
            peer = invite?.peerName ?: "桌面端设备"
            error = null
        } catch (_: Exception) {
            scanner = false
            error = "接入码格式、地址或指纹无效"
        }
    }
    val wasPaired = remember { vm.vault.session != null }
    LaunchedEffect(vm.vault.session?.deviceId) { if (!wasPaired && vm.vault.session != null) close() }
    LaunchedEffect(vm.sync.certificate) { if (vm.sync.certificate != null) close() }
    Sheet("配对设备", close) {
        val session = vm.vault.session
        val parsed = invite
        when {
            session != null && current != null -> {
                Eyebrow("PAIRING", "QR & FINGERPRINT")
                val code = Relay.invite(vm.vault.endpoint, current.fingerprint)
                PairCode(code)
                Fingerprint(current.fingerprint)
                Action("复制接入码", primary = true) { vm.copy(code, "接入码") }
            }
            session != null -> Text("获取本机设备信息后可显示二维码，请先同步。")
            vm.vault.pairing != null -> WaitingPanel(vm, current)
            parsed != null -> {
                Eyebrow("PAIRING", "VERIFY FINGERPRINT")
                Panel(border = p.marker) {
                    Text("中继服务器", color = p.muted, fontSize = 11.sp)
                    Text(parsed.endpoint, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    HorizontalDivider(color = p.line)
                    Text("授权端公钥指纹（64 位）", color = p.muted, fontSize = 11.sp)
                    Fingerprint(parsed.fingerprint)
                    Text("批准后，本库的条目和分类将与该桌面库双向同步。若只想接收远端数据，请先新建空库。",
                        fontSize = 12.sp, color = p.muted)
                }
                Text("本机设备名称", color = p.muted, fontSize = 12.sp)
                PoInput(label, { label = it }, "本机设备名称")
                Text("对方设备备注名称", color = p.muted, fontSize = 12.sp)
                PoInput(peer, { peer = it }, "例如 MacBook Pro / 办公室台式机")
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Action("重新扫码", Modifier.weight(1f), enabled = !vm.sync.syncing) { invite = null; scanner = true }
                    Action("确认配对", Modifier.weight(1f), primary = true, enabled = label.isNotBlank() && !vm.sync.syncing) {
                        vm.sync.configure(parsed.endpoint, parsed.copy(peerName = peer.trim().ifEmpty { null }), label)
                    }
                }
            }
            else -> {
                Eyebrow("PAIRING", "QR & FINGERPRINT")
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Action("扫码配对", Modifier.weight(1f), primary = scanner) { scanner = true; error = null }
                    Action("输入接入码", Modifier.weight(1f), primary = !scanner) { scanner = false; error = null }
                }
                if (scanner) {
                    PairScanner(::parseCode) { scanner = false; error = it }
                    Text("将授权设备的接入二维码放入取景框内", color = p.muted, fontSize = 12.sp)
                } else {
                    Text("粘贴桌面端生成的配对接入码（po1:...）", color = p.muted, fontSize = 12.sp)
                    PoInput(raw, { raw = it }, "po1:…", lines = 5, mono = true)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action("从剪贴板粘贴", Modifier.weight(1f)) {
                            val clipboard = activity.getSystemService(ClipboardManager::class.java)
                            val value = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                            if (value != null) raw = value else error = "剪贴板中没有接入码"
                        }
                        Action("解析接入码", Modifier.weight(1f), primary = true, enabled = raw.isNotBlank()) { parseCode(raw) }
                    }
                }
                error?.let { Text(it, color = p.danger) }
            }
        }
        vm.sync.detail?.let { Text(it, color = p.danger) }
    }
}

@Composable
private fun ConflictPanel(vm: VaultViewModel, remote: Record) {
    val local = vm.vault.record(remote.id)
    var selected by remember(remote, local) { mutableStateOf(emptySet<String>()) }
    fun resolve(choice: Record?) {
        vm.update("RESOLVE_CONFLICT") { data ->
            check(data.journal.conflicts[remote.id] == remote) { "冲突已更新" }
            val journal = data.journal.copy(conflicts = data.journal.conflicts - remote.id,
                dirty = if (choice == remote) data.journal.dirty - remote.id else data.journal.dirty)
            val next = data.copy(journal = journal)
            if (choice?.type == "item" && choice != remote) choice.item().validate(true)
            if (choice != null) next.applyRecord(choice) else next
        }
    }
    Panel(border = p.warn) {
        Text("同步冲突", color = p.warn, fontWeight = FontWeight.Bold)
        if (remote.type == "category") {
            Text("本机「${local.category().name}」 · 远端「${if (remote.category().deleted) "已删除" else remote.category().name}」")
        } else if (remote.type == "item") {
            val here = local.item()
            val there = remote.item()
            Text("本机「${here.name}」 · 远端「${there.name}」" + if (there.trashed) "（回收站）" else "")
            if (here.templateId == there.templateId) {
                val left = here.fields.associateBy { it.id }
                val right = there.fields.associateBy { it.id }
                for (id in left.keys + right.keys) if (left[id] != right[id]) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(id in selected, { selected = if (it) selected + id else selected - id })
                        Text("采用远端「${right[id]?.label ?: left[id]?.label}」" + if (id !in right) "（删除）" else "")
                    }
                }
                if (selected.isNotEmpty()) Action("合并选中字段，其余保留本机") {
                    resolve(Record.item(here.copy(fields = here.fields.filterNot { it.id in selected } +
                        there.fields.filter { it.id in selected })))
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action("保留本机") { resolve(null) }
            Action("采用远端") { resolve(remote) }
        }
    }
}

@Composable
private fun ApprovalControls(vm: VaultViewModel, activity: FragmentActivity, message: SignalMessage, request: DemandApproval) {
    val tool = request.tool
    val limit = request.max_minutes
    val scopes = request.scopes
    val initial = request.cooldown
    var duration by remember(message.id) { mutableStateOf("") }
    var scope by remember(message.id) { mutableStateOf(scopes.first()) }
    var cooldown by remember(message.id) { mutableIntStateOf(initial) }
    val minutes = if (duration.isBlank()) 0 else duration.toIntOrNull() ?: -1
    Text(request.client + " · " + tool, fontWeight = FontWeight.Bold)
    Text(request.summary, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
    if (tool == "read_fields") Text("明文会发送给 AI，授权到期无法收回。", color = p.danger)
    if (limit > 0) {
        PoInput(duration, { duration = it }, "留空仅本次，最多 ${limit} 分钟")
        if (minutes > 0) {
            Text("同客户端所有任务共享", color = p.warn)
            scopes.forEach { option ->
                val label = when (option) {
                    "exact" -> "仅相同操作"
                    "metadata" -> "可见元数据"
                    "fields" -> "已选字段"
                    "method" -> "同站点同方法"
                    "server" -> "此服务器 SSH 访问（按桌面策略）"
                    "site" -> "同站点全部请求"
                    else -> option
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { scope = option }) {
                    RadioButton(scope == option, { scope = option })
                    Text(label)
                }
            }
        }
    }
    Text("拒绝后冷却 · 申请到期 " + dateText(message.expires), fontSize = 12.sp, color = p.muted)
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        (listOf(initial) + listOf(300, 900, 3600).filter { it > initial }).forEach { seconds ->
            FilterChip(cooldown == seconds, { cooldown = seconds }, { Text("${seconds} 秒") })
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("拒绝", danger = true) { vm.sync.approve(activity, message, false, cooldown = cooldown) }
        Action("批准", Modifier.weight(1f), primary = true, enabled = !vm.busy && minutes in 0..limit) {
            vm.sync.approve(activity, message, true, minutes, scope)
        }
    }
}
