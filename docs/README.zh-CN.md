<p align="center"><img src="../src-tauri/icons/icon.png" alt="ProtoOrigin" width="84" /></p>

<h1 align="center">协议源石 ProtoOrigin</h1>

<p align="center"><strong>面向 macOS、Windows、iOS 与 Android 的离线优先个人密钥管理器 —— 支持端到端加密同步与面向 AI 客户端的 MCP 安全授权。</strong></p>

<p align="center"><a href="#安装与部署"><img src="https://img.shields.io/badge/version-v0.3.7-blue.svg" alt="版本" /></a> <a href="#安装与部署"><img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20iOS%20%7C%20Android-lightgrey.svg" alt="平台" /></a> <a href="#从源码构建"><img src="https://img.shields.io/badge/built%20with-Tauri%202%20%7C%20Rust-orange.svg" alt="技术栈" /></a> <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="许可证" /></a></p>

<p align="center"><a href="../README.md">English</a> | <strong>简体中文</strong> · <a href="../CONTRIBUTING.md">贡献指南</a> · <a href="../SECURITY.md">报告安全漏洞</a></p>

<p align="center"><a href="#功能介绍">功能介绍</a> · <a href="#界面预览">界面预览</a> · <a href="#安装与部署">安装与部署</a> · <a href="#快速上手">快速上手</a> · <a href="#连接个人中继与多设备同步">多设备同步</a> · <a href="#ai-客户端接入mcp-1">MCP 接入</a> · <a href="#从源码构建">从源码构建</a> · <a href="#项目结构">项目结构</a> · <a href="#许可证与第三方素材">许可证</a></p>

---

## 功能介绍

### 离线本地密钥库

- **本地加密存储**：支持管理多个独立本地密钥库并随时切换。
- **多样化解锁方式**：支持主密码、Windows Hello (PIN)、Face ID 与设备生物识别解锁。
- **备份与跨设备恢复**：支持导出加密备份与恢复密钥凭证（`.pokey`），可在新设备上独立恢复副本。
- **日常安全防护**：支持空闲与锁屏自动锁库、剪贴板自动清理、托盘/菜单栏后台驻留以及内置版本更新检查。

### 16 种内置模板与整理能力

| 分组 | 包含模板 |
| :--- | :--- |
| **账号与验证** | 账号密码、两步验证种子、恢复代码 |
| **开发与连接** | API Token、应用授权、SSH / RSA 密钥、数据库、服务器、Wi-Fi 网络、TLS 证书 |
| **身份与财务** | 身份证件、支付卡、银行账户 |
| **笔记与其他** | 软件授权、安全笔记、自定义条目 |

- **高效检索与整理**：支持即时搜索、自定义分类、密值默认遮盖与按需查看，切换模板时可保留共同字段。每个字段均有独立标识，支持按字段逐项授予 MCP 读取权限。
- **回收站与本机操作日志**：支持可配置保留期的回收站（永久删除跨设备同步），以及不记录条目名称与密文内容的最近 200 条本机操作日志。

### 端到端加密多设备同步与联动

- **跨平台同步**：通过自托管个人 HTTPS 中继在 macOS、Windows、iOS、Android 之间同步密文数据。
- **指纹核验配对**：支持扫码或粘贴接入码配对，经双方完整公钥指纹核验后接入，各设备可使用独立解锁密码。
- **离线容错与冲突处理**：离线编辑恢复网络后自动重试，支持整条与逐字段冲突处理以及撤销指定设备的同步权限。
- **手机与桌面联动**：支持从已配对手机向桌面发送指定字段，并通过生物识别远程审批配对与授权请求。中继自托管说明见[中继运维说明](../deploy/README.md)。

### AI 客户端接入（MCP）

- **主流客户端快速接入**：内置常用 AI 客户端的配置指引与片段，可按需导入。
- **受信任客户端**：打开「MCP 协议授权 → 受信任客户端」，选择已签名的应用或可执行文件，也可以在调用一次 MCP 工具后刷新并添加检测到的实际启动程序。核对程序路径和签名后确认，无需配对。自定义信任绑定本机当前库的程序路径和签名，移除或停用会结束对应的待审批请求和短时授权，手动授权码不受影响。
- **手动临时授权码**：按条目类型、字段与分类统一签发临时授权码，支持随时暂停、恢复与吊销。
- **按需实时审批**：默认关闭。开启后可在桌面端或联动手机实时审批 AI 的访问请求，支持按类型/分类/条目排除、隐藏指定元数据字段、限制授权时长与范围上限，并在「当前授权」面板实时管理有效授权与冷却状态。
- **任务审批**将针对同一条目的数据读取和常规操作合并到一个弹窗中，方便你一次批准。系统安全操作和无法确定执行内容的命令仍需逐条确认。
- **安全转发模式**：在桌面终端内隔离执行已授权的 SSH 命令与 HTTP(S) 请求并返回脱敏结果，密码、私钥与令牌不暴露给 AI 客户端。
- **记录核查与锁库防护**：提供本机访问记录核查，锁库后立即暂停所有 AI 访问。

## 界面预览

| 深色主题 — 密钥编辑器 | 浅色主题 — 证件编辑器 |
| :---: | :---: |
| ![深色密钥编辑器](%E5%AF%86%E9%92%A5%E7%BC%96%E8%BE%91%E5%99%A8.png) | ![浅色证件编辑器](%E8%AF%81%E4%BB%B6%E7%BC%96%E8%BE%91%E5%99%A8.png) |

## 安装与部署

### macOS 12 及以上

- **M 系列专用版**　搭载 Apple M 系列芯片的 Mac 可下载 `ProtoOrigin-0.3.7-macOS-arm64.dmg`。
- **通用版**　使用 Intel Mac，或需要在两种架构上安装时，请下载 `ProtoOrigin-0.3.7-macOS-Universal.dmg`。
- 打开 DMG，将 **ProtoOrigin** 拖入“应用程序”。两个版本均采用本机 ad hoc 签名，未经 Apple 公证。
- 个人库及设备设置存放在 `~/Library/Application Support/com.protoorigin.desktop/`。

### Windows x64

- **安装版**　运行 `ProtoOrigin-0.3.7-Windows-x64-Setup.exe`，为当前用户安装。
- **便携版**　将 `ProtoOrigin-0.3.7-Windows-x64.zip` 解压到可写目录，保持两个 EXE 同级，双击 `protoorigin.exe` 启动。
- 两个版本都将密钥库、设备设置、本机凭据和 WebView2 数据保存在 EXE 同级的 `data\` 目录中。
- **升级**　已有便携版请使用应用内更新，或退出程序并在原目录替换两个 EXE。安装到其他目录后，程序无法自动找到原便携版的 `data\`。首次启动可从早期版本的 `%LOCALAPPDATA%\com.protoorigin.desktop` 目录迁移数据，保留原文件。
- **迁移**：移动安装位置时请一并移动两个 EXE 和 `data\`；跨机器恢复请使用加密备份与恢复密钥。
- Windows 程序未经 Authenticode 签名。缺少 WebView2 Runtime 时可从[微软官网下载](https://developer.microsoft.com/microsoft-edge/webview2/#download)。

### Android 10 及以上

`ProtoOrigin-0.3.7-Android-Debug.apk` **仅供测试**，沿用 v0.3.6 的调试证书。请使用独立测试库，勿存放真实凭据。

### 程序更新

应用启动后及托盘运行期间会检查 GitHub Releases，也可在“关于”页手动检查。发现新版本后，点击“更新并重启”即可下载完整签名包并安装。Windows 会在原目录替换两个 EXE，并保留 `data\`；若 MCP 客户端仍在使用桥接程序，需要先断开连接。macOS 会替换应用包。

`0.3.2` 用户需要先手动升级一次到包含更新功能的版本。本地构建时，需设置编译环境变量 `PROTOORIGIN_UPDATER_PUBKEY`，以便检查和安装签名版本。

### 后台运行与托盘恢复

关闭主窗口后，应用会在后台继续运行：

- **Windows**：单击通知区域的 ProtoOrigin 图标可恢复窗口，右键可选择“退出”。
- **macOS**：点击顶部菜单栏的晶体图标可打开主窗口或退出，也可点击 Dock 图标恢复窗口。
- 关窗时保留当前编辑，空闲锁定和系统锁屏仍会清除未保存的输入。

## 快速上手

### 首次建库与日常使用

1. **创建本地库**：选择“创建本地库”。
   - 在 Windows 上，可直接选择 **Windows Hello (PIN)**（需先在 Windows“设置 → 账户 → 登录选项”配置 PIN），点击“生成恢复密钥”并在系统弹窗中完成验证；也可选择“主密码”。
   - 在恢复密钥右侧点击“导出凭证”保存 `.pokey` 文件，或自行抄录密钥。确认已妥善保存后完成建库。`.pokey` 凭证内含明文恢复密钥，请离线保存，并与加密备份分开保管。
2. **新建条目**：打开“新建条目”，从分组模板栏选择类型，支持按名称、缩写或字段搜索（例如 `SSH`、`CVV`、`Wi-Fi` 或“恢复码”）。右侧表单按模板展开，密值默认遮盖；模板栏支持搜索与键盘选择，切换已有输入的模板时，确认后保留名称、分类、备注等共同信息。
3. **加密备份与换机恢复**：在“备份与恢复”导出加密快照。换机时可选择“恢复密钥凭证文件”，依次打开 `.pokey` 和匹配的加密备份，也可手动输入恢复密钥。Windows 可在预览后用新设备的 Hello 验证，或设置新主密码；主密码库还可使用导出时的主密码恢复。恢复会创建独立副本，需要一份完整备份才能找回条目。
4. **解锁、自动锁库与多库切换**：
   - Hello 库每次启动和锁定后都需通过 Windows Hello。Windows 主密码库默认每次启动验证主密码；关闭“本机设置 → 每次启动验证主密码”后，正常退出再启动可自动解锁，而手动锁库、空闲锁定或锁屏后首页只显示“PIN 解锁”（需要备用主密码时点“更多选项 → 使用主密码”）。
   - 空闲 5 分钟后自动锁库（可在“本机设置”调整）；复制的字段默认在 30 秒后清除，系统会保留其后复制的内容。
   - 锁定后按当前库的方式解锁。需要切换时点“更多选项”，按“本地库 1、2…”选择后再点“使用此库”；创建、恢复、加入和语言切换都可从锁定页的“更多选项”进入。解锁后可在侧栏左下角查看状态或点“锁定”，本机有多个库时点“切换库”即可在侧栏内切换并按提示验证。

### 导入本地凭据文件

在「一键导入」下拉菜单选择「从本地凭据文件导入」，每批最多导入 16 个非空 UTF-8 文本文件（单文件不超过 256 KiB）。可调整名称、类型、分类与用途说明，也可直接新建分类；修改后点「重新核对」，勾选确认即可。原文件始终保留。

- 拒绝链接及除制表符、换行外的控制字符。SSH 公钥支持单行 OpenSSH 格式的 Ed25519、RSA 与 ECDSA，自动去除注释后写入非密文公钥字段。
- **TLS 证书**只接收纯 PEM 格式的 X.509 证书或证书链。证书内容写入不遮盖的证书字段，文件中含私钥、注释或其他内容时无法按此类型导入。导入不校验证书有效期或信任关系，也不会添加系统信任。二进制 DER、P12 和 PFX 不受支持。
- 用途说明可分行记录设备、用途和保留原件的原因，最多 1,000 字符。每个文件可单独勾选允许本机受信任客户端编辑或清空非敏感备注，默认不勾选。
- Windows 支持本地固定盘及发行版原生根文件系统内的 WSL 路径（`\\wsl$\<发行版>\...`、`\\wsl.localhost\<发行版>\...`，需安装 Python 3）；`/mnt/c` 下的文件请使用 Windows 盘符路径。
- 内容相同的条目默认不勾选（手动勾选可另存副本）。同类型重名或与服务器 SSH 密钥引用冲突时需先改名；命中有效或暂停的授权码时，请换分类、取消勾选或先吊销对应授权。

### 回收站与操作日志

- **回收站**：在回收站右键条目可选择“恢复条目”或“彻底移除”，顶部的“清空回收站”作用于当前库的整个回收站。默认保留 30 天，可在“本机设置”输入 `1–3650` 天，或输入 `0` 一直保留。彻底移除会同步到其他设备，操作前导出的备份仍然保留当时的内容。
- **操作日志**：“关于”显示项目简介、运行版本、平台，以及当前库在本机最近的 200 条操作。操作日志记录时间与动作，不记录条目名称或密钥值。

### 移动端使用（iOS 与 Android）

#### iOS

- **分类管理**：使用分类行右侧菜单重命名或删除。删除后普通条目和回收站条目都归入默认分类。默认分类的名称仅保存在本机，留空恢复为「未分类」。
- **配对与同步**：用手机扫描桌面接入码，在桌面核对手机完整指纹再批准。配对后会上传当前库的条目和分类。要单独接收已有桌面库，请先建空库。同一条目发生冲突时，在联动页选择本机版本、远端版本或逐字段合并。永久删除会同步至其他终端。
- **备份与恢复**：将 `.pobackup` 与配套的 `.pokey` 分开保管。恢复时选择主密码或凭据文件。使用凭据时需设置新密码。旧版 iOS `.poenc` 可以导入。恢复创建独立新库，保留原库，请重新配对并导出新库的恢复凭据。
- **联动**：需同时更新中继和两端客户端。两端保持解锁，手机应用保持前台。条目详情可选择字段发往已核对的桌面端。桌面端签发 MCP 授权时可选择手机审批，90 秒内有效。手机仅能管理自己批准的授权。中继的短时密文只驻留单个服务进程，重启后未领取的消息失效。
- **本机解锁**：首次建库或改密后在设置中启用 Face ID。生物信息发生变化后用主密码重新解锁并重新启用。

#### Android

支持 Android 10 及以上版本。使用调试版 APK 时请用测试库。

- **配对设备**：在「同步 → 配对设备」扫码或粘贴接入码，核对双方完整的设备指纹后再批准。配对也会上传本机条目和分类。如果只想下载已有内容，请先新建空库。
- **发送字段与审批**：两端保持解锁，手机应用保持在前台。在条目详情中选择要发送到桌面的字段。批准新设备、批准 MCP 请求和恢复授权时，需通过强生物识别验证。
- **恢复备份**：请分开保管 `.pobackup` 和配套的 `.pokey`。恢复时可使用原主密码，也可选择恢复凭据并设置新密码。恢复会创建独立的新库，请重新配对并导出新凭据。
- **剪贴板**：默认在 30 秒后清理本应用复制的内容。切到其他应用后，清理可能延迟到返回时。应用进程退出后，内容可能仍留在剪贴板中。

## 连接个人中继与多设备同步

- **中继地址**：自部署个人 HTTPS 中继时，请使用系统信任的 TLS 证书（在 macOS 访问局域网中继时，请在系统提示本地网络权限时选择“允许”）。
- **绑定首台设备**：在“设备与同步”选择“绑定空中继”，输入设备名，并填写中继初始化时生成的一次性首绑凭据（`runtime/secrets/bootstrap`）。这份凭据只用于接管空中继，应由库的所有者保管；服务器的 SSH 登录信息与应用配对分别管理。
- **加入已有设备的库**：第二台设备选择“加入已有设备的库”。申请端展示自己的公钥指纹，批准端核对后批准；申请端再核对批准端屏幕上的指纹，设置本机主密码，领取密钥并下载记录。两台设备可以使用不同主密码。
- **离线编辑、冲突处理与权限撤销**：离线编辑先保存到本地，恢复网络后自动尝试同步，也可手动重试。两端同时修改同一条目时，可在“设备与同步”按整条或逐字段处理冲突。对于刚从备份恢复的当前库，领取时可勾选“用当前库核对中继差异”，保留本地内容和主密码。其他设备可以撤销指定设备后续的同步权限；已下载的副本以及第三方系统签发的凭据，仍由相应设备和颁发方管理。
- 自部署、四种数据库后端、备份与恢复流程详见[中继运维说明](../deploy/README.md)。

## AI 客户端接入（MCP）

在不暴露整个密钥库的前提下，向 AI 工具按需授予指定字段的读取权限或受隔离的远程操作能力。

### 授权模式

- **手动临时授权码**：在条目中保存凭据后，打开“MCP 授权”，按条目类型、分类与字段选择允许访问的范围，检查有效期并确认签发。授权码仅在本次签发界面可复制。*(注意：通过 `read_fields` 返回的字段对 AI 宿主是明文，可由宿主发送给所用的模型服务。)*
- **受信任客户端与按需审批**：绑定本机当前库的已签名应用或可执行文件路径与签名，使受信任客户端可按范围申请短时授权而无需配对。按需实时审批默认关闭，开启后可在桌面端或联动手机实时审批请求，支持按类型/分类/条目排除、隐藏元数据字段以及限制授权时长与范围上限。

### 配置 AI 客户端

打开“MCP 授权 → 接入配置”，选择 **Cursor**、**Claude Code**、**VS Code**、**Codex**、**OpenCode 2**、**Cherry Studio** 或**通用 JSON** 标签。

- 按标签下方的位置提示合并或导入配置，代码框右上角可复制完整片段（Codex 使用 TOML，其余使用 JSON），片段包含本机桥接程序的实际路径。
- 使用手动授权码时，按页面说明配置 `PROTOORIGIN_MCP_TOKEN`（VS Code 会在首次启动服务时提示输入授权码）。使用按需访问时，在桌面端开启按需审批，不填写授权码。

### 工具范围、安全转发与审计

- 使用 `list_authorized_items` 查找条目、`read_fields` 读取已授权字段；按需申请等待审批时，用 `get_approval_status` 查询状态。隔离转发使用 `forward_http` 和 `forward_ssh`。
- 开启「允许受信任客户端整理元数据」后，受信任客户端可用 `save_category` 新建或重命名分类，用 `update_item_metadata` 修改标题、别名和所属分类。此选项默认关闭，不使用手动授权码。分类传 `null` 可移到「未分类」。写入仅返回成功状态和对应 ID。
- **非敏感备注整理**（默认关闭）需开启元数据整理与「允许整理已标记的非敏感备注」，并在桌面导入确认时或条目编辑页「附加信息」中逐条勾选。填写用途不会自动授权。标记仅本机生效，手动修改、远端变更或备份恢复后需重新确认。
  - `update_item_metadata` 的 `notes` 支持最多 1,000 字符的多行文本（LF 或 CRLF）。传字符串整体替换，传 `null` 清空，省略保留原样。空白文本无效。编辑许可不会授予读取权限，备注默认隐藏。
  - `update_item_metadata` 不接收或返回凭据字段。桌面端仍按原有整条加密格式在本机更新记录，凭据内容保持不变。
- **MCP 文件导入**（默认关闭）在「MCP 协议授权 → 按需授权」开启按需授权和「允许受信任客户端申请导入本地文件」，点击「添加目录」选择具体目录并保存。仅在本机当前库解锁时，受信任客户端可不带授权码调用 `import_local_files`。
  - 仅允许所选目录及其子目录中的文件。未配置目录（含旧版升级）或任一路径越界时，整批在弹窗前被拒绝。移除目录并保存会结束旧申请。手动选取文件导入不受此名单限制。
  - 如需回退到不支持目录名单的版本，请先移除全部目录、关闭文件导入并保存。旧版无法识别新增的目录策略。
  - 每批最多 16 个非空 UTF-8 文本文件，每个不超过 256 KiB。每批须在桌面核对路径，取消勾选的文件不会读取，手机无法审批，锁库即失效。
  - `files` 每项必填绝对路径 `path`、类型 `kind`（`rsa`、`ssh_public_key`、`certificate`、`token`、`recovery` 或 `note`）和标题 `name`，可选已有分类 ID `category` 和多行非敏感 `purpose`。`certificate` 使用上文的 TLS 证书规则。切勿传入文件正文。
  - 无冲突批次一次确认；存在重复或冲突时进入二次核对，可改名、换分类或跳过。内容查重与受影响授权仅在桌面展示。等待期间沿用同一 `approval_id`，获批后携原参数重提一次。
  - 按输入顺序返回 `imported`（含 `item_ref`）、`duplicate` 或 `skipped`，不含正文、摘要、旧条目 ID 或授权信息。
- **MCP 协议授权 → 同步待确认**：从其他设备首次同步的新条目默认对本机已有授权码（含暂停、仅转发、仅元数据码）隐藏。逐项勾选条目与授权码组合可允许按原范围访问或保持排除；关闭页面继续阻止访问，后续可在「已排除」中重新放行。新签发的授权码覆盖库内已有的匹配条目。请升级全部接收端；回退前先吊销受影响的授权码，并关闭备注整理与本地文件导入。
- 开启整理且分类字段可见时，受信任客户端不带授权码和筛选条件调用 `list_authorized_items`，查询获准后可取得全部可见分类（含空分类）。手动授权码即使没有分类字段读取权限，也能按授权范围内明确指定的分类 ID 筛选，结果不会额外显示分类信息。
- MCP 移动条目时会遵循排除设置，且不能扩大本机有效或已暂停的手动授权。请在所有设备上更新客户端。新版接收端会将可能扩大本机授权的分类变更列为同步冲突，可保留本机分类，或先撤销相关授权码再采用远端分类。
- 若服务器通过名称或别名关联 SSH 密钥，重命名前请将服务器的「关联密钥说明」改为密钥详情中显示的条目 ID。同名密钥也可用 ID 区分。
- 如需回退到不支持元数据整理的旧版本，先关闭元数据整理开关并保存策略。
- 安全转发模式下，已授权的 HTTP(S) 请求与 SSH 命令在桌面端内部执行并返回脱敏结果，密码、私钥与令牌不会暴露给 AI 客户端。
- **SSH 常规操作**随本次命令或整份 `run_task` 清单批准一次。普通账号下的 `docker exec app sha256sum /app/main`、`redis-cli ping`、`cd ~/project && git pull`、`cd /opt/app && ./deploy.sh` 等操作不因程序名、目录或组合语法额外弹窗。未收录的程序也按同样的规则检查。
- **SSH 安全复核**会检查登录身份、命令位置、目标路径和参数。提权、管理员或未指定账号、账号与权限管理、系统配置、访问凭据、特权容器和中间件授权等操作须单独确认。管道、条件分支、命令替换和静态 `sh -c` 中任一处命中都会触发复核。例如 `cd /opt/app && sudo id` 和 `docker exec app cat /etc/shadow` 仍需确认。动态执行、无法确定的写入目标、无法完整解析的语法和不透明的内联脚本也会提示原因。
- **授权复用**仅适用于已指定普通账号、参数受限且未命中安全规则的基础查询（如 `id`、`pwd`、`ls -l /var`），远端 shell 需支持 POSIX `command -p`。手动码或基础查询限时授权不会自动批准其他操作的原文。分类依据本地静态分析，无法获知远端别名、符号链接和脚本文件的实际内容。若再次收到 `pending`，用新的 `approval_id` 查询并携带原参数重提一次。
- **连接与认证**使用系统 OpenSSH。请通过可信途径核对主机密钥，确保它已在 OpenSSH 的 `known_hosts` 或本应用的 `ssh_known_hosts` 中。旧版自动接受的密钥也请重新核对。代理不使用本机 SSH 配置里的别名、代理或键盘交互认证。选定的密钥不可用时会直接失败，不会回退到密码登录。私钥口令只用于解锁私钥。
- **sudo 密码代填**适用于已指定普通账号且已授权使用服务器密码的条目，包括使用私钥登录的服务器。提交单条命令（如 `sudo id` 或 `sudo -u backup id`），在第二次弹窗核对服务器、账号、命令和代填提示。仅当系统 sudo 要求验证当前登录账号时，客户端才提供一次服务器密码。免密执行或要求其他账号密码时不代填。认证失败不重试，本次操作不更新 sudo 缓存。不要把密码写入命令。
- **适用条件**为可信的 Linux 主机及登录环境，具备 `/usr/bin/sudo`、`/usr/bin/python3`（3.9+）、`/proc` 和可执行的匿名内存文件。无需预装代理。代填接受 `sudo` 或 `/usr/bin/sudo` 加简单参数，支持 `-u 用户`、`-g 组`、`-H` 和 `--`。引号、重定向、组合命令、其他提权工具和 `sudo -n` 不代填。服务器不支持时不会回退到向命令输入密码。目标命令的标准输入始终关闭，断开连接无法撤销已在远端生效的操作。
- 授权仅在签发它的当前设备和库内生效，锁库后立即暂停所有 AI 访问。可随时在桌面端暂停、恢复或撤销授权，并在“访问记录”查看和清除本机 MCP 调用历史。

## 从源码构建

两端桌面平台直接共用 `ui/` 下的静态前端与统一离线图标。以下命令均在项目根目录执行。

### macOS

需要 Xcode 命令行工具、Rust 工具链和 Python 3：

```sh
./scripts/build-macos.sh
```

构建通用安装包时，先安装两个 macOS Rust 目标再执行：

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
./scripts/build-macos.sh --universal
./scripts/package-dmg.sh
```

### Windows x64

需要 Rust MSVC 工具链、Visual Studio C++ 桌面开发工具和 Windows SDK：

```powershell
rustup target add x86_64-pc-windows-msvc
.\scripts\build-windows.ps1
```

### iOS

在 Apple Silicon Mac 上安装 Xcode 16 或更高版本及 Rust，执行以下命令安装编译目标并查看可用设备：

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
xcodebuild -project ios/ProtoOrigin.xcodeproj -scheme ProtoOrigin -showdestinations
```

打开 [Xcode 工程](../ios/ProtoOrigin.xcodeproj)，选择已安装的 iOS 模拟器，使用「Product → Test」运行测试。若 rustup 不在默认目录，可在本机 `ios/Rust.local.xcconfig` 设置 `CARGO_HOME` 和 `RUSTUP_HOME`。Xcode 按目标平台编译共享加密库，模板与字体直接取自 `ui/`。

### Android

[Android 客户端](../android/) 使用 Kotlin、Jetpack Compose 和 Rust。请安装 JDK 21、Rust 和 Android SDK 命令行工具，设置 `ANDROID_HOME`，并将 `cmdline-tools/latest/bin`、`platform-tools` 和 Cargo 所在目录加入 `PATH`（若 Rust 安装在非默认位置，还需设置 `CARGO_HOME` 和 `RUSTUP_HOME`）。

在仓库根目录执行以下命令。最后一条命令会将调试版 APK 安装到已连接的设备或模拟器上：

```sh
sdkmanager "platform-tools" "platforms;android-36" "build-tools;36.0.0" "ndk;28.2.13676358"
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
./android/gradlew -p android :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

### 发布桌面更新

正式私钥保存在签名用的 Mac 上。从 v0.3.3 开始，已安装的客户端信任 `~/.tauri/protoorigin.key.pub` 中的公钥。

1. 将 `src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json` 和 `src-tauri/Info.plist` 中的桌面版本号设为同一值。构建 macOS Universal 应用和 Windows x64 便携 ZIP 前，在两个构建环境中都把 `PROTOORIGIN_UPDATER_PUBKEY` 设为该公钥文件的内容。
2. 在 Mac 上将本版 DMG、Windows 安装程序和 Windows ZIP 放入同一个发布目录。用 `COPYFILE_DISABLE=1 tar -czf "ProtoOrigin-${version}-macOS-Universal.app.tar.gz" -C dist ProtoOrigin.app` 归档完整应用，并将归档放入该目录。`version` 使用不带 `v` 前缀的版本号。
3. 将 `TAURI_SIGNING_PRIVATE_KEY_PATH` 设为本机加密私钥的路径。使用 Tauri CLI 2.13.0 或更新版本，对 DMG、Windows 安装程序、macOS 更新归档和 Windows ZIP 分别执行 `cargo tauri signer sign --app-version "$version" "$package"`。签名密码保存在这台 Mac 的登录钥匙串中。
4. 安装 Python 3.11 或更新版本及 `minisign` 后，在仓库根目录执行 `python3 scripts/release.py manifest "v$version" --directory "$release_dir" --notes "$notes_file"`。脚本校验两个更新包的签名，在发布目录生成 `latest.json`。
5. 用 Safari 打开 GitHub Releases，选择指向已验证提交的版本标签，创建发布草稿。上传 DMG、Windows 安装程序、macOS 更新归档、Windows ZIP、各自的独立签名和 `latest.json`。如附带 Android 调试版 APK，须注明仅供测试。核对全部附件后，选中 **Latest** 并发布。

### 个人中继（Docker 部署）

#### 使用 Docker 镜像一键部署

官方多架构预构建镜像（支持 `linux/amd64` 与 `linux/arm64`）已发布至 Docker Hub：[`hidewnd/protoorigin-relay`](https://hub.docker.com/r/hidewnd/protoorigin-relay/tags)。若宿主机已有 HTTPS 反向代理转发至 `http://127.0.0.1:8080`，可直接一键启动并导出首绑凭据：

```sh
docker run -d --name protoorigin-relay --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v protoorigin-relay-data:/data \
  hidewnd/protoorigin-relay:0.3.2
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/health
docker cp protoorigin-relay:/data/relay.sqlite.bootstrap ./中继首绑凭据.txt
```

首台设备完成绑定后即可删除本地导出的凭据文件。若需要自带 Nginx HTTPS 反代（已在 `deploy/` 初始化密钥与 TLS 证书），也可通过环境变量直接使用预构建镜像免编译启动：

```sh
cd deploy
PROTOORIGIN_IMAGE=hidewnd/protoorigin-relay:0.3.2 docker compose up -d
```

#### 通过 Docker Compose 从源码构建部署

准备好密钥与 TLS 证书后，可在 `deploy/` 目录从源码构建并启动自带反代的中继服务：

```sh
cd deploy
docker compose up -d --build
```

四种中继数据库的部署、健康检查、备份及独立恢复流程见[中继运维说明](../deploy/README.md)。

## 项目结构

```text
proto-origin/
├── crates/protoorigin-core/  # 桌面与移动端共用的加密实现与 C 接口
├── ios/         # SwiftUI 原生客户端和 Xcode 测试
├── android/     # Kotlin / Jetpack Compose 原生客户端与 Gradle 构建
├── src-tauri/   # 桌面保险库、Tauri 2 应用、IPC 与 MCP 桥接程序
├── ui/          # 共用静态前端（HTML、CSS、JS、模板与图标）
├── relay/       # Python HTTPS 密文中继服务与存储后端
├── deploy/      # Docker Compose 部署编排（SQLite/PostgreSQL/MySQL/MongoDB）与 ops.py
├── scripts/     # 构建、图标生成、DMG 打包与 MCP 验证脚本
└── docs/        # 中文文档与界面截图
```

## 许可证与第三方素材

ProtoOrigin 的原创代码采用 [MIT 许可证](../LICENSE)。随附的第三方素材按各自的条款使用：

- **界面字体 EndfieldByButan**：来自 [lhclbt/Endfield_Font](https://github.com/lhclbt/Endfield_Font)，保留了作者发布的原始字体文件，采用署名、非商业性使用许可 [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)。
