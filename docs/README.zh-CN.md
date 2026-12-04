<p align="center"><img src="../src-tauri/icons/icon.png" alt="ProtoOrigin" width="84" /></p>

<h1 align="center">协议源石 ProtoOrigin</h1>

<p align="center"><strong>支持离线使用的 macOS 与 Windows x64 个人密钥管理器 —— 基于 Tauri 2 与 Rust 构建，提供个人中继端到端密文同步与面向 AI 客户端的字段级 MCP 桥接。</strong></p>

<p align="center"><a href="#安装与部署"><img src="https://img.shields.io/badge/version-v0.3.3-blue.svg" alt="版本" /></a> <a href="#安装与部署"><img src="https://img.shields.io/badge/platform-macOS%2012%2B%20%7C%20Windows%20x64-lightgrey.svg" alt="平台" /></a> <a href="#从源码构建"><img src="https://img.shields.io/badge/built%20with-Tauri%202%20%7C%20Rust-orange.svg" alt="技术栈" /></a> <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="许可证" /></a></p>

<p align="center"><a href="../README.md">English</a> | <strong>简体中文</strong></p>

<p align="center"><a href="#核心特性">核心特性</a> · <a href="#界面预览">界面预览</a> · <a href="#安装与部署">安装与部署</a> · <a href="#快速上手">快速上手</a> · <a href="#连接个人中继与多设备同步">多设备同步</a> · <a href="#从-ai-客户端按字段读取mcp">MCP 接入</a> · <a href="#从源码构建">从源码构建</a> · <a href="#许可证与第三方素材">许可证</a></p>

---

## 核心特性

- **离线优先本地库**：基于 Tauri 2 界面与 Rust 核心在本地加密存储密钥库，支持主密码与 Windows Hello (PIN) 解锁，并可导出 `.pokey` 恢复密钥凭证。
- **16 种内置条目模板**：覆盖账号密码、两步验证种子、恢复代码、API Token、应用授权、SSH/RSA 密钥、数据库、服务器、Wi-Fi、TLS 证书、身份证件、支付卡、银行账户、软件授权、安全笔记与自定义条目。
- **端到端密文中继同步**：通过个人中继经 HTTPS 同步密文，支持双向公钥指纹核验、离线编辑排队、整条/逐字段冲突处理及设备同步权限撤销。
- **字段级 MCP 桥接**：面向 AI 客户端（Cursor、Claude Code、VS Code、Codex、OpenCode 2、Cherry Studio 及通用 JSON）按条目和字段签发有时效的只读授权，仅暴露 `list_authorized_items` 与 `read_fields`。
- **多库切换、回收站与操作日志**：支持多本地库管理、可配置保留期的回收站（彻底移除跨设备同步）、空闲自动锁库、剪贴板自动清除以及不记录密文的最近 200 条本机操作日志。

## 界面预览

| 深色主题 — 密钥编辑器 | 浅色主题 — 证件编辑器 |
| :---: | :---: |
| ![深色密钥编辑器](%E5%AF%86%E9%92%A5%E7%BC%96%E8%BE%91%E5%99%A8.png) | ![浅色证件编辑器](%E8%AF%81%E4%BB%B6%E7%BC%96%E8%BE%91%E5%99%A8.png) |

## 安装与部署

### macOS（通用构建）

- 打开 `dist/ProtoOrigin-0.3.3-macOS-Universal.dmg`，将 **ProtoOrigin** 拖入“应用程序”，也可以直接打开 `dist/ProtoOrigin.app`。
- 通用构建支持 Apple Silicon 和 Intel，最低系统版本为 `macOS 12`，采用本机 ad hoc 签名。
- 个人库及设备设置存放在 `~/Library/Application Support/com.protoorigin.desktop/`。

### Windows x64（便携版）

- 解压 `dist/ProtoOrigin-0.3.3-Windows-x64.zip` 到你有写入权限的目录。
- 两个 EXE 保持同级，双击 `protoorigin.exe` 启动。密钥库、设备设置、本机凭据和 WebView2 数据都在 EXE 同级的 `data\` 中。
- **升级**：升级前先退出旧版，首次启动会把旧目录 `%LOCALAPPDATA%\com.protoorigin.desktop` 的应用数据复制到新目录，同时保留旧文件。
- **迁移**：移动安装位置时请一并移动两个 EXE 和 `data\`；跨机器恢复请使用加密备份与恢复密钥。
- 此便携包未签名。缺少 WebView2 Runtime 时可从[微软官网下载](https://developer.microsoft.com/microsoft-edge/webview2/#download)。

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
2. **新建条目**：打开“新建条目”，从分组模板栏选择类型，支持按名称、缩写或字段搜索（例如 `SSH`、`CVV`、`Wi-Fi` 或“恢复码”）。右侧表单按模板展开，密值默认遮盖。
3. **加密备份与换机恢复**：在“备份与恢复”导出加密快照。换机时可选择“恢复密钥凭证文件”，依次打开 `.pokey` 和匹配的加密备份，也可手动输入恢复密钥。Windows 可在预览后用新设备的 Hello 验证，或设置新主密码；主密码库还可使用导出时的主密码恢复。恢复会创建独立副本，需要一份完整备份才能找回条目。
4. **解锁、自动锁库与多库切换**：
   - Hello 库每次启动和锁定后都需通过 Windows Hello。Windows 主密码库默认每次启动验证主密码；关闭“本机设置 → 每次启动验证主密码”后，正常退出再启动可自动解锁，而手动锁库、空闲锁定或锁屏后首页只显示“PIN 解锁”（需要备用主密码时点“更多选项 → 使用主密码”）。
   - 空闲 5 分钟后自动锁库（可在“本机设置”调整）；复制的字段默认在 30 秒后清除，系统会保留其后复制的内容。
   - 锁定后按当前库的方式解锁。需要切换时点“更多选项”，按“本地库 1、2…”选择后再点“使用此库”；创建、恢复、加入和语言切换都可从锁定页的“更多选项”进入。解锁后可在侧栏左下角查看状态或点“锁定”，本机有多个库时点“切换库”即可在侧栏内切换并按提示验证。

### 条目模板（16 种类型）

内置 16 种结构化模板，按四个分组组织：

| 分组 | 包含模板 |
| :--- | :--- |
| **账号与验证** | 账号密码、两步验证种子、恢复代码 |
| **开发与连接** | API Token、应用授权、SSH / RSA 密钥、数据库、服务器、Wi-Fi 网络、TLS 证书 |
| **身份与财务** | 身份证件、支付卡、银行账户 |
| **笔记与其他** | 软件授权、安全笔记、自定义条目 |

- 模板栏支持搜索与键盘选择，编辑时可单独显示某个密值。
- 切换已有输入的模板时，确认后保留名称、分类、备注等共同信息。
- 每个字段均有独立标识，支持按字段逐项授予 MCP 读取权限。

### 回收站与操作日志

- **回收站**：在回收站右键条目可选择“恢复条目”或“彻底移除”，顶部的“清空回收站”作用于当前库的整个回收站。默认保留 30 天，可在“本机设置”输入 `1–3650` 天，或输入 `0` 一直保留。彻底移除会同步到其他设备，操作前导出的备份仍然保留当时的内容。
- **操作日志**：“关于”显示项目简介、运行版本、平台，以及当前库在本机最近的 200 条操作。操作日志记录时间与动作，不记录条目名称或密钥值。

## 连接个人中继与多设备同步

- **中继地址**：自部署个人 HTTPS 中继时，请使用系统信任的 TLS 证书（在 macOS 访问局域网中继时，请在系统提示本地网络权限时选择“允许”）。
- **绑定首台设备**：在“设备与同步”选择“绑定空中继”，输入设备名，并填写中继初始化时生成的一次性首绑凭据（`runtime/secrets/bootstrap`）。这份凭据只用于接管空中继，应由库的所有者保管；服务器的 SSH 登录信息与应用配对分别管理。
- **加入已有设备的库**：第二台设备选择“加入已有设备的库”。申请端展示自己的公钥指纹，批准端核对后批准；申请端再核对批准端屏幕上的指纹，设置本机主密码，领取密钥并下载记录。两台设备可以使用不同主密码。
- **离线编辑、冲突处理与权限撤销**：离线编辑先保存到本地，恢复网络后自动尝试同步，也可手动重试。两端同时修改同一条目时，可在“设备与同步”按整条或逐字段处理冲突。对于刚从备份恢复的当前库，领取时可勾选“用当前库核对中继差异”，保留本地内容和主密码。其他设备可以撤销指定设备后续的同步权限；已下载的副本以及第三方系统签发的凭据，仍由相应设备和颁发方管理。
- 自部署、四种数据库后端、备份与恢复流程详见[中继运维说明](../deploy/README.md)。

## 从 AI 客户端按字段读取（MCP）

1. **签发字段授权**：在“账号密码”或其他条目中保存凭据后，打开“MCP 授权”，选择条目和允许读取的字段，检查有效期并确认签发。授权码仅在本次签发界面可复制。*(注意：AI 宿主获得的字段是明文，可由宿主发送给所用的模型服务。)*
2. **配置 AI 客户端**：打开“MCP 授权 → 接入配置”，选择 **Cursor**、**Claude Code**、**VS Code**、**Codex**、**OpenCode 2**、**Cherry Studio** 或**通用 JSON** 标签。按标签下方的位置提示合并或导入配置，代码框右上角可复制完整片段（Codex 使用 TOML，其余使用 JSON），片段包含本机桥接程序的实际路径。按页面说明为客户端提供 `PROTOORIGIN_MCP_TOKEN`（VS Code 会在首次启动服务时提示输入授权码）。
3. **工具范围与审计**：桥接仅提供 `list_authorized_items` 和 `read_fields` 两个工具。授权在签发它的当前设备和库内生效，锁库会暂停读取，可在桌面撤销授权，或在“访问记录”查看和清除本机 MCP 调用历史。

## 从源码构建

两端直接共用 `ui/` 下的静态前端与统一离线图标。以下命令均在项目根目录执行。

### Windows x64

需要 Rust MSVC 工具链、Visual Studio C++ 桌面开发工具和 Windows SDK：

```powershell
rustup target add x86_64-pc-windows-msvc
.\scripts\build-windows.ps1
```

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

### 发布桌面更新

正式私钥保存在签名用的 Mac 上。从 v0.3.3 开始，已安装的客户端信任 `~/.tauri/protoorigin.key.pub` 中的公钥。

1. 将 `src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json` 和 `src-tauri/Info.plist` 中的桌面版本号设为同一值。构建 macOS Universal 应用和 Windows x64 便携 ZIP 前，在两个构建环境中都把 `PROTOORIGIN_UPDATER_PUBKEY` 设为该公钥文件的内容。
2. 在 Mac 上将本版 DMG 和 Windows ZIP 放入同一个发布目录。用 `COPYFILE_DISABLE=1 tar -czf "ProtoOrigin-${version}-macOS-Universal.app.tar.gz" -C dist ProtoOrigin.app` 归档完整应用，并将归档放入该目录。`version` 使用不带 `v` 前缀的版本号。
3. 将 `TAURI_SIGNING_PRIVATE_KEY_PATH` 设为本机加密私钥的路径。使用 Tauri CLI 2.13.0 或更新版本，对 macOS 更新归档和 Windows ZIP 分别执行 `cargo tauri signer sign --app-version "$version" "$package"`。签名密码保存在这台 Mac 的登录钥匙串中。
4. 安装 Python 3.11 或更新版本及 `minisign` 后，在仓库根目录执行 `python3 scripts/release.py manifest "v$version" --directory "$release_dir" --notes "$notes_file"`。脚本校验两个更新包的签名，在发布目录生成 `latest.json`。
5. 用 Safari 打开 GitHub Releases，选择指向已验证提交的版本标签，创建发布草稿。上传 DMG、macOS 更新归档、Windows ZIP、两份 `.sig` 签名和 `latest.json`。六个附件全部上传完成后，选中 **Latest** 并发布。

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
├── src-tauri/   # Rust 核心、Tauri 2 桌面端、IPC 与 MCP 桥接程序
├── ui/          # 共用静态前端（HTML、CSS、JS、模板与图标）
├── relay/       # Python HTTPS 密文中继服务与存储后端
├── deploy/      # Docker Compose 部署编排（SQLite/PostgreSQL/MySQL/MongoDB）与 ops.py
├── scripts/     # 构建、图标生成、DMG 打包与 MCP 验证脚本
└── docs/        # 中文文档与界面截图
```

## 许可证与第三方素材

ProtoOrigin 的原创代码采用 [MIT 许可证](../LICENSE)。随附的第三方素材按各自的条款使用：

- **界面字体 EndfieldByButan**：来自 [lhclbt/Endfield_Font](https://github.com/lhclbt/Endfield_Font)，保留了作者发布的原始字体文件，采用署名、非商业性使用许可 [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)。
