# 协议源石 ProtoOrigin

协议源石是支持离线使用的 macOS 和 Windows x64 个人密钥管理器。本地程序包含 Tauri 2 界面、Rust 核心和 MCP 桥接。个人中继通过 HTTPS 同步密文。

## 安装与首次使用

**Windows x64**　解压 `dist/ProtoOrigin-0.3.2-Windows-x64.zip` 到你有写入权限的目录。两个 EXE 保持同级，双击 `protoorigin.exe` 启动。密钥库、设备设置、本机凭据和 WebView2 数据都在 EXE 同级的 `data\` 中。升级前先退出旧版，首次启动会把旧目录 `%LOCALAPPDATA%\com.protoorigin.desktop` 的应用数据复制到新目录，保留旧文件。移动安装位置时请一并移动两个 EXE 和 `data\`。跨机器恢复请使用加密备份与恢复密钥。此便携包未签名。缺少 WebView2 Runtime 时可从[微软官网下载](https://developer.microsoft.com/microsoft-edge/webview2/#download)。

**macOS**　打开 `dist/ProtoOrigin-0.3.2-macOS-Universal.dmg`，将 ProtoOrigin 拖入“应用程序”。也可以直接打开 `dist/ProtoOrigin.app`。个人库及设备设置存放在 `~/Library/Application Support/com.protoorigin.desktop/`。通用构建支持 Apple Silicon 和 Intel，最低系统版本为 macOS 12，采用本机 ad hoc 签名。

关闭主窗口后，应用会在后台继续运行。Windows 单击通知区域的 ProtoOrigin 图标可恢复窗口，右键可选择“退出”。macOS 点击顶部菜单栏的晶体图标可打开主窗口或退出，也可点击 Dock 图标恢复窗口。关窗时保留当前编辑，空闲锁定和系统锁屏仍会清除未保存的输入。

1. 选择“创建本地库”。在 Windows 上，可直接选择 **Windows Hello (PIN)**，点击“生成恢复密钥”，在系统弹窗中完成验证。先在 Windows 的“设置 → 账户 → 登录选项”配置 PIN。也可选择“主密码”。在恢复密钥右侧点击“导出凭证”保存 `.pokey` 文件，也可以自行抄录密钥。确认已妥善保存后完成建库。凭证内含明文恢复密钥，请离线保存，并与加密备份分开保管。
2. 打开“新建条目”，从分组模板栏选择类型。可以按名称、缩写或字段搜索，例如 SSH、CVV、Wi-Fi 或“恢复码”。右侧表单按模板展开，密值默认遮盖。
3. 在“备份与恢复”导出加密快照。换机时可选择“恢复密钥凭证文件”，依次打开 `.pokey` 和匹配的加密备份，也可手动输入恢复密钥。Windows 可在预览后用新设备的 Hello 验证，或设置新主密码。主密码库还可使用导出时的主密码恢复。恢复会创建独立副本，需要一份完整备份才能找回条目。
4. Hello 库每次启动和锁定后都需通过 Windows Hello。Windows 主密码库默认每次启动验证主密码。关闭「本机设置 → 每次启动验证主密码」后，正常退出再启动可自动解锁；手动锁库、空闲锁定或锁屏后，首页只显示「PIN 解锁」。需要备用主密码时，点「更多选项 → 使用主密码」。旧版已关闭该开关的库升级后直接生效。空闲 5 分钟后自动锁库。可在“本机设置”调整。复制的字段默认在 30 秒后清除，系统会保留其后复制的内容。

锁定后按当前库的方式解锁。需要切换时，点“更多选项”，按“本地库 1、2…”选择，再点“使用此库”。解锁后可在侧栏左下角查看状态或点“锁定”。本机有多个库时，点“切换库”可在侧栏内展开列表，选中另一个库后按提示验证。创建、恢复、加入和语言切换都可以从锁定页的“更多选项”进入。

## 回收站与操作日志

在回收站右键条目可选择“恢复条目”或“彻底移除”。顶部的“清空回收站”作用于当前库的整个回收站。默认保留 30 天，可在“本机设置”输入 1–3650 天，或输入 0 一直保留。旧版条目缺少移入时间，从升级后首次启用清理时开始计时。彻底移除会同步到其他设备，操作前导出的备份仍然保留当时的内容。使用同步的设备请一并升级到 0.3.0 或更高版本，以识别新的回收站记录。

“关于”显示项目简介、运行版本、平台，以及当前库在本机最近的 200 条操作。操作日志记录时间与动作，不记录条目名称或密钥值。

## 条目模板

0.2.0 提供 16 个入口。账号与验证包括账号密码、两步验证种子、恢复代码。开发与连接包括 API Token、应用授权、SSH / RSA 密钥、数据库、服务器、Wi-Fi 网络、TLS 证书。身份与财务包括身份证件、支付卡、银行账户。笔记与其他包括软件授权、安全笔记和自定义条目。

模板栏支持搜索与键盘选择。编辑时可单独显示某个密值；切换有输入的模板时，确认后保留名称、分类、备注等共同信息。新模板的每个字段都有独立标识，仍由用户逐项授予 MCP 读取权限。扩展模板沿用加密的自定义条目格式，0.1.0 可以读写；原有库可直接在新版打开。

[五款产品的类型调研与逐项来源](docs/敏感数据类型调研.md) · [深色密钥编辑器](docs/密钥编辑器.png) · [浅色证件编辑器](docs/证件编辑器.png)

## 连接已部署的开发中继

开发中继地址为 `https://192.168.3.61:8743`。使用中继的设备需要能访问该内网地址。首次访问时，在 macOS 本地网络提示中选择“允许”。此构建内置了该开发中继的 CA 公共证书。自部署其他中继时，使用系统信任的 HTTPS 证书。

首台设备在“设备与同步”选择“绑定空中继”，输入设备名，选择交付目录里的独立文件 `dist/中继首绑凭据.txt` 或填写首绑凭据。这份一次性文件只用于接管空中继，应由库的所有者保管。服务器的 SSH 登录信息与应用配对分别管理。

第二台设备选择“加入已有设备的库”。申请端展示自己的公钥指纹；批准端核对申请端屏幕上的指纹并批准。申请端再核对批准端屏幕上的指纹，设置本机主密码，领取密钥并下载记录。两台设备可以使用不同主密码。

离线编辑先保存到本地。设备恢复网络后自动尝试同步，也可手动重试。两端同时修改同一条目时，在“设备与同步”按整条或逐字段处理冲突。对于刚从备份恢复的当前库，领取时可勾选“用当前库核对中继差异”，保留本地内容和主密码。其他设备可以撤销指定设备后续的同步权限；已下载的副本以及第三方系统签发的凭据，仍由相应设备和颁发方管理。

## 从 AI 客户端按字段读取

在“账号密码”或其他条目中保存凭据后，打开“MCP 授权”，选择条目和允许读取的字段，检查有效期并确认签发。授权码仅在本次签发界面可复制。AI 宿主获得的字段是明文，可由宿主发送给所用的模型服务。

打开“MCP 授权 → 接入配置”，选择 Cursor、Claude Code、VS Code、Codex、OpenCode 2、Cherry Studio 或通用 JSON 标签。按标签下方的位置提示合并或导入配置，代码框右上角可复制完整片段。Codex 使用 TOML，其余使用 JSON。片段包含本机桥接程序的实际路径。按页面说明为客户端提供 `PROTOORIGIN_MCP_TOKEN`，VS Code 会在首次启动服务时提示输入授权码。桥接仅提供 `list_authorized_items` 和 `read_fields` 两个工具。授权在签发它的当前设备和库内生效。锁库会暂停读取，可在桌面撤销授权，或在“访问记录”查看和清除本机 MCP 调用历史。

## 从源码构建

两端共用静态前端。Windows 直接嵌入 `ui/`，其中的 35 个工具栏和条目图标由图像模型独立绘制。构建 macOS 版时，Swift 在 Cargo 的构建目录中复制前端，用本机 SF Symbols 替换这 35 个图标。以下命令均在项目根目录执行。

Windows 构建需要 Rust MSVC 工具链、Visual Studio C++ 桌面开发工具和 Windows SDK。用 PowerShell 构建两个 x64 可执行文件并生成便携包。

```powershell
rustup target add x86_64-pc-windows-msvc
.\scripts\build-windows.ps1
```

macOS 构建需要 Xcode 命令行工具、Rust 工具链和 Python 3。

```sh
./scripts/build-macos.sh
```

构建通用安装包时，先在构建机安装两个 macOS Rust 目标，再执行以下命令。

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
./scripts/build-macos.sh --universal
./scripts/package-dmg.sh
```

另附开发服务器正在运行的 Linux amd64 镜像，可以在其他 amd64 服务器离线载入。

```sh
docker load -i dist/ProtoOrigin-Relay-0.1.0-linux-amd64.tar.gz
```

镜像标签为 `protoorigin-relay:0.1.0`。准备好 Compose 的 TLS 和 secret 文件后，在 deploy 目录用 `PROTOORIGIN_IMAGE=protoorigin-relay:0.1.0 docker compose up -d --no-build` 启动。

四种中继数据库的部署、健康检查、备份及独立恢复流程见 [中继运维说明](deploy/README.md)。

## 许可证

ProtoOrigin 的原创代码采用 [MIT 许可证](LICENSE)。随附的第三方素材按各自的条款使用。

- 界面字体 EndfieldByButan 来自 lhclbt，保留了作者发布的原始字体文件。作者采用署名、非商业性使用许可。[字体来源](https://github.com/lhclbt/Endfield_Font) · [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)
- macOS 版使用 Apple SF Symbols。构建脚本从本机系统生成图标，仅嵌入 macOS 应用。Apple 对这些系统图标的授权限于为相应的 Apple 品牌产品开发应用。[Xcode 与 Apple SDK 协议，第 2.11 节](https://www.apple.com/legal/sla/docs/xcode.pdf)
