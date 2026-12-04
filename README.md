<p align="center"><img src="src-tauri/icons/icon.png" alt="ProtoOrigin" width="84" /></p>

<h1 align="center">ProtoOrigin</h1>

<p align="center"><strong>Offline-first personal secret manager for macOS and Windows x64 — built with Tauri 2, Rust, end-to-end encrypted relay sync, and field-level MCP access for AI clients.</strong></p>

<p align="center"><a href="#installation"><img src="https://img.shields.io/badge/version-v0.3.3-blue.svg" alt="Version" /></a> <a href="#installation"><img src="https://img.shields.io/badge/platform-macOS%2012%2B%20%7C%20Windows%20x64-lightgrey.svg" alt="Platform" /></a> <a href="#build-from-source"><img src="https://img.shields.io/badge/built%20with-Tauri%202%20%7C%20Rust-orange.svg" alt="Stack" /></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License" /></a></p>

<p align="center"><strong>English</strong> | <a href="docs/README.zh-CN.md">简体中文</a></p>

<p align="center"><a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> · <a href="#installation">Installation</a> · <a href="#getting-started">Getting Started</a> · <a href="#multi-device-sync-personal-relay">Relay Sync</a> · <a href="#mcp-integration-ai-clients">MCP Integration</a> · <a href="#build-from-source">Build from Source</a> · <a href="#license--third-party-assets">License</a></p>

---

## Features

- **Offline-First Local Vault**: Stores encrypted vaults locally with a Tauri 2 UI and Rust core, supporting both master password and Windows Hello (PIN) authentication alongside `.pokey` recovery key files.
- **16 Built-in Secret Templates**: Covers accounts, 2FA seeds, recovery codes, API tokens, SSH/RSA keys, databases, servers, Wi-Fi, TLS certificates, identity documents, payment cards, bank accounts, software licenses, secure notes, and custom entries.
- **End-to-End Encrypted Relay Sync**: Synchronizes ciphertext over HTTPS via a personal relay with mutual public-key fingerprint verification, offline edit queuing, item/field-level conflict resolution, and per-device revocation.
- **Field-Level MCP Bridge**: Grants time-limited, read-only access to specific item fields for AI clients (Cursor, Claude Code, VS Code, Codex, OpenCode 2, Cherry Studio, or generic JSON) via a local MCP bridge (`list_authorized_items`, `read_fields`).
- **Multi-Vault, Trash & Audit Trail**: Supports multiple local vaults, configurable Trash retention (with synced permanent deletions), auto-lock, clipboard auto-clear, and a 200-entry local operation log without recording secret values.

## Screenshots

| Dark Theme — Key Editor | Light Theme — Identity Editor |
| :---: | :---: |
| ![Dark Theme — Key Editor](docs/%E5%AF%86%E9%92%A5%E7%BC%96%E8%BE%91%E5%99%A8.png) | ![Light Theme — Identity Editor](docs/%E8%AF%81%E4%BB%B6%E7%BC%96%E8%BE%91%E5%99%A8.png) |

## Installation

### macOS (Universal)

- Open `dist/ProtoOrigin-0.3.3-macOS-Universal.dmg` and drag **ProtoOrigin** into **Applications**, or launch `dist/ProtoOrigin.app` directly.
- Universal binary supporting Apple Silicon and Intel (`macOS 12+`), ad-hoc signed locally.
- Local vaults and device settings are stored in `~/Library/Application Support/com.protoorigin.desktop/`.

### Windows x64 (Portable)

- Extract `dist/ProtoOrigin-0.3.3-Windows-x64.zip` into a directory where you have write permissions.
- Keep both `.exe` files in the same directory and double-click `protoorigin.exe` to launch.
- Vaults, device settings, local credentials, and WebView2 data are stored in a `data\` folder next to the executables.
- **Upgrading**: Exit the previous version first. On first launch, the portable build copies existing app data from `%LOCALAPPDATA%\com.protoorigin.desktop` into `data\` while keeping the old files intact.
- **Relocating**: Move both `.exe` files together with `data\`. To migrate across machines, use an encrypted backup and recovery key.
- This portable build is unsigned. If **WebView2 Runtime** is missing, download it from [Microsoft Edge WebView2](https://developer.microsoft.com/microsoft-edge/webview2/#download).

### App updates

ProtoOrigin checks GitHub Releases at startup and while running in the tray. Open **About** to check manually. When an update is available, choose **Update and restart** to download the complete signed package and install it. Windows updates replace both executables in their existing directory and keep the `data\` folder. Disconnect MCP clients if they are still using the bridge executable. macOS updates replace the application bundle.

Version `0.3.2` needs one manual upgrade to a build that includes the updater. Locally built apps need `PROTOORIGIN_UPDATER_PUBKEY` set at build time to check and install signed releases.

### Background & Tray Behavior

Closing the main window keeps ProtoOrigin running in the background:

- **Windows**: Click the ProtoOrigin icon in the notification area to restore the window, or right-click and choose **Quit**.
- **macOS**: Click the crystal icon in the top menu bar to open the window or quit, or click the Dock icon to restore the window.
- Unsaved edits are preserved when closing the window, whereas idle auto-lock and system screen lock clear unsaved input.

## Getting Started

### First-Time Setup & Daily Usage

1. **Create a Local Vault**: Choose **Create Local Vault**.
   - On Windows, you can pick **Windows Hello (PIN)** (configure a PIN first under *Windows Settings → Accounts → Sign-in options*), click **Generate Recovery Key**, and verify in the system prompt, or choose **Master Password**.
   - Click **Export Credential** next to the recovery key to save a `.pokey` file, or transcribe the key manually. Store the `.pokey` file offline and separately from encrypted backups, as it contains the plaintext recovery key.
2. **Add Items**: Open **New Item** and pick a template from the grouped sidebar. Search by name, abbreviation, or field (e.g., `SSH`, `CVV`, `Wi-Fi`, or `Recovery Code`). Secret values are masked by default.
3. **Backup & Cross-Device Restore**: Export an encrypted snapshot under **Backup & Restore**. When moving to a new machine, choose **Recovery Key Credential File** to open `.pokey` and the matching encrypted backup (or enter the recovery key manually). On Windows, you can verify with the new device's Windows Hello or set a new master password after previewing; master-password vaults can also restore with the password used at export time. Restoring creates an independent copy and requires a complete backup.
4. **Unlocking, Auto-Lock & Multi-Vault Switching**:
   - Hello vaults require Windows Hello on every launch and after locking. Windows master-password vaults prompt for the master password on launch by default; disabling **Local Settings → Require Master Password on Launch** enables automatic unlock after a clean exit, while manual lock, idle lock, or screen lock shows **PIN Unlock** (with **More Options → Use Master Password** as fallback).
   - Idle lock triggers after **5 minutes** by default (configurable in **Local Settings**). Copied fields are cleared after **30 seconds** by default unless another item was copied afterward.
   - When locked, use **More Options** to switch among `Local Vault 1, 2…`, create/restore/join a vault, or switch languages. Once unlocked, use the bottom-left sidebar status to lock or click **Switch Vault** to pick another vault.

### Item Templates (16 Types)

ProtoOrigin provides 16 structured templates across four groups:

| Category | Templates |
| :--- | :--- |
| **Accounts & Auth** | Account & Password, Two-Factor Seed (2FA), Recovery Codes |
| **Dev & Connections** | API Token, App Authorization, SSH / RSA Key, Database, Server, Wi-Fi Network, TLS Certificate |
| **Identity & Finance** | Identity Document, Payment Card, Bank Account |
| **Notes & Other** | Software License, Secure Note, Custom Item |

- The template bar supports instant search and keyboard navigation. Individual secret fields can be revealed during editing.
- Switching templates on an item with existing input preserves common fields (name, category, notes, etc.) after confirmation.
- Every field has an independent identifier for granular MCP read authorization.

### Trash & Operation Log

- **Trash**: Right-click an item in Trash to **Restore Item** or **Permanently Remove**, or use **Empty Trash** at the top for the current vault. Default retention is **30 days** (set `1–3650` days or `0` to keep indefinitely in **Local Settings**). Permanent deletions sync across devices; previously exported backups remain unaffected.
- **Operation Log**: Open **About** to view project info, running version, platform, and the most recent **200** local operations for the current vault. Logs record timestamps and actions only—never item names or secret values.

## Multi-Device Sync (Personal Relay)

ProtoOrigin syncs encrypted records over HTTPS via a personal relay server.

- **Relay Endpoint**: Deploy a personal HTTPS relay with a system-trusted TLS certificate (when connecting to a LAN relay on macOS, allow Local Network access if prompted).
- **Bind First Device**: Under **Devices & Sync**, select **Bind Empty Relay**, enter a device name, and provide the one-time bootstrap credential generated during relay initialization (`runtime/secrets/bootstrap`). Keep this credential with the vault owner and manage server SSH access separately from app pairing.
- **Pair Additional Devices**: On the second device, select **Join Existing Vault**. Compare public-key fingerprints mutually on both screens, approve on the existing device, set a local master password on the joining device (devices may use different master passwords), and download the vault key and records.
- **Offline Edits, Conflicts & Revocation**: Offline edits are saved locally and automatically retried when connectivity returns (or manually retried). Concurrent edits to the same item can be resolved per item or per field under **Devices & Sync**. When joining after restoring a backup, check **"Reconcile relay differences with current vault"** to retain local content and master password. Authorized devices can revoke future sync permissions for specific devices; already-downloaded copies and third-party issued credentials remain governed by the corresponding device or issuer.
- For self-hosting, database backends, backups, and recovery, see the [Relay Deployment & Operations Guide](deploy/README.md).

## MCP Integration (AI Clients)

Grant AI tools controlled, read-only access to selected secret fields without exposing your full vault.

1. **Issue an Authorization**: Save your credentials in an item, open **MCP Authorization**, select the item and specific allowed fields, verify the expiration time, and confirm issuance. The token is shown **only once** at issuance time. *(Note: authorized fields are passed to the AI host in plaintext and may be sent to its configured model service.)*
2. **Configure Your Client**: Open **MCP Authorization → Integration Config** and select a tab: **Cursor**, **Claude Code**, **VS Code**, **Codex**, **OpenCode 2**, **Cherry Studio**, or **Generic JSON**.
   - Follow the config-path hint under each tab and copy the generated snippet (TOML for Codex, JSON for all others), which includes the local bridge binary path.
   - Provide `PROTOORIGIN_MCP_TOKEN` as instructed (VS Code prompts for the token on first server start).
3. **Scope & Auditing**:
   - The bridge exposes only two tools: `list_authorized_items` and `read_fields`.
   - Grants apply only to the current device and vault where they were issued. Locking the vault pauses reads. You can revoke grants anytime from the desktop app or inspect/clear local call history under **Access History**.

## Build from Source

Both desktop platforms directly share the static frontend and unified icon set in `ui/`. Run all commands below from the repository root.

### Windows x64

Requires the Rust MSVC toolchain, Visual Studio C++ Desktop Development tools, and the Windows SDK:

```powershell
rustup target add x86_64-pc-windows-msvc
.\scripts\build-windows.ps1
```

### macOS

Requires Xcode Command Line Tools, the Rust toolchain, and Python 3:

```sh
./scripts/build-macos.sh
```

To build a universal `.app` and `.dmg` installer:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
./scripts/build-macos.sh --universal
./scripts/package-dmg.sh
```

### Publishing desktop updates

Keep the release signing key on the signing Mac. Apps installed from v0.3.3 onward trust the public key in `~/.tauri/protoorigin.key.pub`.

1. Match the release version in `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, and `src-tauri/Info.plist`. Before building the macOS Universal app and the Windows x64 portable ZIP, set `PROTOORIGIN_UPDATER_PUBKEY` in both build environments to the contents of the public key file.
2. On the Mac, collect the DMG and Windows ZIP for that version in one release directory. Archive the complete app with `COPYFILE_DISABLE=1 tar -czf "ProtoOrigin-${version}-macOS-Universal.app.tar.gz" -C dist ProtoOrigin.app`, using the version without the `v` prefix. Place the archive in the same directory.
3. Set `TAURI_SIGNING_PRIVATE_KEY_PATH` to the local path of the encrypted signing key. Use Tauri CLI 2.13.0 or later to run `cargo tauri signer sign --app-version "$version" "$package"` for the macOS update archive and the Windows ZIP. Use the signing password stored in the Mac login keychain.
4. With Python 3.11 or later and `minisign` installed, run `python3 scripts/release.py manifest "v$version" --directory "$release_dir" --notes "$notes_file"` from the repository root. The script verifies both signed packages and writes `latest.json`.
5. Open GitHub Releases in Safari and draft a release for the version tag at the tested commit. Upload the DMG, macOS update archive, Windows ZIP, both `.sig` files, and `latest.json`. Publish it as **Latest** after all six uploads finish.

### Relay Server (Docker)

#### One-Click Deployment (Prebuilt Docker Image)

Multi-arch prebuilt images (`linux/amd64` and `linux/arm64`) are published on Docker Hub at [`hidewnd/protoorigin-relay`](https://hub.docker.com/r/hidewnd/protoorigin-relay/tags). If your host already runs an HTTPS reverse proxy forwarding to `http://127.0.0.1:8080`, deploy with a single command:

```sh
docker run -d --name protoorigin-relay --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v protoorigin-relay-data:/data \
  hidewnd/protoorigin-relay:0.3.2
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/health
docker cp protoorigin-relay:/data/relay.sqlite.bootstrap ./relay-bootstrap.txt
```

Use the exported one-time bootstrap token to bind your first device, and remove the local copy once bound. You can also use the prebuilt image with Compose (skipping local builds) after initializing secrets and TLS certificates in `deploy/`:

```sh
cd deploy
PROTOORIGIN_IMAGE=hidewnd/protoorigin-relay:0.3.2 docker compose up -d
```

#### Build & Run via Docker Compose

To build from source and run the bundled Nginx + TLS stack from `deploy/`:

```sh
cd deploy
docker compose up -d --build
```

See [deploy/README.md](deploy/README.md) for deployment across SQLite, PostgreSQL, MySQL, and MongoDB, plus health checks, backup, and recovery procedures.

## Project Structure

```text
proto-origin/
├── src-tauri/   # Rust core, Tauri 2 desktop app, IPC & MCP bridge binary
├── ui/          # Shared static frontend (HTML, CSS, JS, templates, icons)
├── relay/       # Python HTTPS ciphertext sync relay & storage backends
├── deploy/      # Docker Compose setups (SQLite/PostgreSQL/MySQL/MongoDB) & ops.py
├── scripts/     # Build, icon generation, DMG packaging & MCP verification scripts
└── docs/        # Chinese documentation & screenshots
```

## License & Third-Party Assets

ProtoOrigin's original source code is licensed under the [MIT License](LICENSE). Bundled third-party assets are subject to their respective terms:

- **EndfieldByButan UI Font**: Original font files by [lhclbt/Endfield_Font](https://github.com/lhclbt/Endfield_Font), licensed under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/).
