<p align="center"><img src="src-tauri/icons/icon.png" alt="ProtoOrigin" width="84" /></p>

<h1 align="center">ProtoOrigin</h1>

<p align="center"><strong>Offline-first personal secret manager for macOS, Windows, iOS, and Android — with end-to-end encrypted relay sync and secure MCP access for AI clients.</strong></p>

<p align="center"><a href="#installation"><img src="https://img.shields.io/badge/version-v0.3.7-blue.svg" alt="Version" /></a> <a href="#installation"><img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20iOS%20%7C%20Android-lightgrey.svg" alt="Platform" /></a> <a href="#build-from-source"><img src="https://img.shields.io/badge/built%20with-Tauri%202%20%7C%20Rust-orange.svg" alt="Stack" /></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License" /></a></p>

<p align="center"><strong>English</strong> | <a href="docs/README.zh-CN.md">简体中文</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="SECURITY.md">Report a vulnerability</a></p>

<p align="center"><a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> · <a href="#installation">Installation</a> · <a href="#getting-started">Getting Started</a> · <a href="#multi-device-sync-personal-relay">Relay Sync</a> · <a href="#mcp-integration-ai-clients">MCP Integration</a> · <a href="#build-from-source">Build from Source</a> · <a href="#project-structure">Project Structure</a> · <a href="#license--third-party-assets">License</a></p>

---

## Features

### Offline-First Local Vault

- **Encrypted local storage**: Manage multiple independent local vaults and switch between them quickly.
- **Flexible unlocking**: Unlock with a master password, Windows Hello (PIN), Face ID, or device biometrics.
- **Backup & cross-device recovery**: Export encrypted backups and recovery key files (`.pokey`) to restore vaults independently on a new device.
- **Everyday security**: Automatic idle and screen-lock protection, clipboard auto-clear, tray/menu bar background mode, and built-in release update checks.

### 16 Built-in Secret Templates & Organization

| Category | Templates |
| :--- | :--- |
| **Accounts & Auth** | Account & Password, Two-Factor Seed (2FA), Recovery Codes |
| **Dev & Connections** | API Token, App Authorization, SSH / RSA Key, Database, Server, Wi-Fi Network, TLS Certificate |
| **Identity & Finance** | Identity Document, Payment Card, Bank Account |
| **Notes & Other** | Software License, Secure Note, Custom Item |

- **Fast discovery & organization**: Instant search, custom categories, masked secret fields with on-demand reveal, and safe template switching that preserves common fields. Each field has an independent identifier for granular MCP read authorization.
- **Trash & local audit log**: Configurable Trash retention with synced permanent deletions, plus a recent 200-entry local operation log that never stores item names or secret values.

### End-to-End Encrypted Multi-Device Sync & Continuity

- **Cross-platform sync**: Synchronize encrypted data across macOS, Windows, iOS, and Android through a self-hosted personal HTTPS relay.
- **Verified pairing**: Pair devices via QR code or pairing code with mutual full public-key fingerprint verification. Each device keeps its own local unlock password.
- **Resilient conflict handling**: Offline edits retry automatically once reconnected, with item-level and field-level conflict resolution as well as per-device sync revocation.
- **Mobile-desktop continuity**: Send selected fields from a paired phone to the desktop and approve pairing or authorization requests with biometric verification. See the [Relay Deployment & Operations Guide](deploy/README.md) for self-hosting options.

### AI Client Integration (MCP)

- **Easy client setup**: Ready-to-use setup guidance and configuration snippets for mainstream AI clients.
- **Trusted clients**: In MCP access, select a signed application or executable, or choose the program detected after an MCP call. Verify the path and signer before adding it. Custom trust is tied to the executable path and signature on this device and vault. Removing a client or disabling a built-in rule ends its pending requests and timed access. Manual codes remain valid.
- **Manual auth codes**: Issue temporary auth codes scoped by item type, field, and category, with one-click pause, resume, and revoke.
- **On-demand approval**: Disabled by default. When enabled, approve AI access requests in real time on the desktop or a linked phone, with type/category/item exclusions, hidden metadata fields, duration and scope limits, and live management of active approvals and cooldowns.
- **Task approvals** let you review and approve data access and routine actions for one item in a single dialog. Security-sensitive commands and unresolved execution still require individual approval.
- **Secure forwarding mode**: Execute authorized SSH commands and HTTP(S) requests inside the desktop app with redacted results so passwords, private keys, and tokens stay isolated from AI clients.
- **Visibility & instant stop**: Inspect local access logs and immediately pause all AI access whenever the vault locks.

## Screenshots

| Dark Theme — Key Editor | Light Theme — Identity Editor |
| :---: | :---: |
| ![Dark Theme — Key Editor](docs/%E5%AF%86%E9%92%A5%E7%BC%96%E8%BE%91%E5%99%A8.png) | ![Light Theme — Identity Editor](docs/%E8%AF%81%E4%BB%B6%E7%BC%96%E8%BE%91%E5%99%A8.png) |

## Installation

### macOS 12+

- **Apple Silicon** — Choose `ProtoOrigin-0.3.7-macOS-arm64.dmg` for Macs with an M-series chip.
- **Universal** — Choose `ProtoOrigin-0.3.7-macOS-Universal.dmg` for Intel Macs or for use on both architectures.
- Open the DMG and drag **ProtoOrigin** into **Applications**. Both builds are ad hoc signed and have not been notarized by Apple.
- Local vaults and device settings are stored in `~/Library/Application Support/com.protoorigin.desktop/`.

### Windows x64

- **Installer** — Run `ProtoOrigin-0.3.7-Windows-x64-Setup.exe` to install for the current user.
- **Portable** — Extract `ProtoOrigin-0.3.7-Windows-x64.zip` into a writable directory. Keep both executables together and run `protoorigin.exe`.
- Vaults, device settings, local credentials, and WebView2 data are stored in a `data\` folder next to the executables.
- **Upgrading** — For an existing portable copy, use the in-app updater or quit the app and replace both executables in the same folder. A new installation in a different folder will not pick up that copy's `data\`. First launch can migrate legacy data from `%LOCALAPPDATA%\com.protoorigin.desktop` and preserves the original files.
- **Relocating**: Move both `.exe` files together with `data\`. To migrate across machines, use an encrypted backup and recovery key.
- The Windows binaries have no Authenticode signature. If **WebView2 Runtime** is missing, download it from [Microsoft Edge WebView2](https://developer.microsoft.com/microsoft-edge/webview2/#download).

### Android 10+

`ProtoOrigin-0.3.7-Android-Debug.apk` is **for testing only**. It uses the same debug certificate as v0.3.6. Use a separate test vault and keep real credentials out of it.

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
2. **Add Items**: Open **New Item** and pick a template from the grouped sidebar. Search by name, abbreviation, or field (e.g., `SSH`, `CVV`, `Wi-Fi`, or `Recovery Code`). Secret values are masked by default; the template bar supports instant search and keyboard navigation, and switching templates on an item with existing input preserves common fields (name, category, notes, etc.) after confirmation.
3. **Backup & Cross-Device Restore**: Export an encrypted snapshot under **Backup & Restore**. When moving to a new machine, choose **Recovery Key Credential File** to open `.pokey` and the matching encrypted backup (or enter the recovery key manually). On Windows, you can verify with the new device's Windows Hello or set a new master password after previewing; master-password vaults can also restore with the password used at export time. Restoring creates an independent copy and requires a complete backup.
4. **Unlocking, Auto-Lock & Multi-Vault Switching**:
   - Hello vaults require Windows Hello on every launch and after locking. Windows master-password vaults prompt for the master password on launch by default; disabling **Local Settings → Require Master Password on Launch** enables automatic unlock after a clean exit, while manual lock, idle lock, or screen lock shows **PIN Unlock** (with **More Options → Use Master Password** as fallback).
   - Idle lock triggers after **5 minutes** by default (configurable in **Local Settings**). Copied fields are cleared after **30 seconds** by default unless another item was copied afterward.
   - When locked, use **More Options** to switch among `Local Vault 1, 2…`, create/restore/join a vault, or switch languages. Once unlocked, use the bottom-left sidebar status to lock or click **Switch Vault** to pick another vault.

### Import local credentials

Choose **Import → Import local credentials** to add up to 16 non-empty UTF-8 text files (up to 256 KiB each). Adjust names, types, categories, or purpose notes, create new categories inline, click **Review changes**, select the files to keep, and confirm. Originals are never modified or deleted.

- Links and control characters (other than tabs and line breaks) are rejected. **SSH public key** accepts a single-line OpenSSH Ed25519, RSA, or ECDSA key, strips the comment, and stores it in the non-secret public key field.
- **TLS certificate** accepts only PEM-encoded X.509 certificates or chains. The certificate field is visible. Files containing private keys, comments, or other data cannot be imported as certificates. Import does not verify expiry or trust, or install system trust. Binary DER, P12 and PFX files are unsupported.
- Use up to 1,000 characters across multiple lines to document the device, purpose, and reason for keeping the original. You can let trusted local clients edit or clear each non-sensitive note individually. This is unchecked by default.
- On Windows, local fixed drives and explicit WSL paths (`\\wsl$\<distro>\...` or `\\wsl.localhost\<distro>\...`) on the distribution's Linux root filesystem are supported (requires Python 3). Use Windows drive paths for files under `/mnt/c`.
- Content matches are unchecked by default (check to save a separate copy). Rename items that clash with same-type titles or SSH key references. Items matching active or paused grants must be recategorized, unchecked, or resolved by revoking those grants first.

### Trash & Operation Log

- **Trash**: Right-click an item in Trash to **Restore Item** or **Permanently Remove**, or use **Empty Trash** at the top for the current vault. Default retention is **30 days** (set `1–3650` days or `0` to keep indefinitely in **Local Settings**). Permanent deletions sync across devices; previously exported backups remain unaffected.
- **Operation Log**: Open **About** to view project info, running version, platform, and the most recent **200** local operations for the current vault. Logs record timestamps and actions only—never item names or secret values.

### Mobile Usage (iOS & Android)

#### iOS

- **Category management**: Use the trailing menu on a category row to rename or delete it. Deleting moves both active and Trash items to the default category. The default category name is stored locally only; leaving it blank resets it to "Uncategorized".
- **Pairing & sync**: Scan the desktop pairing code on your phone and verify the phone's full fingerprint on the desktop before approving. Pairing uploads the current vault's items and categories—create an empty local vault first if you only want to receive an existing desktop vault. Resolve conflicts on the Continuity page by choosing local, remote, or field-by-field merge. Permanent deletions sync across devices.
- **Backup & restore**: Store `.pobackup` and its matching `.pokey` separately. Restore with the original master password or with the recovery credential (setting a new password). Legacy iOS `.poenc` files can also be imported. Restoring creates a separate local vault while preserving the original; pair again and export a new recovery credential afterward.
- **Continuity**: Requires updated relay and both clients. Keep both apps unlocked and the phone app in the foreground. Select fields in item details to send them to a verified desktop. When issuing MCP grants on the desktop, phone approval stays valid for 90 seconds, and only the approving phone can remotely manage that grant. The relay stores temporary ciphertext in memory inside a single process, so pending messages expire if the relay restarts.
- **Local unlock**: Enable Face ID in Settings after creating a vault or changing the password. If biometrics change, unlock with the master password and re-enable Face ID.

#### Android

ProtoOrigin supports Android 10 and later. Use a test vault with the debug APK.

- **Pair a device**: In **Sync → Pair Device**, scan the QR code or paste the pairing code. Verify both devices' full fingerprints before approving. Pairing also uploads local items and categories. Start with an empty vault if you only want to download existing records.
- **Send a field or approve a request**: Keep both devices unlocked and the phone app in the foreground. Choose a field in the item details to send it to your desktop. Approving a device or an MCP request and resuming a grant require strong biometric authentication.
- **Restore a backup**: Keep the `.pobackup` and its matching `.pokey` separate. Restore with the original password or use the recovery file and set a new password. The app creates a separate vault. Pair it again and export a new recovery file.
- **Clipboard**: The app clears its copied content after 30 seconds by default. If you switch apps, cleanup may wait until you return. If the app closes, the content may remain on the clipboard.

## Multi-Device Sync (Personal Relay)

ProtoOrigin syncs encrypted records over HTTPS via a personal relay server.

- **Relay Endpoint**: Deploy a personal HTTPS relay with a system-trusted TLS certificate (when connecting to a LAN relay on macOS, allow Local Network access if prompted).
- **Bind First Device**: Under **Devices & Sync**, select **Bind Empty Relay**, enter a device name, and provide the one-time bootstrap credential generated during relay initialization (`runtime/secrets/bootstrap`). Keep this credential with the vault owner and manage server SSH access separately from app pairing.
- **Pair Additional Devices**: On the second device, select **Join Existing Vault**. Compare public-key fingerprints mutually on both screens, approve on the existing device, set a local master password on the joining device (devices may use different master passwords), and download the vault key and records.
- **Offline Edits, Conflicts & Revocation**: Offline edits are saved locally and automatically retried when connectivity returns (or manually retried). Concurrent edits to the same item can be resolved per item or per field under **Devices & Sync**. When joining after restoring a backup, check **"Reconcile relay differences with current vault"** to retain local content and master password. Authorized devices can revoke future sync permissions for specific devices; already-downloaded copies and third-party issued credentials remain governed by the corresponding device or issuer.
- For self-hosting, database backends, backups, and recovery, see the [Relay Deployment & Operations Guide](deploy/README.md).

## MCP Integration (AI Clients)

Grant AI tools controlled access to selected secret fields or isolated remote actions without exposing your full vault.

### Authorization Modes

- **Manual Auth Codes**: Save your credentials in an item, open **MCP Authorization**, select the item types, categories, and specific allowed fields, verify the expiration time, and confirm issuance. The token is shown **only once** at issuance time. *(Note: authorized fields returned by `read_fields` are passed to the AI host in plaintext and may be sent to its configured model service.)*
- **Trusted Clients & On-Demand Approval**: Bind a signed application or executable path and signer on this device and vault so trusted clients can request scoped access without manual pairing. On-demand approval is disabled by default; when enabled, approve requests in real time on the desktop or a linked phone with type/category/item exclusions, hidden metadata fields, and duration/scope limits.

### Configure Your Client

Open **MCP Authorization → Integration Config** and select a tab: **Cursor**, **Claude Code**, **VS Code**, **Codex**, **OpenCode 2**, **Cherry Studio**, or **Generic JSON**.

- Follow the config-path hint under each tab and copy the generated snippet (TOML for Codex, JSON for all others), which includes the local bridge binary path.
- For access with a manual grant, provide `PROTOORIGIN_MCP_TOKEN` as instructed (VS Code prompts for it on first server start). For on-demand access, enable on-demand approvals in the desktop app and omit the token.

### Tools, Secure Forwarding & Auditing

- Discover and read with `list_authorized_items` and `read_fields`; use `get_approval_status` to check pending on-demand requests. Use `forward_http` and `forward_ssh` for isolated forwarding.
- Enable **Allow trusted clients to organize metadata** to create or rename categories with `save_category` and update an item's title, alias or category with `update_item_metadata`. This is off by default and does not use a manual grant. Pass `null` to move an item to Uncategorized. Writes return only a success receipt and the affected ID.
- **Non-sensitive note editing** (off by default) requires both metadata organization and **Allow editing marked non-sensitive notes**. Opt in per item during desktop import or under **Additional information**. Supplying a purpose grants no permissions. Opt-in stays local and resets after manual edits, remote changes, or backup restores.
  - In `update_item_metadata`, pass a string in `notes` to replace the note (up to 1,000 characters, LF or CRLF), `null` to clear it, or omit the field to leave it unchanged. Blank strings are invalid. Editing grants no read access. Notes are hidden by default.
  - Metadata updates never accept or return credential fields. The desktop still updates a whole encrypted record locally, preserving the credential values.
- **MCP file import** (off by default) requires on-demand access and **Allow trusted clients to request local file imports** under **MCP Authorization → On demand**. Choose **Add folder** and save the settings. Trusted clients call `import_local_files` without a grant code while the vault is unlocked.
  - Allowed folders and their subfolders apply only to this vault on this device. An empty list (including after an upgrade) or any out-of-scope path rejects the entire request before a prompt. Saving a removal cancels existing requests. Manual file selection is independent of this list.
  - Before downgrading to a version without folder restrictions, remove all folders, turn off file imports, and save. Older versions cannot read the new folder policy.
  - Review each batch on the desktop. Each batch can contain up to 16 non-empty UTF-8 text files of at most 256 KiB each. Unchecked paths are never read, phones cannot approve, and locking cancels the request.
  - Each item in `files` requires an absolute `path`, `kind` (`rsa`, `ssh_public_key`, `certificate`, `token`, `recovery`, or `note`), and `name`, with optional existing `category` ID and non-sensitive multiline `purpose`. The TLS certificate rules above apply to `certificate`. Never send file contents.
  - Clean batches approve in one step; conflicts enter a second review where you can rename, recategorize, or skip files. Only the desktop sees content matches and affected grants. Poll the same `approval_id` and resubmit once after approval.
  - Results preserve input order: `imported` (with `item_ref`), `duplicate`, or `skipped`, without contents, hashes, existing IDs, or grant details.
- Under **MCP Authorization → Sync review**, newly synced items from other devices stay hidden from matching existing auth codes (including paused, forwarding, and metadata-only codes) until you explicitly allow or keep them excluded per item/code pair. Newly issued codes cover matching items already in the vault. Update every receiving desktop; before downgrading, revoke affected codes and disable note editing and file imports.
- With organization enabled and categories visible, an approved, unfiltered `list_authorized_items` request from a trusted client without a grant code includes all visible categories, even empty ones. A manual grant can filter by an explicitly authorized category ID without revealing the category field.
- MCP moves respect exclusions and cannot extend active or paused manual grants on this device. Updated receivers flag incoming moves that would extend their own grants as sync conflicts. Keep the local category or revoke the affected grant before accepting the move. Update every device for this protection.
- If a server references an SSH key by name or alias, switch its key reference to the item ID shown in the key details before renaming the key. This also resolves ambiguous names.
- Before downgrading to a version that predates metadata organization, turn off metadata organization and save the policy.
- In secure forwarding mode, authorized HTTP(S) requests and SSH commands execute inside the desktop app and return redacted results, keeping passwords, private keys, and tokens out of AI clients.
- **Routine SSH operations** need one approval for the exact command or the entire `run_task` list. Under an ordinary account, commands such as `docker exec app sha256sum /app/main`, `redis-cli ping`, `cd ~/project && git pull` and `cd /opt/app && ./deploy.sh` need no additional prompt. The same rules apply to unfamiliar programs.
- **Separate SSH review** checks the login identity, executable positions, paths and arguments. Elevation, administrator or unspecified accounts, access control, system configuration, credentials, privileged containers and middleware grants require individual approval. Checks cover pipelines, conditional branches, command substitutions and literal `sh -c` scripts. Both `cd /opt/app && sudo id` and `docker exec app cat /etc/shadow` still require review. Dynamic execution, unresolved write targets, incomplete shell syntax and opaque inline scripts also prompt with a reason.
- **SSH access reuse** is limited to basic queries such as `id`, `pwd` and `ls -l /var` with restricted arguments, a specified ordinary account and no security flags. These queries require POSIX `command -p` on the host. Manual codes and timed basic-query access do not approve other operations automatically. Local static analysis cannot resolve remote aliases, symlinks or script file contents. If the response is `pending` again, use the new `approval_id` and resubmit the original arguments once after approval.
- **SSH authentication** uses system OpenSSH. Verify the host key through a trusted channel and record it in OpenSSH’s `known_hosts` or the app’s `ssh_known_hosts`. Check any keys older versions accepted automatically. Local SSH aliases, proxies and keyboard-interactive authentication are disabled. If a selected key is unavailable, the request fails without falling back to password authentication. The key passphrase only unlocks the private key.
- **Sudo password approval** requires an explicit non-administrator account and permission to use its server password, including for key-based SSH logins. Submit a single command such as `sudo id` or `sudo -u backup id`. Check the server, account, full command and password notice in the second dialog. The app supplies the password once, only if system sudo requests the login account’s password. Passwordless execution and prompts for other accounts get no password. The app does not retry or update the sudo credential cache. Never put credentials in the command.
- **Requirements** include a trusted Linux host and login environment, `/usr/bin/sudo`, `/usr/bin/python3` (3.9+), `/proc` and executable anonymous memory files. No agent installation is required. Use `sudo` or `/usr/bin/sudo` with simple arguments and optional `-u user`, `-g group`, `-H` or `--`. Quoted arguments, redirects, compound commands, other elevation tools and `sudo -n` get no password. The app never falls back to writing a password to command input. Remote commands run with standard input closed. Disconnecting cannot undo actions already performed on the server.
- Grants apply only to the current device and vault where they were issued. Locking the vault immediately pauses all AI access. You can pause, resume, or revoke grants anytime from the desktop app, or inspect and clear local call history under **Access History**.

## Build from Source

Both desktop platforms directly share the static frontend and unified icon set in `ui/`. Run all commands below from the repository root.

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

### Windows x64

Requires the Rust MSVC toolchain, Visual Studio C++ Desktop Development tools, and the Windows SDK:

```powershell
rustup target add x86_64-pc-windows-msvc
.\scripts\build-windows.ps1
```

### iOS

Open [ProtoOrigin.xcodeproj](ios/ProtoOrigin.xcodeproj) on an Apple Silicon Mac with Xcode 16 or later and Rust installed. Install the device and simulator targets once:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
xcodebuild -project ios/ProtoOrigin.xcodeproj -scheme ProtoOrigin -showdestinations
```

Select an installed iOS simulator and run **Product → Test**. For a nonstandard rustup installation, set `CARGO_HOME` and `RUSTUP_HOME` in `ios/Rust.local.xcconfig`. The Xcode build phase compiles the shared cryptography library for the selected platform.

### Android

The [Android client](android/) uses Kotlin, Jetpack Compose, and Rust. Install JDK 21, Rust, and the Android SDK command-line tools. Set `ANDROID_HOME` and add `cmdline-tools/latest/bin`, `platform-tools`, and Cargo to your `PATH` (for a nonstandard Rust installation, also set `CARGO_HOME` and `RUSTUP_HOME`).

Run the following commands from the repository root. The last command installs the debug APK on a connected device or emulator:

```sh
sdkmanager "platform-tools" "platforms;android-36" "build-tools;36.0.0" "ndk;28.2.13676358"
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
./android/gradlew -p android :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

### Publishing desktop updates

Keep the release signing key on the signing Mac. Apps installed from v0.3.3 onward trust the public key in `~/.tauri/protoorigin.key.pub`.

1. Match the release version in `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, and `src-tauri/Info.plist`. Before building the macOS Universal app and the Windows x64 portable ZIP, set `PROTOORIGIN_UPDATER_PUBKEY` in both build environments to the contents of the public key file.
2. On the Mac, collect the DMG, Windows installer, and Windows ZIP for that version in one release directory. Archive the complete app with `COPYFILE_DISABLE=1 tar -czf "ProtoOrigin-${version}-macOS-Universal.app.tar.gz" -C dist ProtoOrigin.app`, using the version without the `v` prefix. Place the archive in the same directory.
3. Set `TAURI_SIGNING_PRIVATE_KEY_PATH` to the local path of the encrypted signing key. Use Tauri CLI 2.13.0 or later to run `cargo tauri signer sign --app-version "$version" "$package"` for the DMG, Windows installer, macOS update archive, and Windows ZIP. Use the signing password stored in the Mac login keychain.
4. With Python 3.11 or later and `minisign` installed, run `python3 scripts/release.py manifest "v$version" --directory "$release_dir" --notes "$notes_file"` from the repository root. The script verifies both signed packages and writes `latest.json`.
5. In Safari, draft a GitHub release for the version tag at the tested commit. Upload the DMG, Windows installer, macOS update archive, Windows ZIP, their detached signatures, and `latest.json`. Label any Android debug APK as test-only. Verify all uploads before publishing as **Latest**.

### Personal Relay (Docker)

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

For deployment across SQLite, PostgreSQL, MySQL, and MongoDB, plus health checks, backup, and recovery procedures, see [deploy/README.md](deploy/README.md).

## Project Structure

```text
proto-origin/
├── crates/protoorigin-core/  # Shared cryptography and mobile C interface
├── ios/         # Native SwiftUI client and Xcode tests
├── android/     # Native Kotlin / Jetpack Compose client and Gradle build
├── src-tauri/   # Desktop vault, Tauri 2 app, IPC & MCP bridge binary
├── ui/          # Shared static frontend (HTML, CSS, JS, templates, icons)
├── relay/       # Python HTTPS ciphertext sync relay & storage backends
├── deploy/      # Docker Compose setups (SQLite/PostgreSQL/MySQL/MongoDB) & ops.py
├── scripts/     # Build, icon generation, DMG packaging & MCP verification scripts
└── docs/        # Chinese documentation & screenshots
```

## License & Third-Party Assets

ProtoOrigin's original source code is licensed under the [MIT License](LICENSE). Bundled third-party assets are subject to their respective terms:

- **EndfieldByButan UI Font**: Original font files by [lhclbt/Endfield_Font](https://github.com/lhclbt/Endfield_Font), licensed under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/).
