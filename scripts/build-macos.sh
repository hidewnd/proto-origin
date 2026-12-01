#!/bin/sh
set -eu
umask 022
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project"
[ "$(uname -s)" = Darwin ] || { echo 'Build the macOS application on macOS.' >&2; exit 1; }
case "${1:-}" in ""|--universal) ;; *) echo 'Usage: build-macos.sh [--universal]' >&2; exit 2 ;; esac
export MACOSX_DEPLOYMENT_TARGET=12.0
cargo build --locked --release --manifest-path src-tauri/Cargo.toml --bins
target_dir=$(cargo metadata --locked --format-version 1 --no-deps --manifest-path src-tauri/Cargo.toml | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
out="$project/dist"
mkdir -p "$out"
scratch=$(mktemp -d "$out/.pack-XXXXXXXX")
trap 'case "$scratch" in "$out"/.pack-*) rm -rf "$scratch" ;; esac' EXIT
app="$scratch/ProtoOrigin.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
if [ "${1:-}" = --universal ]; then
    case "$(uname -m)" in arm64) foreign=x86_64-apple-darwin ;; x86_64) foreign=aarch64-apple-darwin ;; *) exit 2 ;; esac
    cargo build --locked --release --target "$foreign" --manifest-path src-tauri/Cargo.toml --bins
    lipo -create "$target_dir/release/protoorigin" "$target_dir/$foreign/release/protoorigin" -output "$app/Contents/MacOS/ProtoOrigin"
    lipo -create "$target_dir/release/protoorigin-mcp" "$target_dir/$foreign/release/protoorigin-mcp" -output "$app/Contents/MacOS/protoorigin-mcp"
    chmod 0755 "$app/Contents/MacOS/ProtoOrigin" "$app/Contents/MacOS/protoorigin-mcp"
else
    install -m 0755 "$target_dir/release/protoorigin" "$app/Contents/MacOS/ProtoOrigin"
    install -m 0755 "$target_dir/release/protoorigin-mcp" "$app/Contents/MacOS/protoorigin-mcp"
fi
cp src-tauri/icons/icon.icns "$app/Contents/Resources/ProtoOrigin.icns"
cp src-tauri/Info.plist "$app/Contents/Info.plist"
codesign --force --sign - "$app/Contents/MacOS/protoorigin-mcp"
codesign --force --sign - "$app"
codesign --verify --strict --deep "$app"
python3 - "$scratch" "$out" <<'PY'
from pathlib import Path
import os,sys
stage, out = map(Path, sys.argv[1:])
app = out / 'ProtoOrigin.app'
if app.exists():
    os.replace(app, stage / 'old.app')
try:
    os.replace(stage / app.name, app)
except OSError:
    if (stage / 'old.app').exists():
        os.replace(stage / 'old.app', app)
    raise
PY
printf 'Built %s/ProtoOrigin.app\n' "$out"
