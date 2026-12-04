#!/usr/bin/env python3
"""Validate desktop release inputs and produce the signed updater manifest."""

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parent.parent


def release_version(tag):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Release tag must be a stable version such as v0.3.3")
    return tag[1:]


def check_version(tag):
    version = release_version(tag)
    cargo = tomllib.loads((ROOT / "src-tauri/Cargo.toml").read_text(encoding="utf-8"))
    config = json.loads((ROOT / "src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    with (ROOT / "src-tauri/Info.plist").open("rb") as file:
        plist = plistlib.load(file)
    versions = [cargo["package"]["version"], config["version"], plist["CFBundleShortVersionString"]]
    if versions != [version] * 3:
        raise ValueError(f"Tag {tag} disagrees with Cargo, Tauri or Info.plist versions {versions}")
    if not os.environ.get("PROTOORIGIN_UPDATER_PUBKEY", "").strip():
        raise ValueError("PROTOORIGIN_UPDATER_PUBKEY must contain the Tauri signing public key")
    print(version)
    return version


def manifest(tag, directory, notes):
    version = check_version(tag)
    public_key = base64.b64decode(os.environ["PROTOORIGIN_UPDATER_PUBKEY"].strip(), validate=True)
    mac = directory / f"ProtoOrigin-{version}-macOS-Universal.app.tar.gz"
    windows = directory / f"ProtoOrigin-{version}-Windows-x64.zip"
    # 先核对归档结构和签名，全部成功后才生成供客户端读取的清单。
    with zipfile.ZipFile(windows) as archive:
        if sorted(archive.namelist()) != ["protoorigin-mcp.exe", "protoorigin.exe"]:
            raise ValueError("Windows update must contain exactly the two root-level executables")
    with tarfile.open(mac, "r:gz") as archive:
        members = archive.getnames()
        required = ["ProtoOrigin.app/Contents/MacOS/ProtoOrigin", "ProtoOrigin.app/Contents/MacOS/protoorigin-mcp"]
        if not all(name in members for name in required):
            raise ValueError("macOS update must include the app and MCP bridge")
        if any(name.startswith("/") or ".." in Path(name).parts or Path(name).parts[0] != "ProtoOrigin.app" for name in members):
            raise ValueError("macOS update contains paths outside ProtoOrigin.app")
    platforms = {}
    with tempfile.TemporaryDirectory(prefix="protoorigin-signature-") as temporary:
        temporary = Path(temporary)
        pubkey = temporary / "public.pub"
        pubkey.write_bytes(public_key)
        for package, targets in [(mac, ["darwin-aarch64", "darwin-x86_64"]), (windows, ["windows-x86_64"])]:
            signature = package.with_name(package.name + ".sig").read_text(encoding="utf-8").strip()
            decoded = base64.b64decode(signature, validate=True)
            sigfile = temporary / "artifact.minisig"
            sigfile.write_bytes(decoded)
            subprocess.run(["minisign", "-Vm", str(package), "-p", str(pubkey), "-x", str(sigfile)], check=True)
            comments = decoded.decode("utf-8").splitlines()
            trusted = next((line.removeprefix("trusted comment: ") for line in comments if line.startswith("trusted comment: ")), "")
            if f"version:{version}" not in trusted.split("\t"):
                raise ValueError(f"Signature for {package.name} is not bound to version {version}")
            for target in targets:
                platforms[target] = {
                    "signature": signature,
                    "url": f"https://github.com/hidewnd/proto-origin/releases/download/{tag}/{package.name}",
                }
    result = {
        "version": version,
        "notes": notes.read_text(encoding="utf-8"),
        "pub_date": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "platforms": platforms,
    }
    (directory / "latest.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check-version", "manifest"])
    parser.add_argument("tag")
    parser.add_argument("--directory", type=Path, default=ROOT / "dist")
    parser.add_argument("--notes", type=Path, help="UTF-8 file containing the release body")
    args = parser.parse_args()
    if args.command == "check-version":
        check_version(args.tag)
    else:
        if not args.notes:
            parser.error("manifest requires --notes")
        manifest(args.tag, args.directory, args.notes)
