#!/usr/bin/env python3
"""Exercise the portable updater helper with temporary program files and a vault sentinel."""
from contextlib import nullcontext
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--powershell", default="powershell.exe" if os.name == "nt" else "pwsh")
args = parser.parse_args()
project = Path(__file__).resolve().parent.parent
source = (project / "src-tauri/src/update_portable.ps1").read_text(encoding="utf-8")
# 自动化仅代理对话框，实际文件移动、失败恢复和进程启动仍执行原脚本。
mock = """Add-Type -TypeDefinition 'namespace System.Windows.Forms {
    public class MessageBox {
        public static string Show(string message, string title, string buttons, string icon) {
            System.Console.WriteLine(message);
            return "Cancel";
        }
    }
}'"""
source = source.replace("Add-Type -AssemblyName System.Windows.Forms", mock)
# 等待测试替身退出后再清理临时目录，避免 Windows 可执行映像仍被占用。
source = source.replace("Start-Process -FilePath", "Start-Process -Wait -FilePath")
names = ("protoorigin.exe", "protoorigin-mcp.exe")
scenarios = ["replace", "rollback"]
if os.name == "nt":
    scenarios.append("bridge-in-use")
for scenario in scenarios:
    with tempfile.TemporaryDirectory(prefix="ProtoOrigin 中文 空格 [x64] ") as temporary:
        root = Path(temporary)
        staging = root / ".protoorigin-update-test"
        staging.mkdir()
        (root / "data").mkdir()
        sentinel = root / "data/vault.sqlite"
        sentinel.write_bytes(b"unchanged encrypted vault")
        originals = {name: b"old-" + name.encode() for name in names}
        for name, content in originals.items():
            (root / name).write_bytes(content)
        program = staging / names[0]
        if os.name == "nt":
            # whoami 无参数可成功退出，作为真实可启动的更新后主程序。
            shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32/whoami.exe", program)
        else:
            program.write_bytes(b"#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
        expected_program = program.read_bytes()
        if scenario != "rollback":
            (staging / names[1]).write_bytes(b"new MCP bridge")
        # 失败用例在移动首个新程序后触发第二个源文件不存在的真实 I/O 错误。
        helper = staging / "install.ps1"
        helper.write_text(source, encoding="utf-8-sig")
        # Windows 上持有读句柄即可阻止安装器独占桥接文件，对话框代理会选择取消。
        with ((root / names[1]).open("rb") if scenario == "bridge-in-use" else nullcontext()):
            result = subprocess.run(
                [args.powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-File", str(helper), "-Directory", str(root), "-ParentProcessId", "2147483647"],
                cwd=root, capture_output=True, timeout=30,
            )
        detail = result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
        assert sentinel.read_bytes() == b"unchanged encrypted vault", detail
        if scenario != "replace":
            assert result.returncode == 1, detail
            for name, content in originals.items():
                assert (root / name).read_bytes() == content, detail
            assert (staging / "update-error.txt").is_file(), detail
            if scenario == "bridge-in-use":
                assert not list(staging.glob("*.old")), detail
                print("PASS active bridge cancels replacement before either executable is moved")
            else:
                print("PASS second-file installation failure restores both executables and preserves data")
        else:
            assert result.returncode == 0, detail
            assert (root / names[0]).read_bytes() == expected_program, detail
            assert (root / names[1]).read_bytes() == b"new MCP bridge", detail
            assert not staging.exists(), detail
            print("PASS two-executable replacement, restart, staging cleanup and data preservation")
