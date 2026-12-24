# 由桌面端在已核对主机密钥的 Linux 服务器上以 /usr/bin/python3 -IS 运行。
# 参数来自 SSH 的首行 JSON，不拼接进 shell。只有 sudo 的 askpass 能领取后续输入。
import fcntl
import json
import os
import pwd
import select
import socket
import struct
import subprocess
import sys


if not (hasattr(os, "memfd_create") and hasattr(socket, "send_fds")) or not os.getuid():
    sys.exit("sudo authentication requires Linux, Python 3.9+ and a non-root login")

nonce, argv = json.loads(sys.stdin.buffer.readline(65536))
with socket.socket(socket.AF_UNIX) as auth:
    auth.bind(b"\0protoorigin-" + os.urandom(16))
    auth.listen(1)
    # 内存文件只保存固定助手代码，无口令。密封后即使同一账号也不能改写。
    fd = os.memfd_create("po-askpass", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    helper = f"/proc/{os.getpid()}/fd/{fd}"
    program = f"""#!/usr/bin/python3 -IS
import os, socket, stat
if not stat.S_ISFIFO(os.fstat(1).st_mode) or os.fstat(1).st_ino == {os.fstat(1).st_ino}:
    os._exit(1)
try:
    with socket.socket(socket.AF_UNIX) as auth:
        auth.connect({auth.getsockname()!r})
        _, fds, _, _ = socket.recv_fds(auth, 1, 1)
    if len(fds) == 1:
        with os.fdopen(fds[0], "rb") as stream:
            value = stream.readline(1024)
        if value.endswith(b"\\n"):
            os.write(1, value)
            os._exit(0)
except OSError:
    pass
os._exit(1)
"""
    os.write(fd, program.encode())
    os.fchmod(fd, 0o500)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SUDO_ASKPASS": helper}
    # %p 由 sudo 展开为实际需要验证的账号。若策略要求 root、目标用户或其他认证，
    # 不可把 SSH 登录密码当成它们的凭据。-k 配合具体命令使用，不更新 sudo 缓存。
    prompt = "PO_AUTH:" + pwd.getpwuid(os.getuid()).pw_name
    expected = [b"/usr/bin/python3", b"-IS", helper.encode(), os.fsencode(prompt)]
    with subprocess.Popen(["/usr/bin/sudo", "-k", "-A", "-p", "PO_AUTH:%p", *argv],
                          stdin=subprocess.DEVNULL, env=env) as sudo:
        while sudo.poll() is None:
            if not select.select([auth], [], [], 0.05)[0]:
                continue
            with auth.accept()[0] as peer:
                pid, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != os.getuid():
                    continue
                try:
                    with open(f"/proc/{pid}/status", "rb") as status:
                        parent = next(int(row.split()[1]) for row in status if row.startswith(b"PPid:"))
                    with open(f"/proc/{pid}/cmdline", "rb") as cmdline:
                        entry = cmdline.read().rstrip(b"\0").split(b"\0")
                    if (parent != sudo.pid or entry != expected
                            or not os.path.samefile(f"/proc/{pid}/exe", "/usr/bin/python3")):
                        continue
                except FileNotFoundError:
                    continue
                # 先把输入描述符移交给本次 sudo 的直接子进程，再通知客户端。
                # 本进程不读取口令，二次提示、错密重试和普通命令均无法再领取。
                auth.close()
                socket.send_fds(peer, [b"+"], [0])
                os.close(0)
                print("PO_SUDO_1:" + nonce, flush=True)
                break
        sys.exit(sudo.wait())
