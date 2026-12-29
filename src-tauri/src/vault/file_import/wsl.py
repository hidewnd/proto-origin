# 作为固定程序通过 wsl.exe 的标准输入运行。路径以单独参数传入，不经过 shell。
import base64
import os
import stat
import struct
import sys


def identity(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


limit = int(sys.argv[1])
parts = base64.b64decode(sys.argv[2], validate=True).split(b"/")[1:]
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
fd = os.open("/", flags | os.O_DIRECTORY)
device = os.fstat(fd).st_dev
for i, part in enumerate(parts):
    child = os.open(part, flags | (os.O_DIRECTORY if i < len(parts) - 1 else 0), dir_fd=fd)
    os.close(fd)
    fd = child
    # 仅允许该发行版的原生根文件系统，不穿透 /mnt、/proc 等挂载。
    if os.fstat(fd).st_dev != device:
        raise ValueError
before = identity(fd)
header = struct.pack(">QQQqq", *before)
if sys.argv[3] != "-" and header != base64.b64decode(sys.argv[3], validate=True):
    raise ValueError
if not 0 < before[2] <= limit:
    # 只返回文件信息，桌面可区分大小错误和 WSL 启动失败，不读取越界正文。
    sys.stdout.buffer.write(header)
    sys.exit(0)
with os.fdopen(fd, "rb") as file:
    data = file.read(limit + 1)
    if len(data) != before[2] or identity(fd) != before:
        raise ValueError
sys.stdout.buffer.write(header)
sys.stdout.buffer.write(data)
