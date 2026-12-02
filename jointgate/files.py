"""本机证书材料、账本密钥和输入输出使用显式文件边界。"""

from contextlib import contextmanager
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from .values import MAX_IMAGE, json_bytes, json_value, refuse


@contextmanager
def opening(path, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            refuse("file", "只接受普通文件")
        if private and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            refuse("file", "私有材料只允许当前账号读取")
        yield file


def load(path, size=MAX_IMAGE, private=False):
    with opening(path, private) as reader:
        data = reader.read(size + 1)
    if len(data) > size:
        refuse("file", "本机输入超出长度限制")
    return data


def load_json(path):
    return json_value(load(path))


def save(path, data):
    destination = Path(path).absolute()
    temporary = None
    try:
        with NamedTemporaryFile(prefix=".jointgate-", dir=destination.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        try:
            os.link(temporary, destination, follow_symlinks=False)
        except FileExistsError:
            refuse("exists", "输出位置已被占用")
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return destination


def save_json(path, value):
    return save(path, json_bytes(value) + b"\n")
