"""生成独立的账本快照，绑定复制时的数据库字节及事件末端。"""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
import time

from . import files, review
from .store import SCHEMA_VERSION
from .values import hexadecimal, integer, matches, object_value, refuse, seal

COPY_LIMIT = 20


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def file_state(path):
    with files.opening(path, private=True) as reader:
        before = os.fstat(reader.fileno())
        checksum = hashlib.file_digest(reader, "sha256").hexdigest()
        after = os.fstat(reader.fileno())
    if identity(before) != identity(after):
        refuse("copy_changed", "复制件在核查过程中改变")
    return before, checksum


def immutable(path, journal):
    target = Path(path).absolute()
    mark, checksum = file_state(target)
    with closing(sqlite3.connect(target.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        version, = db.execute("PRAGMA user_version").fetchone()
        if version != SCHEMA_VERSION:
            refuse("copy_format", "复制件账本版本不受支持")
        view = review.inspect(db, journal)
    if identity(target.lstat()) != identity(mark):
        refuse("copy_changed", "复制件在核查过程中被替换")
    return view | {"size": mark.st_size, "checksum": checksum}


def transfer(source, staging):
    deadline = time.monotonic() + COPY_LIMIT

    def limits(status, remaining, total):
        if time.monotonic() >= deadline:
            refuse("copy_timeout", "未在允许时间取得账本快照")

    with closing(sqlite3.connect(staging)) as target:
        source.backup(target, pages=128, progress=limits, sleep=0.08)
        if target.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            refuse("copy_storage", "无法取得独立账本文件")


def manifest(view):
    if not view["ok"]:
        refuse("copy_integrity", "业务信息和事件链不一致，未封存快照")
    return {"format": 1, "size": view["size"], "checksum": view["checksum"],
            "events": view["history"]["count"], "head": view["history"]["head"]}


def signed(journal, value):
    return {"copy": value, "signature": seal(journal.key, "database-copy", value)}


def attest(gateway, path):
    summary = immutable(path, gateway.journal)
    return signed(gateway.journal, manifest(summary))


def freeze(gateway, path):
    target = Path(path).absolute()
    if target.exists() or target.is_symlink():
        refuse("exists", "快照输出位置已存在")
    with NamedTemporaryFile(prefix=".jointgate-copy-", dir=target.parent, delete=False) as staged:
        staging = Path(staged.name)
    try:
        with closing(gateway.db.connect()) as source:
            transfer(source, staging)
        statement = manifest(immutable(staging, gateway.journal))
        with staging.open("rb") as reader:
            os.fsync(reader.fileno())
        try:
            os.link(staging, target, follow_symlinks=False)
        except FileExistsError:
            refuse("exists", "已有相同快照文件，未覆盖")
        fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return signed(gateway.journal, statement)
    finally:
        staging.unlink(missing_ok=True)


def confirm(gateway, path, raw):
    object_value(raw, ("copy", "signature"))
    value = object_value(raw["copy"], ("format", "size", "checksum", "events", "head"))
    integer(value["format"], "格式", 1, 1)
    integer(value["size"], "字节", 1)
    integer(value["events"], "事件数")
    hexadecimal(value["checksum"])
    hexadecimal(value["head"])
    if not matches(seal(gateway.journal.key, "database-copy", value), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    checked = immutable(path, gateway.journal)
    if not checked["ok"]:
        return {"valid": False, "reason": "integrity", "findings": checked["findings"]}
    if manifest(checked) != value:
        return {"valid": False, "reason": "content"}
    return {"valid": True, "counts": checked["counts"], "events": value["events"]}
