"""协议与本地办理入口采用相同的标识、形状和序列化规则。"""

from dataclasses import dataclass
import hashlib
import hmac
import json
import re

MAX_INTEGER = (1 << 53) - 1
MAX_IMAGE = 65536
IDENTIFIER = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")


@dataclass
class Refusal(Exception):
    code: str
    detail: str

    def __str__(self):
        return self.detail


def refuse(code, detail):
    raise Refusal(code, detail)


def object_value(raw, required=(), optional=()):
    if type(raw) is not dict:
        refuse("shape", "需要 JSON 对象")
    keys = raw.keys()
    if set(required) - keys or keys - set(required) - set(optional):
        refuse("shape", "输入字段缺失或多余")
    return raw


def ident(raw, name="标识"):
    if type(raw) is not str or len(raw) > 52 or not IDENTIFIER.fullmatch(raw):
        refuse("value", f"{name}须是由小写字母、数字和连字符组成的标识")
    return raw


def human(raw, label="说明", maximum=240):
    if type(raw) is not str or not 1 <= len(raw) <= maximum or raw.strip() != raw:
        refuse("value", f"{label}长度或首尾空白不合规")
    if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 or 0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
        refuse("value", f"{label}含有不可见字符")
    return raw


def integer(raw, name="值", lower=0, upper=MAX_INTEGER):
    if type(raw) is not int or not lower <= raw <= upper:
        refuse("value", f"{name}超出允许的整数范围")
    return raw


def flag(raw):
    if type(raw) is not bool:
        refuse("value", "需要布尔值")
    return raw


def choice(raw, options, label):
    if type(raw) is not str or raw not in options:
        refuse("value", f"{label}不在允许选项中")
    return raw


def hexadecimal(raw):
    if type(raw) is not str or not HEX.fullmatch(raw):
        refuse("value", "需要 64 位小写摘要")
    return raw


def unique(items, parse, max_length=16):
    if type(items) is not list or not 1 <= len(items) <= max_length:
        refuse("value", "列表长度超出范围")
    values = [parse(one) for one in items]
    if len(set(values)) != len(items):
        refuse("value", "列表含重复值")
    return sorted(values)


def json_bytes(raw):
    try:
        return json.dumps(raw, ensure_ascii=False, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        refuse("shape", "消息不能表示为规范 JSON")


def distinct(pairs):
    result = {}
    for key, content in pairs:
        if key in result:
            refuse("shape", "JSON 对象出现重复字段")
        result[key] = content
    return result


def no_number(raw):
    refuse("shape", "协议数值须使用有限整数")


def json_value(raw, limit=MAX_IMAGE):
    if len(raw) > limit:
        refuse("size", "消息过长")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=distinct,
                          parse_float=no_number, parse_constant=no_number)
    except (ValueError, UnicodeError, RecursionError):
        refuse("shape", "消息必须是完整的 UTF-8 JSON")


def digest(raw):
    return hashlib.sha256(json_bytes(raw)).hexdigest()


def seal(key, domain, raw):
    prefix = ("jointgate/" + domain).encode("ascii") + b"\0"
    return hmac.new(key, prefix + json_bytes(raw), "sha256").hexdigest()


def matches(expected, candidate):
    return type(candidate) is str and HEX.fullmatch(candidate) and hmac.compare_digest(expected, candidate)


def stamp(observed, previous=0):
    return max(integer(int(observed), "时钟"), previous)


def cursor(raw, default=20, maximum=100):
    return integer(raw.get("after", 0), "页起点"), integer(raw.get("limit", default), "页长", 1, maximum)


def result_page(rows, size, id_key):
    items = [dict(row) for row in rows[:size]]
    return {"items": items, "next": items[-1][id_key] if len(rows) > size else None}
