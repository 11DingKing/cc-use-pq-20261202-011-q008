"""严格单请求帧，限制消息大小和总读写时限。"""

import struct
import time

from ..values import MAX_IMAGE, ident, integer, json_bytes, json_value, object_value, refuse

REQUEST_LIMIT = 16384
RESPONSE_LIMIT = MAX_IMAGE
PHASE_SECONDS = 4.0


def request(raw):
    value = object_value(raw, ("format", "action", "reference", "body"))
    integer(value["format"], "版本", 1, 1)
    ident(value["action"], "动作")
    ident(value["reference"], "请求关联号")
    if type(value["body"]) is not dict:
        refuse("shape", "办理内容须是对象")
    return value


def read_exact(conn, length, budget):
    buffer = bytearray()
    while len(buffer) != length:
        interval = budget - time.monotonic()
        if interval <= 0:
            refuse("timeout", "读取完整联调报文超时")
        conn.settimeout(interval)
        part = conn.recv(length - len(buffer))
        if not part:
            refuse("incomplete", "连接已关闭且报文不完整")
        buffer.extend(part)
    return bytes(buffer)


def receive(conn, maximum):
    budget = time.monotonic() + PHASE_SECONDS
    length, = struct.unpack("!I", read_exact(conn, 4, budget))
    if not 1 <= length <= maximum:
        refuse("size", "联调报文超过允许范围")
    return json_value(read_exact(conn, length, budget), maximum)


def send(conn, document, maximum):
    packet = json_bytes(document)
    if not 1 <= len(packet) <= maximum:
        refuse("size", "联调报文超过允许范围")
    conn.settimeout(PHASE_SECONDS)
    conn.sendall(struct.pack("!I", len(packet)) + packet)


def reply(response, reference):
    value = object_value(response, ("reference",), ("result", "error"))
    if value["reference"] != reference or len(value) != 2:
        refuse("correlation", "未收到与本次请求相符的回复")
    if "error" in value:
        failure = object_value(value["error"], ("code", "detail"))
        if type(failure["code"]) is not str or type(failure["detail"]) is not str:
            refuse("correlation", "拒绝结果格式不符")
        refuse(failure["code"], failure["detail"])
    if type(value["result"]) is not dict:
        refuse("correlation", "办理结果须是对象")
    return value["result"]
