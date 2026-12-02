"""本机双向 TLS 入口只办理有限的联调业务消息。"""

import logging
import socket
from socketserver import BaseRequestHandler, ThreadingMixIn, TCPServer
import ssl
from threading import BoundedSemaphore

from ..values import Refusal, integer
from . import frames, trust

LOGGER = logging.getLogger("jointgate.listener")


class SessionHandler(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(frames.PHASE_SECONDS)
        try:
            channel = self.server.context.wrap_socket(self.request, server_side=True)
        except OSError:
            return
        with channel:
            self.exchange(channel)

    def exchange(self, channel):
        reference = None
        try:
            trust.protocol(channel)
            peer = trust.fingerprint_from_der(channel.getpeercert(binary_form=True))
            raw = frames.request(frames.receive(channel, frames.REQUEST_LIMIT))
            reference = raw["reference"]
            result = self.server.gateway.dispatch(peer, raw)
            reply = {"result": result}
        except Refusal as error:
            reply = {"error": {"code": error.code, "detail": error.detail}}
        except OSError:
            return
        except Exception as error:
            LOGGER.error("联调办件失败：%s", type(error).__name__)
            reply = {"error": {"code": "internal", "detail": "联调网关未完成本次办理"}}
        try:
            frames.send(channel, {"reference": reference} | reply, frames.RESPONSE_LIMIT)
        except (Refusal, OSError):
            return


class GatewayServer(ThreadingMixIn, TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 20

    def __init__(self, gateway, context, port=0):
        if context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("服务端需要校验客户端证书")
        self.gateway = gateway
        self.context = context
        self.connections = BoundedSemaphore(12)
        super().__init__(("127.0.0.1", integer(port, "端口", 0, 65535)), SessionHandler)

    @property
    def port(self):
        return self.server_address[1]

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class Connection:
    def __init__(self, context, port, hostname="localhost"):
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("客户端需要核验服务端名称与证书")
        self.context, self.port, self.hostname = context, integer(port, "端口", 1, 65535), hostname

    def send(self, raw):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=frames.PHASE_SECONDS) as stream:
                with self.context.wrap_socket(stream, server_hostname=self.hostname) as channel:
                    trust.protocol(channel)
                    frames.send(channel, raw, frames.REQUEST_LIMIT)
                    response = frames.receive(channel, frames.RESPONSE_LIMIT)
        except ssl.SSLError:
            from ..values import refuse
            refuse("tls", "双向 TLS 会话未完成")
        except OSError:
            from ..values import refuse
            refuse("transport", "与本机联调网关的连接中断")
        return frames.reply(response, raw["reference"])

    def call(self, action, reference, body):
        request = frames.request({"format": 1, "action": action, "reference": reference, "body": body})
        return self.send(request)
