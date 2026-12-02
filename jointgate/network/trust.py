"""TLS 只使用传入的信任锚；主体取自实握手的证书。"""

import hashlib
from pathlib import Path
import ssl

from .. import files
from ..values import refuse


def fingerprint_from_der(der):
    if not der:
        refuse("identity", "TLS 会话没有客户端证书")
    return hashlib.sha256(der).hexdigest()


def read_fingerprint(path):
    certificate = files.load(path).decode("ascii")
    try:
        der = ssl.PEM_cert_to_DER_cert(certificate)
    except ValueError:
        refuse("tls_config", "证书须为独立的 PEM 文件")
    return fingerprint_from_der(der)


def profile(context, ca, cert, key):
    pinned = files.load(ca).decode("ascii")
    with files.opening(cert), files.opening(key, private=True):
        context.load_cert_chain(Path(cert).absolute(), Path(key).absolute())
    context.load_verify_locations(cadata=pinned)
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_TICKET
    context.set_alpn_protocols(["jointgate/1"])
    return context


def server(ca, cert, key):
    return profile(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ca, cert, key)


def client(ca, cert, key):
    context = profile(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), ca, cert, key)
    context.check_hostname = True
    return context


def protocol(channel):
    if channel.selected_alpn_protocol() != "jointgate/1" or channel.version() != "TLSv1.3":
        refuse("tls_protocol", "TLS 未协商到受支持的联调协议")
