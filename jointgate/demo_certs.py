"""合成示例专用的临时证书，不持久保存任何签发材料。"""

from pathlib import Path
import subprocess

from . import files
from .network.trust import read_fingerprint
from .values import choice, ident, refuse


class TestCertificates:
    def __init__(self, folder, name="demo-root"):
        self.folder = Path(folder)
        self.name = ident(name)
        self.ca = self.folder / (name + ".pem")
        self.private = self.folder / (name + ".key")
        self.serial = 1
        self.execute("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve",
                     "-nodes", "-sha256", "-days", "3", "-subj", f"/CN={self.name}",
                     "-keyout", str(self.private), "-out", str(self.ca),
                     "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        self.private.chmod(0o600)

    @staticmethod
    def execute(*args):
        result = subprocess.run(["openssl", *args], capture_output=True, timeout=12, check=False)
        if result.returncode:
            refuse("demo_pki", "未能生成本地合成证书，请检查已有 OpenSSL")

    def issue(self, code, purpose="client"):
        prefix = ident(code)
        choice(purpose, {"client", "server"}, "证书用途")
        key = self.folder / (prefix + ".key")
        cert = self.folder / (prefix + ".pem")
        csr = self.folder / (prefix + ".csr")
        extensions = self.folder / (prefix + ".ext")
        if any(path.exists() for path in (key, cert, csr, extensions)):
            refuse("demo_pki", "合成证书名已使用")
        alternative = "subjectAltName=DNS:localhost\n" if purpose == "server" else ""
        usage = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                 + f"extendedKeyUsage={purpose}Auth\n" + alternative)
        files.save(extensions, usage.encode("ascii"))
        try:
            self.execute("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve",
                         "-nodes", "-sha256", "-subj", f"/CN={prefix}", "-keyout", str(key), "-out", str(csr))
            self.serial += 1
            self.execute("x509", "-req", "-in", str(csr), "-CA", str(self.ca), "-CAkey", str(self.private),
                         "-set_serial", str(self.serial), "-days", "2", "-sha256",
                         "-extfile", str(extensions), "-out", str(cert))
        finally:
            csr.unlink(missing_ok=True)
            extensions.unlink(missing_ok=True)
        key.chmod(0o600)
        return {"cert": cert, "key": key, "fingerprint": read_fingerprint(cert)}
