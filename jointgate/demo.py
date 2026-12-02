"""用四个独立机构和真实双向 TLS 办理、受托并发、停机接力与撤回。"""

from contextlib import contextmanager
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Thread
import time

from .demo_certs import TestCertificates
from .execution import models, worker
from .gateway import Gateway
from .network.service import Connection, GatewayServer
from .network import trust
from .store import Database
from .values import Refusal


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class Trial:
    def __init__(self, parent, now):
        self.folder = Path(parent)
        self.clock = Clock(now)
        self.database = Database(self.folder / "joint.sqlite")
        self.database.initialize()
        self.gateway = Gateway(self.database, secrets.token_bytes(32), self.clock)
        self.certificates = TestCertificates(self.folder)
        self.service_pem = self.certificates.issue("gateway", "server")
        self.people = {}
        for org, name in (("factory", "合成试用企业"), ("lab", "合成资源院校"),
                          ("safety-office", "合成安全复核方"), ("vendor-shop", "合成受托厂商")):
            self.gateway.local("add-org", {"org": org, "label": name})
        self.add("pilot", "factory", "partner")
        self.add("keeper", "lab", "steward")
        self.add("reviewer", "safety-office", "safety")
        self.add("contractor", "vendor-shop", "partner")
        self.gateway.local("add-bench", {"bench": "sample-one","org": "lab", "adapter": "sample-cell",
                                        "title": "园区样本试验台", "parallel": 2})
        self.port = None

    def add(self, code, org, role):
        details = self.certificates.issue(code)
        self.gateway.local("add-peer", {"peer": code, "org": org, "role": role, "fingerprint": details["fingerprint"]})
        self.people[code] = details
        return details

    @contextmanager
    def listener(self):
        config = trust.server(self.certificates.ca, self.service_pem["cert"], self.service_pem["key"])
        with GatewayServer(self.gateway, config) as server:
            self.port = server.port
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join()
                self.port = None

    def connection(self, actor, hostname="localhost"):
        details = self.people[actor]
        context = trust.client(self.certificates.ca, details["cert"], details["key"])
        return Connection(context, self.port, hostname)

    def call(self, actor, action, body, reference=None):
        reference = reference or "ref-" + secrets.token_hex(8)
        return self.connection(actor).call(action, reference, body)

    def window(self, code="morning", **change):
        now = self.clock.now
        raw = {"window": code, "bench": "sample-one", "starts": now, "ends": now+360,
               "operations": ["read-sensors", "compare-batch"], "quota": 7}
        return self.call("keeper", "open-window", raw | change)

    def request(self, grant="trial-one", **change):
        now = self.clock.now
        raw = {"grant": grant, "window": "morning", "operation": "read-sensors", "starts": now,
               "ends": now+180, "quota": 4, "purpose": "核对合成温湿度采样"}
        return self.call("pilot", "request-grant", raw | change)

    def approve(self, grant="trial-one"):
        body = {"grant": grant, "approved": True, "note": "同意原申请范围"}
        return [self.call(actor, "review-grant", body) for actor in ("keeper", "reviewer")]

    def ticket(self, grant="trial-one", **options):
        return self.call("pilot", "issue-ticket", {"grant": grant} | options)

    def reserve(self, capability, call, args=None, ref=None, peer="pilot"):
        if args is None:
            args = {"channels": ["temperature"], "samples": 3}
        return self.call(peer, "reserve-job", {"capability": capability, "call": call, "args": args}, ref)

    def delegate(self, code="delegation-one", **change):
        now = self.clock.now
        raw = {"delegation": code, "grant": "trial-one", "vendor": "contractor",
               "operation": "read-sensors", "limits": {"channels": ["temperature"], "max_samples": 4},
               "ends": now + 120, "purpose": "受托核对合成参数"}
        return self.call("pilot", "propose-delegation", raw | change)

    def confirm_delegation(self, code="delegation-one", **change):
        row = self.call("pilot", "delegation-state", {"delegation": code})
        raw = {"delegation": code, "approved": True, "vendor": row["vendor"],
               "limits": row["limits"], "ends": row["ends"], "note": "确认受托范围"}
        return self.call("keeper", "review-delegation", raw | change)

    def vendor_ticket(self, code="delegation-one", **options):
        return self.call("contractor", "issue-delegated-ticket", {"delegation": code} | options)


def ensure(condition, error):
    if not condition:
        raise RuntimeError(error)


def deny(method, expected):
    try:
        method()
    except Refusal as error:
        ensure(error.code == expected, "办理拒绝原因不符")
    else:
        raise RuntimeError("预期拒绝的操作已通过")


def scenario(trial):
    trial.window()
    trial.request(quota=6)
    trial.call("keeper", "review-grant", {"grant":"trial-one", "approved":True, "note":"确认使用范围"})
    deny(trial.ticket, "grant_closed")
    trial.call("reviewer", "review-grant", {"grant":"trial-one", "approved":True, "note":"独立批准"})
    capability = trial.ticket()
    first = trial.reserve(capability, "bench-sample")
    repeated = trial.reserve(capability, "bench-sample")
    ensure(first["number"] == repeated["number"] and repeated["repeated"], "重复丢包消耗了新额度")
    early = trial.gateway.local("claim", {"worker": "early-worker"})["claim"]
    trial.clock.now += 16
    done = worker.once(trial.gateway, "rescue-worker")
    ensure(done["job"] == first["number"], "未找回中断的工作")
    old = {key: early[key] for key in ("job","generation","worker","fence")} | {
        "result": models.evaluate(early["adapter"], early["operation"], early["args"])
    }
    deny(lambda: trial.gateway.local("complete", old), "claim_stale")
    sample = trial.call("pilot", "job-result", {"job": first["number"]})["data"]["output"]["series"][0]
    ensure(sample["samples"] == [231,235,234], "合成联调返回了错误数据")
    trial.delegate()
    deny(trial.vendor_ticket, "delegation_closed")
    trial.confirm_delegation()
    vendor = trial.vendor_ticket()
    delegated = trial.reserve(vendor, "vendor-sample", peer="contractor")
    worker.once(trial.gateway, "vendor-worker")
    deny(lambda: trial.call("contractor", "job-result", {"job": delegated["number"]}), "unknown")
    trial.call("pilot", "job-result", {"job": delegated["number"]})
    held = trial.reserve(vendor, "vendor-held", peer="contractor")
    trial.call("pilot", "revoke-delegation", {"delegation": "delegation-one", "reason": "改由企业继续"})
    ensure(trial.call("contractor", "job-state", {"job": held["number"]})["state"] == "stopped", "撤销未停止受托在办")
    charge = trial.call("pilot", "grant-state", {"grant": "trial-one"})["recorded_calls"]
    trial.call("pilot", "job-result", {"job": delegated["number"]})
    stopped = trial.reserve(capability, "closing-sample")
    trial.call("keeper", "cancel-window", {"window": "morning", "reason": "合成试验结束"})
    ensure(trial.call("pilot", "job-state", {"job": stopped["number"]})["state"] == "stopped", "关闭未停止在办工作")
    deny(lambda: trial.call("pilot", "job-result", {"job": first["number"]}), "window_closed")
    final = trial.gateway.local("inspect", {})
    ensure(final["ok"], "账本独立检查失败")
    return {"mtls": True, "approval": True, "recovered": done["job"], "delegated": delegated["number"],
            "charged": charge, "canceled": stopped["number"], "counts": final["counts"],
            "snapshot": final["history"]["head"]}


def demo():
    with TemporaryDirectory(prefix="jointgate-demo-") as directory:
        trial = Trial(directory, int(time.time()))
        with trial.listener():
            return scenario(trial)
