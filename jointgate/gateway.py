"""办理入口连接认证、权威事务、执行回收和回执。"""

import time

from . import ledger, monitor, review
from .control import approvals, calendar, delegations, directory, intake, renewal, tickets
from .execution import broker, lifecycle, oversight, receipt
from .network import frames
from .store import business_time, savepoint
from .values import Refusal, digest, json_bytes, json_value, object_value, refuse

LOOKUP = {
    "windows": calendar.listing, "grant-state": approvals.view,
    "job-state": broker.status, "job-list": broker.listing, "job-result": broker.result,
    "alerts": oversight.listing, "grants": intake.board, "job-receipt": receipt.issue,
    "delegations": delegations.listing, "delegation-state": delegations.view,
}
MUTATE = {
    "open-window": calendar.open_window, "cancel-window": calendar.cancel,
    "request-grant": approvals.submit, "review-grant": approvals.review, "stop-grant": approvals.stop,
    "issue-ticket": tickets.issue, "issue-delegated-ticket": tickets.issue_delegated,
    "reserve-job": broker.admission, "cancel-job": lifecycle.abort,
    "propose-delegation": delegations.propose, "review-delegation": delegations.review,
    "revoke-delegation": delegations.revoke,
    "assign-alert": oversight.assign, "resolve-alert": oversight.resolve,
}
ACTIONS = LOOKUP | MUTATE
LOCAL_READ = frozenset({"events", "statement", "verify-statement", "inspect", "console", "trace-job", "verify-receipt", "clients", "credential-history"})
LOCAL_ACTIONS = LOCAL_READ | frozenset(directory.ACTIONS) | {"sweep", "claim", "complete", "release-claim", "replace-peer"}


class Gateway:
    def __init__(self, db, journal_key, clock=time.time):
        self.db, self.journal, self.clock = db, ledger.Journal(journal_key), clock

    def find_result(self, db, peer, raw):
        found = db.execute("SELECT * FROM idempotence WHERE peer=? AND reference=?",
                           (peer.code, raw["reference"])).fetchone()
        signature = digest({"action": raw["action"], "body": raw["body"]})
        if found and found["incoming"] != signature:
            refuse("reference_conflict", "关联号已用于其他请求")
        return signature, found

    def business(self, db, peer, at, raw):
        action = raw["action"]
        operation = ACTIONS.get(action)
        if operation is None:
            refuse("action", "联调网关未提供该动作")
        if action in LOOKUP:
            return operation(db, peer, at, raw["body"], self.journal)
        incoming, found = self.find_result(db, peer, raw)
        if found:
            return json_value(found["result"])
        result = operation(db, peer, at, raw["body"], self.journal)
        db.execute("INSERT INTO idempotence VALUES(?,?,?,?,?)",
                   (peer.code, raw["reference"], incoming, json_bytes(result), at))
        self.journal.record(db, at, peer.code, "request-committed", peer.code + "/" + raw["reference"],
                            {"action": action, "incoming": incoming, "result_hash": digest(result)})
        if action in {"cancel-window", "stop-grant", "revoke-delegation"}:
            lifecycle.reap(db, at, self.journal)
        return result

    def dispatch(self, fingerprint, raw):
        value = frames.request(raw)
        error = None
        with self.db.transaction(write=True) as db:
            peer = directory.registered(db, fingerprint)
            at = business_time(db, self.clock(), update=True)
            lifecycle.reap(db, at, self.journal)
            try:
                with savepoint(db):
                    result = self.business(db, peer, at, value)
            except Refusal as failure:
                error = failure
        if error is not None:
            raise error
        return result

    def local(self, action, raw):
        if action not in LOCAL_ACTIONS:
            refuse("action", "没有对应的本机管理动作")
        if action in LOCAL_READ:
            with self.db.transaction() as db:
                return self.observe(db, action, raw)
        error = None
        with self.db.transaction(write=True) as db:
            at = business_time(db, self.clock(), update=True)
            swept = lifecycle.reap(db, at, self.journal)
            try:
                with savepoint(db):
                    result = self.local_update(db, at, action, raw, swept)
            except Refusal as failure:
                error = failure
        if error is not None:
            raise error
        return result

    def local_update(self, db, at, action, raw, swept):
        if action in directory.ACTIONS:
            result = directory.ACTIONS[action](db, at, raw, self.journal)
            lifecycle.reap(db, at, self.journal)
            return result
        if action == "replace-peer":
            result = renewal.exchange(db, at, raw, self.journal)
            lifecycle.reap(db, at, self.journal)
            return result
        if action == "sweep":
            object_value(raw)
            return swept
        if action == "claim":
            return lifecycle.claim(db, at, raw, self.journal)
        if action == "release-claim":
            return lifecycle.release_claim(db, at, raw, self.journal)
        return lifecycle.complete(db, at, raw, self.journal)

    def observe(self, db, action, raw):
        if action == "events":
            return self.journal.list(db, raw)
        if action == "statement":
            return self.journal.statement(db, raw)
        if action == "verify-statement":
            return self.journal.verify(db, raw)
        if action == "inspect":
            object_value(raw)
            return review.inspect(db, self.journal)
        if action == "clients":
            return renewal.directory_page(db, raw)
        if action == "credential-history":
            return renewal.history(db, raw)
        if action == "verify-receipt":
            return receipt.verify(db, raw, self.journal)
        if action == "trace-job":
            return monitor.trace(db, raw)
        now = business_time(db, self.clock())
        return monitor.console(db, now, raw)
