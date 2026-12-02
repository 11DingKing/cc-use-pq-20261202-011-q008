"""已办操作的限披露签章回执，与原始结果的读取权分开。"""

from ..values import integer, matches, object_value, refuse, seal
from ..control import approvals, directory
from . import lifecycle

PURPOSE = "settled-receipt"


def event(db, job):
    return db.execute(
        """SELECT ordinal,at,digest FROM journal WHERE subject=? AND
           kind IN ('job-done','job-transition') ORDER BY ordinal DESC LIMIT 1""",
        (str(job["number"]),),
    ).fetchone()


def body(db, job):
    if job["state"] not in lifecycle.TERMINAL:
        refuse("receipt_pending", "操作尚无最终处置，不能开具回执")
    closed = event(db, job)
    if closed is None or closed["at"] != job["changed"]:
        refuse("integrity", "操作缺少对应的处置链路")
    return {"format": 1, "job": job["number"], "grant": job["grant_code"], "owner": job["peer"],
            "operation": job["operation"], "status": job["state"], "processed": closed["at"],
            "event": closed["ordinal"], "event_binding": closed["digest"]}


def issue(db, peer, now, raw, journal):
    object_value(raw, ("job",))
    job = lifecycle.row(db, raw["job"])
    grant = approvals.request(db, job["grant_code"])
    if peer.code != job["peer"]:
        directory.role(peer, "steward", "safety")
        approvals.viewer(peer, grant)
    values = body(db, job)
    return {"receipt": values, "signature": seal(journal.key, PURPOSE, values)}


def verify(db, raw, journal):
    object_value(raw, ("receipt", "signature"))
    values = object_value(raw["receipt"], ("format", "job", "grant", "owner", "operation", "status", "processed",
                                             "event", "event_binding"))
    integer(values["format"], "格式", 1, 1)
    number = integer(values["job"], "办理号", 1)
    if not matches(seal(journal.key, PURPOSE, values), raw["signature"]):
        return {"valid": False, "reason": "signature"}
    found = db.execute("SELECT * FROM jobs WHERE number=?", (number,)).fetchone()
    if found is None or found["state"] not in lifecycle.TERMINAL or body(db, found) != values:
        return {"valid": False, "reason": "scope"}
    checked = journal.check(db, values["event"])
    if not checked["ok"] or checked["head"] != values["event_binding"]:
        return {"valid": False, "reason": "journal"}
    return {"valid": True, "job": number, "status": values["status"], "processed": values["processed"]}
