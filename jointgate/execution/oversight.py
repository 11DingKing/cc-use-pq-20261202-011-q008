"""工作恢复告警的领办及实际处置记录。"""

from ..control import approvals, delegations, directory
from ..values import choice, cursor, human, integer, object_value, refuse
from . import lifecycle


def incident(db, number):
    row = db.execute("SELECT * FROM alerts WHERE ordinal=?",
                     (integer(number, "告警序号", 1),)).fetchone()
    if not row:
        refuse("unknown", "没有可办理的工作告警")
    return row


def permitted(db, peer, issue):
    directory.role(peer, "safety")
    job = lifecycle.row(db, issue["job"])
    grant = approvals.request(db, job["grant_code"])
    if job["delegation"] is not None:
        delegations.viewer(peer, delegations.request(db, job["delegation"]))
    else:
        approvals.viewer(peer, grant)
    return job


def listing(db, peer, now, raw, journal):
    directory.role(peer, "safety")
    object_value(raw, optional=("after", "limit", "state"))
    after, size = cursor(raw, 20, 40)
    state = choice(raw.get("state", "open"), {"open", "resolved", "all"}, "告警状态")
    rows = db.execute("""SELECT a.* FROM alerts a JOIN jobs j ON j.number=a.job
                         JOIN benches b ON b.code=j.bench JOIN peers p ON p.code=j.peer
                         WHERE a.ordinal>? AND b.org!=? AND p.org!=?
                           AND (?='all' OR (?='open' AND a.resolved IS NULL) OR (?='resolved' AND a.resolved IS NOT NULL))
                         ORDER BY a.ordinal LIMIT ?""",
                      (after, peer.org, peer.org, state, state, state, size + 1)).fetchall()
    return {"items": [dict(row) for row in rows[:size]], "next": rows[size-1]["ordinal"] if len(rows) > size else None}


def assign(db, peer, now, raw, journal):
    object_value(raw, ("alert",))
    issue = incident(db, raw["alert"])
    job = permitted(db, peer, issue)
    if issue["resolved"] is not None:
        refuse("alert_closed", "工作告警已办结")
    if issue["assigned"] is not None and issue["assigned"] != peer.code:
        refuse("alert_busy", "告警已由另一安全复核员领办")
    changed = issue["assigned"] is None
    if changed:
        db.execute("UPDATE alerts SET assigned=? WHERE ordinal=?", (peer.code, issue["ordinal"]))
        journal.record(db, now, peer.code, "alert-assigned", str(issue["ordinal"]), {"job": job["number"]})
    return {"alert": issue["ordinal"], "assigned": peer.code, "changed": changed}


def resolve(db, peer, now, raw, journal):
    object_value(raw, ("alert", "note"))
    issue = incident(db, raw["alert"])
    job = permitted(db, peer, issue)
    summary = human(raw["note"], "处置说明")
    if issue["assigned"] != peer.code:
        refuse("alert_assignee", "需先领办该项告警")
    if issue["resolved"] is not None:
        if issue["resolution"] != summary:
            refuse("alert_closed", "已完成处置不能覆盖")
        return {"alert": issue["ordinal"], "resolved": issue["resolved"], "changed": False}
    db.execute("UPDATE alerts SET resolution=?,resolved=? WHERE ordinal=?", (summary, now, issue["ordinal"]))
    journal.record(db, now, peer.code, "alert-resolved", str(issue["ordinal"]), {"job": job["number"], "note": summary})
    return {"alert": issue["ordinal"], "resolved": now, "changed": True}
