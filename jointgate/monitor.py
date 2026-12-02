"""值班席查看哪些位置被占，哪些接力已经需要回收。"""

from .control import approvals, delegations
from .execution import broker, lifecycle
from .values import ident, integer, json_value, object_value


def queue_for(db, bench, at):
    candidates = db.execute("SELECT * FROM jobs WHERE bench=? AND state IN ('reserved','working') ORDER BY number",
                            (bench["code"],)).fetchall()
    result = {"working": 0, "waiting": 0, "needs_sweep": 0, "requeues_after_sweep": 0}
    until = []
    for one in candidates:
        grant = approvals.request(db, one["grant_code"])
        delegated = lifecycle.delegation_of(db, one)
        if lifecycle.denied(grant, one, at, delegated):
            result["needs_sweep"] += 1
        elif one["claim_until"] is not None and one["claim_until"] <= at:
            result["needs_sweep"] += 1
            if one["attempts"] < lifecycle.MAX_ATTEMPTS:
                result["requeues_after_sweep"] += 1
                until.append(one["deadline"])
        elif one["state"] == "working":
            result["working"] += 1
            until.append(one["claim_until"])
        else:
            result["waiting"] += 1
            until.append(one["deadline"])
    capacity = bench["parallel"] if bench["active"] and bench["org_active"] else 0
    occupied = result["working"] + result["waiting"] + result["requeues_after_sweep"]
    result["available_after_sweep"] = max(0, capacity - occupied)
    return result | {"next_due": min(until) if until else None}


def availability(db, code, at):
    rows = db.execute(
        """SELECT r.*, (SELECT count(*) FROM jobs j WHERE j.grant_code=r.code) AS reserved
           FROM requests r JOIN slots s ON s.code=r.slot
           WHERE s.bench=? AND r.state='approved' AND r.ends>?
           ORDER BY r.ends,r.code LIMIT 101""", (code, at),
    ).fetchall()
    result = []
    for row in rows[:100]:
        grant = approvals.request(db, row["code"])
        left = row["quota"] - row["reserved"]
        result.append({"grant": row["code"], "starts": row["starts"], "ends": row["ends"],
                       "blocked": approvals.base_issue(grant, at), "left": left,
                       "delegations": db.execute(
                           "SELECT count(*) FROM delegations WHERE grant_code=? AND state='active'",
                           (row["code"],)).fetchone()[0]})
    return {"grants": result, "truncated": len(rows) > 100}


def console(db, now, raw):
    object_value(raw, optional=("after", "limit", "bench"))
    after = ident(raw["after"], "台号起点") if "after" in raw else ""
    limit = integer(raw.get("limit", 20), "页长", 1, 40)
    conditions, args = ["b.code>?"], [after]
    if "bench" in raw:
        conditions.append("b.code=?")
        args.append(ident(raw["bench"], "联调台"))
    rows = db.execute(
        f"""SELECT b.*,o.active AS org_active FROM benches b JOIN orgs o ON o.code=b.org
            WHERE {' AND '.join(conditions)} ORDER BY b.code LIMIT ?""", (*args, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        note = {"bench": row["code"], "org": row["org"], "adapter": row["adapter"], "limit": row["parallel"],
                "open": bool(row["active"] and row["org_active"])}
        items.append(note | queue_for(db, row, now) | availability(db, row["code"], now))
    return {"at": now, "items": items, "next": rows[limit - 1]["code"] if len(rows) > limit else None}


def trace(db, raw):
    object_value(raw, ("job",))
    job = lifecycle.row(db, raw["job"])
    operations = db.execute("""SELECT ordinal,at,actor,kind,facts FROM journal WHERE subject=?
                               AND kind IN ('job-reserved','job-transition','job-claimed','job-done')
                               ORDER BY ordinal""", (str(job["number"]),)).fetchall()
    attempts = db.execute("""SELECT generation,worker,claimed,until,ended,outcome FROM attempts
                             WHERE job=? ORDER BY generation""", (job["number"],)).fetchall()
    receipt = db.execute("SELECT nonce,issued,until,fingerprint,delegation FROM tickets WHERE nonce=?",
                         (job["ticket"],)).fetchone()
    alerts = db.execute("SELECT ordinal,reason,opened,assigned,resolved FROM alerts WHERE job=? ORDER BY ordinal",
                        (job["number"],)).fetchall()
    return {"job": broker.public(job), "input_hash": job["args_hash"], "ticket": dict(receipt),
            "attempts": [dict(row) for row in attempts], "alerts": [dict(row) for row in alerts],
            "events": [dict(row) | {"facts": json_value(row["facts"])} for row in operations]}
