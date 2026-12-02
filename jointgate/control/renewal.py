"""证书交接给同机构同岗位的新登记，既有授权保持归属于原主体。"""

from ..values import hexadecimal, human, ident, integer, object_value, refuse
from . import directory


def exchange(db, now, raw, journal):
    object_value(raw, ("prior", "replacement", "fingerprint", "reason"))
    before = directory.actor_row(db, raw["prior"])
    if not before or not before["active"] or not before["org_active"]:
        refuse("identity", "只能替换仍有效的登记")
    successor = ident(raw["replacement"], "新客户端")
    reason = human(raw["reason"])
    credential = hexadecimal(raw["fingerprint"])
    fresh = directory.add_peer(db, now, {"peer": successor, "org": before["org"], "role": before["role"],
                                         "fingerprint": credential}, journal)
    directory.stop_peer(db, now, {"peer": before["code"], "reason": reason}, journal)
    db.execute("INSERT INTO replacements(prior,successor,at,reason) VALUES(?,?,?,?)",
               (before["code"], successor, now, reason))
    facts = {"replacement": successor, "at": now, "org": before["org"], "role": before["role"], "reason": reason}
    journal.record(db, now, "operator", "peer-replaced", before["code"], facts)
    return {"prior": before["code"], "registration": fresh, "at": now}


def filters(raw):
    object_value(raw, optional=("after", "limit", "org", "state"))
    after = ident(raw["after"]) if "after" in raw else ""
    limit = integer(raw.get("limit", 20), "页长", 1, 80)
    where, params = ["p.code>?"], [after]
    if "org" in raw:
        where.append("p.org=?")
        params.append(ident(raw["org"]))
    if "state" in raw:
        from ..values import choice
        state = choice(raw["state"], {"active", "closed"}, "登记范围")
        where.append("(p.active=1 AND o.active=1)" if state == "active" else "(p.active=0 OR o.active=0)")
    return where, params, limit


def directory_page(db, raw):
    where, params, limit = filters(raw)
    rows = db.execute(
        f"""SELECT p.code,p.org,p.role,p.enrolled,p.disabled,p.active,o.active AS org_active,o.closed,
                   x.successor,y.prior
            FROM peers p JOIN orgs o ON o.code=p.org
            LEFT JOIN replacements x ON x.prior=p.code LEFT JOIN replacements y ON y.successor=p.code
            WHERE {' AND '.join(where)} ORDER BY p.code LIMIT ?""",
        (*params, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        fields = dict(row)
        fields["usable"] = bool(fields.pop("active") and fields["org_active"])
        fields["org_active"] = bool(fields["org_active"])
        items.append(fields)
    return {"items": items, "next": items[-1]["code"] if len(rows) > limit else None}


def history(db, raw):
    object_value(raw, ("peer",))
    peer = directory.actor_row(db, raw["peer"])
    if not peer:
        refuse("unknown", "无可查登记")
    current = peer["code"]
    walked = {current}
    before = []
    after = []
    while True:
        found = db.execute("SELECT * FROM replacements WHERE successor=?", (current,)).fetchone()
        if not found:
            break
        current = found["prior"]
        if current in walked:
            refuse("integrity", "证书更替记录出现循环")
        before.append(dict(found))
        walked.add(current)
    current = peer["code"]
    while True:
        found = db.execute("SELECT * FROM replacements WHERE prior=?", (current,)).fetchone()
        if not found:
            break
        current = found["successor"]
        if current in walked:
            refuse("integrity", "证书更替记录出现循环")
        after.append(dict(found))
        walked.add(current)
    return {"peer": peer["code"], "org": peer["org"], "role": peer["role"], "lineage": before[::-1] + after}
