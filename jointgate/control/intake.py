"""合作方与两个复核岗位各自查看可办理的申请待办。"""

from ..values import choice, ident, integer, object_value
from . import approvals, directory

FILTERS = frozenset({"all", "unreviewed", "approved", "held", "ended"})


def visibility(peer):
    if peer.role == "partner":
        return "r.peer=?", (peer.code,)
    if peer.role == "steward":
        return "b.org=?", (peer.org,)
    directory.role(peer, "safety")
    return "b.org!=? AND p.org!=?", (peer.org, peer.org)


def query(peer, raw, at):
    object_value(raw, optional=("after", "limit", "state", "window"))
    state = choice(raw.get("state", "all"), FILTERS, "申请待办范围")
    after = ident(raw["after"], "申请页起点") if "after" in raw else ""
    size = integer(raw.get("limit", 25), "页长", 1, 60)
    scope, credentials = visibility(peer)
    where = ["r.code>?", f"({scope})"]
    parameters = [after, *credentials]
    if "window" in raw:
        where.append("r.slot=?")
        parameters.append(ident(raw["window"], "开放窗"))
    pending = ("r.state='pending' AND r.stopped IS NULL AND r.ends>? AND s.canceled IS NULL "
               "AND b.active=1 AND h.active=1 AND p.active=1 AND u.active=1")
    if state == "unreviewed":
        directory.role(peer, "steward", "safety")
        where += [pending, "NOT EXISTS (SELECT 1 FROM reviews v WHERE v.request=r.code AND v.kind=?)"]
        parameters += [at, peer.role]
    if state == "approved":
        where.append("r.state='approved'")
    if state == "held":
        where.append(pending)
        parameters.append(at)
    if state == "ended":
        where.append("r.state='denied' OR r.stopped IS NOT NULL OR r.ends<=? OR s.canceled IS NOT NULL "
                     "OR b.active=0 OR h.active=0 OR p.active=0 OR u.active=0")
        parameters.append(at)
    return where, parameters, size


def board(db, peer, now, raw, journal):
    where, parameters, limit = query(peer, raw, now)
    rows = db.execute(
        f"""SELECT r.code,r.peer,r.slot,r.operation,r.state,r.starts,r.ends,b.code AS bench,
                   (SELECT count(*) FROM reviews v WHERE v.request=r.code AND v.approved=1) AS votes
            FROM requests r JOIN slots s ON s.code=r.slot JOIN benches b ON b.code=s.bench
            JOIN peers p ON p.code=r.peer JOIN orgs u ON u.code=p.org JOIN orgs h ON h.code=b.org
            WHERE {' AND '.join('('+one+')' for one in where)} ORDER BY r.code LIMIT ?""",
        (*parameters, limit + 1),
    ).fetchall()
    display = []
    for item in rows[:limit]:
        grant = approvals.request(db, item["code"])
        display.append(dict(item) | {"block": approvals.base_issue(grant, now)})
    return {"items": display, "next": rows[limit-1]["code"] if len(rows) > limit else None}
