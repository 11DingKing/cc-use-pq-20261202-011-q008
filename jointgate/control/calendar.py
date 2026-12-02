"""资源方发布联调开放窗，合作方只看到可办理的范围。"""

from ..execution.models import supported
from ..values import choice, ident, integer, json_bytes, json_value, object_value, refuse, unique
from . import directory, limits

DAY = 86400


def brief(row):
    return {key: row[key] for key in ("code", "bench", "starts", "ends", "quota", "revision", "canceled")} | {
        "operations": json_value(row["operations"]), "limits": json_value(row["limits"])
    }


def window(db, code):
    row = db.execute("""SELECT s.*,b.org,b.adapter,b.active AS bench_active,o.active AS org_active,b.parallel
                        FROM slots s JOIN benches b ON b.code=s.bench JOIN orgs o ON o.code=b.org
                        WHERE s.code=?""", (ident(code, "开放窗"),)).fetchone()
    if row is None:
        refuse("unknown", "没有可用开放窗")
    return row


def hosted(peer, target):
    directory.role(peer, "steward")
    if peer.org != target["org"]:
        refuse("unknown", "没有可办理的开放窗")


def open_window(db, peer, now, raw, journal):
    object_value(raw, ("window", "bench", "starts", "ends", "operations", "quota"), ("limits",))
    target = directory.bench(db, raw["bench"])
    hosted(peer, target)
    if not target["active"] or not target["org_active"]:
        refuse("closed", "资源方或联调台已停用")
    code = ident(raw["window"], "开放窗")
    starts = integer(raw["starts"], "开始时刻", now, now + 20 * DAY)
    ends = integer(raw["ends"], "结束时刻", starts + 1, starts + 3 * DAY)
    operations = unique(raw["operations"], lambda op: choice(op, supported(target["adapter"]), "联调操作"))
    quota = integer(raw["quota"], "单项申请额度", 1, 100)
    declared = limits.create(raw.get("limits", {}), operations)
    conflicting = db.execute(
        "SELECT operations FROM slots WHERE bench=? AND canceled IS NULL AND starts<? AND ends>?",
        (target["code"], ends, starts),
    )
    if any(set(json_value(row["operations"])) & set(operations) for row in conflicting):
        refuse("overlap", "同一联调台的同一操作不能有重叠开放窗")
    stored = db.execute(
        "INSERT OR IGNORE INTO slots(code,bench,starts,ends,operations,limits,quota,created) VALUES(?,?,?,?,?,?,?,?)",
        (code, target["code"], starts, ends, json_bytes(operations), json_bytes(declared), quota, now),
    ).rowcount
    if not stored:
        refuse("exists", "开放窗标识已存在")
    facts = {"bench": target["code"], "starts": starts, "ends": ends, "operations": operations, "quota": quota, "limits": declared}
    journal.record(db, now, peer.code, "window-opened", code, facts)
    return {"window": code, "revision": 1} | facts


def cancel(db, peer, now, raw, journal):
    from ..values import human
    object_value(raw, ("window", "reason"))
    row = window(db, raw["window"])
    hosted(peer, row)
    reason = human(raw["reason"])
    if row["canceled"] is not None:
        return {"window": row["code"], "changed": False, "revision": row["revision"]}
    revision = row["revision"] + 1
    db.execute("UPDATE slots SET canceled=?,revision=? WHERE code=?", (now, revision, row["code"]))
    journal.record(db, now, peer.code, "window-canceled", row["code"], {"reason": reason, "revision": revision})
    return {"window": row["code"], "changed": True, "revision": revision}


def listing(db, peer, now, raw, journal):
    from ..values import result_page
    object_value(raw, optional=("after", "limit", "bench"))
    after = ident(raw["after"]) if "after" in raw else ""
    limit = integer(raw.get("limit", 20), "页长", 1, 60)
    filters = ["s.code>?", "s.ends>?", "s.canceled IS NULL", "b.active=1", "o.active=1"]
    values = [after, now]
    if peer.role == "steward":
        filters.append("b.org=?")
        values.append(peer.org)
    if "bench" in raw:
        filters.append("s.bench=?")
        values.append(ident(raw["bench"]))
    rows = db.execute(
        f"""SELECT s.*,b.title FROM slots s JOIN benches b ON b.code=s.bench JOIN orgs o ON o.code=b.org
            WHERE {' AND '.join(filters)} ORDER BY s.code LIMIT ?""", (*values, limit + 1),
    ).fetchall()
    result = result_page(rows, limit, "code")
    result["items"] = [brief(row) | {"title": row["title"]} for row in result["items"]]
    return result
