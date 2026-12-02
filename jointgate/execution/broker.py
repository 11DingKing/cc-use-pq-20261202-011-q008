"""受权操作受理、额度扣除及结果披露。"""

from ..control import approvals, directory, limits, tickets
from ..values import choice, cursor, digest, ident, json_bytes, json_value, object_value, refuse
from . import lifecycle, models


def public(row):
    return {name: row[name] for name in ("number", "call", "grant_code", "bench", "operation",
                                        "state", "submitted", "deadline", "changed", "attempts", "failure")}


def admission(db, peer, now, raw, journal):
    object_value(raw, ("capability", "call", "args"))
    signed, grant = tickets.checked(db, peer, now, raw["capability"], journal)
    call = ident(raw["call"], "操作请求")
    args = models.normalize(grant["adapter"], grant["operation"], raw["args"])
    limits.authorize_args(grant["operation"], json_value(grant["limits"]), args)
    fingerprint = digest(args)
    old = db.execute("SELECT * FROM jobs WHERE peer=? AND call=?", (peer.code, call)).fetchone()
    if old is not None:
        if (grant["code"], fingerprint) != (old["grant_code"], old["args_hash"]):
            refuse("call_conflict", "请求标识已绑定其他办理或输入")
        return public(old) | {"repeated": True}
    charge, = db.execute("SELECT count(*) FROM jobs WHERE grant_code=?", (grant["code"],)).fetchone()
    if charge >= grant["quota"]:
        refuse("quota", "已用完该联调申请确认的额度")
    holding, = db.execute("SELECT count(*) FROM jobs WHERE bench=? AND state IN ('reserved','working')",
                          (grant["bench"],)).fetchone()
    if holding >= grant["parallel"]:
        refuse("capacity", "联调台当前没有可预留位置")
    deadline = min(grant["ends"], signed["until"])
    insert = db.execute(
        """INSERT INTO jobs(peer,call,grant_code,ticket,bench,operation,args,args_hash,state,submitted,deadline,changed)
           VALUES(?,?,?,?,?,?,?,?,'reserved',?,?,?)""",
        (peer.code, call, grant["code"], signed["nonce"], grant["bench"], grant["operation"],
         json_bytes(args), fingerprint, now, deadline, now),
    )
    journal.record(db, now, peer.code, "job-reserved", str(insert.lastrowid),
                   {"grant": grant["code"], "ticket": signed["nonce"], "args_hash": fingerprint,
                    "deadline": deadline, "call": call})
    return public(lifecycle.row(db, insert.lastrowid)) | {"repeated": False}


def own(db, peer, number):
    slot = lifecycle.row(db, number)
    if slot["peer"] != peer.code:
        refuse("unknown", "没有可办理的联调操作")
    return slot


def status(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, ("job",))
    return public(own(db, peer, raw["job"]))


def result(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, ("job",))
    slot = own(db, peer, raw["job"])
    grant = approvals.request(db, slot["grant_code"])
    approvals.authorize(grant, now)
    if slot["state"] != "done":
        refuse("result_pending", "联调操作未提交有效结果")
    return {"job": slot["number"], "data": json_value(slot["result"])}


def listing(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, optional=("after", "limit", "grant", "state"))
    after, size = cursor(raw, 20, 50)
    where, values = ["peer=?", "number>?"], [peer.code, after]
    if "grant" in raw:
        where.append("grant_code=?")
        values.append(ident(raw["grant"]))
    if "state" in raw:
        where.append("state=?")
        values.append(choice(raw["state"], lifecycle.ACTIVE + lifecycle.TERMINAL, "操作状态"))
    rows = db.execute(f"SELECT * FROM jobs WHERE {' AND '.join(where)} ORDER BY number LIMIT ?",
                      (*values, size + 1)).fetchall()
    return {"items": [public(slot) for slot in rows[:size]],
            "next": rows[size - 1]["number"] if len(rows) > size else None}
