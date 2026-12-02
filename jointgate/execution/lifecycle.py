"""预留、工作围栏和中断回收采用可核对的持久转换。"""

import secrets

from ..control import approvals, delegations, limits
from ..values import digest, hexadecimal, ident, integer, json_bytes, json_value, object_value, refuse
from . import models

CLAIM_SECONDS = 15
MAX_ATTEMPTS = 3
ACTIVE = ("reserved", "working")
TERMINAL = ("done", "stopped", "expired", "failed")


def row(db, number):
    result = db.execute("SELECT * FROM jobs WHERE number=?", (integer(number, "办理号", 1),)).fetchone()
    if result is None:
        refuse("unknown", "没有可办理的联调操作")
    return result


def denied(grant, job, now, delegation=None):
    scope = approvals.base_issue(grant, now)
    if scope:
        return scope
    if delegation is not None:
        scope = delegations.active(delegation, now)
        if scope:
            return scope
    if job["deadline"] <= now:
        return "job_deadline"
    return None


def delegation_of(db, slot):
    if slot["delegation"] is None:
        return None
    return delegations.request(db, slot["delegation"])


def end_attempt(db, slot, now, outcome):
    updated = db.execute(
        "UPDATE attempts SET ended=?,outcome=? WHERE job=? AND generation=? AND ended IS NULL",
        (now, outcome, slot["number"], slot["attempts"]),
    ).rowcount
    if updated != 1:
        refuse("integrity", "执行代次缺少可关闭记录")


def transition(db, journal, now, slot, state, reason, actor="scheduler"):
    if slot["state"] == "working":
        end_attempt(db, slot, now, reason)
    db.execute("""UPDATE jobs SET state=?,changed=?,failure=?,worker=NULL,fence=NULL,claim_until=NULL
                  WHERE number=?""", (state, now, reason if state != "reserved" else None, slot["number"]))
    journal.record(db, now, actor, "job-transition", str(slot["number"]),
                   {"grant": slot["grant_code"], "from": slot["state"], "to": state, "reason": reason,
                    "attempts": slot["attempts"]})
    if state == "failed":
        db.execute("INSERT OR IGNORE INTO alerts(job,reason,opened) VALUES(?,?,?)",
                   (slot["number"], reason, now))


def reap(db, now, journal):
    stats = {"stopped": 0, "expired": 0, "requeued": 0, "failed": 0}
    active = db.execute("SELECT * FROM jobs WHERE state IN ('reserved','working') ORDER BY number").fetchall()
    grants, delegations_of = {}, {}
    for slot in active:
        code = slot["grant_code"]
        if code not in grants:
            grants[code] = approvals.request(db, code)
        delegated = slot["delegation"]
        if delegated is not None and delegated not in delegations_of:
            delegations_of[delegated] = delegations.request(db, delegated)
        reason = denied(grants[code], slot, now, delegations_of.get(delegated))
        if reason:
            state = "expired" if reason in {"job_deadline", "grant_time"} else "stopped"
            transition(db, journal, now, slot, state, reason)
            stats[state] += 1
        elif slot["state"] == "working" and slot["claim_until"] <= now:
            state = "reserved" if slot["attempts"] < MAX_ATTEMPTS else "failed"
            transition(db, journal, now, slot, state, "claim_expired")
            stats["requeued" if state == "reserved" else state] += 1
    return stats


def claim(db, now, raw, journal):
    object_value(raw, ("worker",), ("bench",))
    worker = ident(raw["worker"], "工作器")
    filters, args = ["j.state='reserved'","j.deadline>?"], [now]
    if "bench" in raw:
        filters.append("j.bench=?")
        args.append(ident(raw["bench"], "联调台"))
    target = db.execute(
        f"""SELECT j.*,b.adapter FROM jobs j JOIN benches b ON b.code=j.bench
            WHERE {' AND '.join(filters)} ORDER BY j.submitted,j.number LIMIT 1""", args,
    ).fetchone()
    if target is None:
        return {"claim": None}
    granted = approvals.request(db, target["grant_code"])
    delegating = delegation_of(db, target)
    if denied(granted, target, now, delegating):
        refuse("integrity", "待运行工作不符合当前资格")
    frozen = json_value(delegating["limits"] if delegating is not None else granted["limits"])
    args = json_value(target["args"])
    limits.authorize_args(target["operation"], frozen, args)
    generation = target["attempts"] + 1
    if generation > MAX_ATTEMPTS:
        refuse("integrity", "待运行工作的代次超出恢复上限")
    fence = secrets.token_hex(32)
    expires = min(now + CLAIM_SECONDS, target["deadline"])
    fence_hash = digest(fence)
    db.execute("""UPDATE jobs SET state='working',changed=?,attempts=?,worker=?,fence=?,claim_until=?
                  WHERE number=?""", (now, generation, worker, fence_hash, expires, target["number"]))
    db.execute("""INSERT INTO attempts(job,generation,worker,fence_hash,claimed,until) VALUES(?,?,?,?,?,?)""",
               (target["number"], generation, worker, fence_hash, now, expires))
    journal.record(db, now, worker, "job-claimed", str(target["number"]),
                   {"generation": generation, "until": expires, "fence_hash": fence_hash})
    return {"claim": {"job": target["number"], "generation": generation, "worker": worker,
                      "fence": fence, "claim_until": expires, "adapter": target["adapter"],
                      "operation": target["operation"], "args": args}}


def owned_fence(db, now, raw):
    slot = row(db, raw["job"])
    if (slot["state"] != "working" or slot["attempts"] != integer(raw["generation"], "工作代次", 1)
            or slot["worker"] != ident(raw["worker"]) or slot["fence"] != digest(hexadecimal(raw["fence"]))
            or now >= slot["claim_until"]):
        refuse("claim_stale", "执行接力已结束或转交，原工作结果不能提交")
    return slot


def release_claim(db, now, raw, journal):
    object_value(raw, ("job", "generation", "worker", "fence"))
    slot = owned_fence(db, now, raw)
    state = "reserved" if slot["attempts"] < MAX_ATTEMPTS else "failed"
    transition(db, journal, now, slot, state, "worker_yield", slot["worker"])
    return {"job": slot["number"], "state": state, "generation": slot["attempts"]}


def complete(db, now, raw, journal):
    object_value(raw, ("job", "generation", "worker", "fence", "result"))
    slot = owned_fence(db, now, raw)
    grant = approvals.request(db, slot["grant_code"])
    if denied(grant, slot, now, delegation_of(db, slot)):
        refuse("claim_stale", "原授权在结果提交前停止")
    args = json_value(slot["args"])
    frozen = json_value(delegation_of(db, slot)["limits"]) if slot["delegation"] is not None else json_value(grant["limits"])
    limits.authorize_args(slot["operation"], frozen, args)
    expected = models.evaluate(grant["adapter"], slot["operation"], args)
    if json_bytes(raw["result"]) != json_bytes(expected):
        refuse("result", "计算结果与预留合成模型不相符")
    end_attempt(db, slot, now, "done")
    db.execute("""UPDATE jobs SET state='done',changed=?,worker=NULL,fence=NULL,claim_until=NULL,result=?
                  WHERE number=?""", (now, json_bytes(expected), slot["number"]))
    journal.record(db, now, slot["worker"], "job-done", str(slot["number"]),
                   {"generation": slot["attempts"], "result_hash": digest(expected), "grant": slot["grant_code"],
                    "delegation": slot["delegation"]})
    return {"job": slot["number"], "state": "done", "result_hash": digest(expected)}


def abort(db, peer, now, raw, journal):
    object_value(raw, ("job",))
    slot = row(db, raw["job"])
    if slot["peer"] != peer.code:
        refuse("unknown", "没有可办理的联调操作")
    if slot["state"] in TERMINAL:
        return {"job": slot["number"], "state": slot["state"], "changed": False}
    transition(db, journal, now, slot, "stopped", "partner_canceled", peer.code)
    return {"job": slot["number"], "state": "stopped", "changed": True}
