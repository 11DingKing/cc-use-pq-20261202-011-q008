"""企业从已批准申请中委托厂商，资源方确认厂商、参数和期限。"""

from ..values import digest, human, ident, integer, json_bytes, json_value, object_value, refuse
from . import approvals, directory, limits

PENDING, ACTIVE, REVOKED = "pending", "active", "revoked"
STATES = (PENDING, ACTIVE, REVOKED)


def request(db, code):
    row = db.execute(
        """SELECT d.*,r.peer AS grant_peer,r.state AS grant_state,r.stopped AS grant_stopped,
                  r.operation AS grant_operation,r.limits AS grant_limits,r.slot AS grant_slot,
                  r.slot_revision AS grant_slot_revision,r.starts AS grant_starts,r.ends AS grant_ends,
                  b.org AS bench_org,b.adapter,p.org AS vendor_org,p.active AS vendor_active,
                  u.active AS vendor_org_active,a.org AS partner_org
           FROM delegations d JOIN requests r ON r.code=d.grant_code
           JOIN slots s ON s.code=r.slot JOIN benches b ON b.code=s.bench
           JOIN peers p ON p.code=d.vendor JOIN orgs u ON u.code=p.org
           JOIN peers a ON a.code=d.partner
           WHERE d.code=?""", (ident(code, "委托"),),
    ).fetchone()
    if row is None:
        refuse("unknown", "没有可办理的委托")
    return row


def viewer(peer, row):
    if peer.code in {row["partner"], row["vendor"]}:
        return
    if peer.role == "steward" and peer.org == row["bench_org"]:
        return
    if peer.role == "safety" and peer.org not in {row["bench_org"], row["partner_org"], row["vendor_org"]}:
        return
    refuse("unknown", "没有可办理的委托")


def active(row, now):
    """委托自身是否仍允许厂商执行；不改变原申请对企业的效力。"""
    if row["state"] != ACTIVE or row["revoked"] is not None:
        return "delegation_closed"
    if not row["vendor_active"] or not row["vendor_org_active"]:
        return "vendor_closed"
    if now >= row["ends"]:
        return "delegation_time"
    return None


def frozen(row):
    return json_value(row["limits"])


def authorize(db, row, now):
    reason = active(row, now)
    if reason:
        refuse(reason, "委托在当前时刻不允许厂商继续办理")
    approvals.authorize(approvals.request(db, row["grant_code"]), now)


def scoped(db, grant, raw, now):
    """把企业提出的厂商、参数和期限限制在原批准范围内。"""
    if "starts" in raw:
        refuse("value", "委托自提出时生效，不能另行指定开始时刻")
    vendor = directory.actor_row(db, raw["vendor"])
    if not vendor or not vendor["active"] or not vendor["org_active"]:
        refuse("unknown", "没有可受托的厂商登记")
    if vendor["role"] != "partner" or vendor["org"] in {grant["requester_org"], grant["bench_org"]}:
        refuse("vendor", "受托厂商须是原申请与资源机构以外的独立合作方")
    if vendor["code"] == grant["peer"]:
        refuse("vendor", "原合作方不能把工作委托给自己")
    operation = ident(raw["operation"], "操作")
    if operation != grant["operation"]:
        refuse("scope", "委托不能改变原申请的操作")
    chosen = limits.narrow(operation, json_value(grant["limits"]), raw["limits"])
    ends = integer(raw["ends"], "委托截止", now + 1, grant["ends"])
    purpose = human(raw["purpose"], "委托用途")
    return {"vendor": vendor["code"], "operation": operation, "limits": chosen,
            "ends": ends, "purpose": purpose}


def propose(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, ("delegation", "grant", "vendor", "operation", "limits", "ends", "purpose"))
    code = ident(raw["delegation"], "委托")
    grant = approvals.request(db, raw["grant"])
    if grant["peer"] != peer.code:
        refuse("unknown", "没有可委托的联调申请")
    approvals.authorize(grant, now)
    chosen = scoped(db, grant, raw, now)
    stored = db.execute(
        """INSERT OR IGNORE INTO delegations(code,grant_code,partner,vendor,operation,limits,purpose,
                                             proposed,ends,state)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (code, grant["code"], peer.code, chosen["vendor"], chosen["operation"], json_bytes(chosen["limits"]),
         chosen["purpose"], now, chosen["ends"], PENDING),
    ).rowcount
    if not stored:
        refuse("exists", "委托标识已使用")
    facts = {"grant": grant["code"], "vendor": chosen["vendor"], "operation": chosen["operation"],
             "limits": chosen["limits"], "starts": now, "ends": chosen["ends"],
             "purpose_hash": digest(chosen["purpose"])}
    journal.record(db, now, peer.code, "delegation-proposed", code, facts)
    return {"delegation": code, "state": PENDING} | {k: v for k, v in facts.items() if k != "purpose_hash"}


def review(db, peer, now, raw, journal):
    object_value(raw, ("delegation", "approved", "vendor", "limits", "ends", "note"))
    row = request(db, raw["delegation"])
    directory.role(peer, "steward")
    if peer.org != row["bench_org"]:
        refuse("unknown", "没有可确认的委托")
    from ..values import flag
    approved, note = flag(raw["approved"]), human(raw["note"])
    if row["state"] != PENDING or row["revoked"] is not None:
        refuse("review_state", "该委托已不能继续确认")
    if not approved:
        db.execute("UPDATE delegations SET state=?,confirmed=?,reviewer=?,reason=? WHERE code=?",
                   (REVOKED, now, peer.code, note, row["code"]))
        journal.record(db, now, peer.code, "delegation-confirmed", row["code"],
                       {"approved": False, "note_hash": digest(note)})
        return {"delegation": row["code"], "state": REVOKED, "approved": False}
    grant = approvals.request(db, row["grant_code"])
    approvals.authorize(grant, now)
    vendor = ident(raw["vendor"], "受托厂商")
    chosen = limits.narrow(row["operation"], json_value(grant["limits"]), raw["limits"])
    ends = integer(raw["ends"], "委托截止", row["proposed"] + 1, grant["ends"])
    if (vendor, chosen, ends) != (row["vendor"], frozen(row), row["ends"]):
        refuse("delegation_terms", "确认内容须与提出的厂商、参数和期限一致")
    if now >= row["ends"]:
        refuse("delegation_time", "委托期限已过，不能再确认")
    db.execute("UPDATE delegations SET state=?,confirmed=?,reviewer=? WHERE code=?",
               (ACTIVE, now, peer.code, row["code"]))
    facts = {"approved": True, "vendor": vendor, "limits": chosen, "ends": ends, "note_hash": digest(note)}
    journal.record(db, now, peer.code, "delegation-confirmed", row["code"], facts)
    return {"delegation": row["code"], "state": ACTIVE, "approved": True,
            "vendor": vendor, "limits": chosen, "ends": ends}


def revoke(db, peer, now, raw, journal):
    object_value(raw, ("delegation", "reason"))
    row = request(db, raw["delegation"])
    viewer(peer, row)
    if peer.code != row["partner"] and not (peer.role == "steward" and peer.org == row["bench_org"]):
        refuse("role", "只有原合作方或资源方可以取消委托")
    reason = human(raw["reason"])
    if row["revoked"] is not None:
        return {"delegation": row["code"], "state": row["state"], "changed": False}
    db.execute("UPDATE delegations SET state=?,revoked=?,reason=? WHERE code=?",
               (REVOKED, now, reason, row["code"]))
    journal.record(db, now, peer.code, "delegation-revoked", row["code"], {"reason": reason})
    return {"delegation": row["code"], "state": REVOKED, "changed": True}


def view(db, peer, now, raw, journal):
    object_value(raw, ("delegation",))
    row = request(db, raw["delegation"])
    viewer(peer, row)
    keys = ("code", "grant_code", "partner", "vendor", "operation", "purpose",
            "proposed", "ends", "state", "confirmed", "reviewer", "revoked")
    charge, = db.execute("SELECT count(*) FROM jobs WHERE grant_code=?", (row["grant_code"],)).fetchone()
    used, = db.execute("SELECT count(*) FROM jobs WHERE delegation=?", (row["code"],)).fetchone()
    quota = approvals.request(db, row["grant_code"])["quota"]
    return {key: row[key] for key in keys} | {
        "block": active(row, now), "limits": frozen(row),
        "grant_quota": quota, "recorded_calls": charge, "delegated_calls": used,
        "remaining": max(0, quota - charge),
    }


FILTERS = frozenset({"all", "pending", "active", "revoked"})


def listing(db, peer, now, raw, journal):
    object_value(raw, optional=("after", "limit", "state", "grant"))
    from ..values import choice, cursor, result_page
    state = choice(raw.get("state", "all"), FILTERS, "委托范围")
    after, size = cursor(raw, 20, 60)
    where, values = ["d.code>?"], [after]
    if peer.role == "steward":
        where += ["b.org=?"]
        values.append(peer.org)
    elif peer.role == "partner":
        where += ["(d.partner=? OR d.vendor=?)"]
        values += [peer.code, peer.code]
    else:
        directory.role(peer, "safety")
        where += ["b.org!=? AND d.vendor NOT IN (SELECT code FROM peers WHERE org=?)"]
        values += [peer.org, peer.org]
    if state != "all":
        where.append("d.state=?")
        values.append(state)
    if "grant" in raw:
        where.append("d.grant_code=?")
        values.append(ident(raw["grant"]))
    rows = db.execute(
        f"""SELECT d.code,d.grant_code,d.partner,d.vendor,d.operation,d.limits,d.purpose,
                   d.proposed,d.ends,d.state,d.confirmed,d.reviewer,d.revoked
            FROM delegations d JOIN requests r ON r.code=d.grant_code
            JOIN slots s ON s.code=r.slot JOIN benches b ON b.code=s.bench
            WHERE {' AND '.join(where)} ORDER BY d.code LIMIT ?""",
        (*values, size + 1),
    ).fetchall()
    result = result_page(rows, size, "code")
    result["items"] = [dict(row) | {"limits": json_value(row["limits"])} for row in result["items"]]
    return result
