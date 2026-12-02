"""维护合作单位、证书登记和联调台的可信身份。"""

from dataclasses import dataclass

from ..values import choice, hexadecimal, human, ident, integer, object_value, refuse

ROLES = frozenset({"partner", "steward", "safety"})
ADAPTERS = frozenset({"sample-cell", "cycle-model"})


@dataclass(frozen=True)
class Peer:
    code: str
    org: str
    role: str
    fingerprint: str


def role(peer, *allowed):
    if peer.role not in allowed:
        refuse("role", "当前证书的角色不能办理此事")


def registered(db, fingerprint):
    data = db.execute("""SELECT p.code,p.org,p.role,p.fingerprint FROM peers p JOIN orgs o ON o.code=p.org
                         WHERE p.fingerprint=? AND p.active=1 AND o.active=1""",
                      (hexadecimal(fingerprint),)).fetchone()
    if data is None:
        refuse("identity", "证书未登记或身份已停用")
    return Peer(**dict(data))


def actor_row(db, code):
    return db.execute("SELECT p.*,o.active AS org_active FROM peers p JOIN orgs o ON o.code=p.org WHERE p.code=?",
                      (ident(code),)).fetchone()


def bench(db, code):
    row = db.execute("""SELECT b.*,o.active AS org_active FROM benches b JOIN orgs o ON o.code=b.org WHERE b.code=?""",
                     (ident(code, "联调台"),)).fetchone()
    if row is None:
        refuse("unknown", "没有可用联调台")
    return row


def active_org(db, code):
    row = db.execute("SELECT * FROM orgs WHERE code=? AND active=1", (ident(code, "机构"),)).fetchone()
    if not row:
        refuse("unknown", "没有可用机构")
    return row


def add_org(db, now, raw, journal):
    object_value(raw, ("org", "label"))
    code, label = ident(raw["org"]), human(raw["label"], "机构简称")
    new = db.execute("INSERT OR IGNORE INTO orgs(code,label,opened) VALUES(?,?,?)", (code, label, now)).rowcount
    if not new:
        refuse("exists", "机构标识已登记")
    journal.record(db, now, "operator", "org-opened", code, {"label": label})
    return {"org": code, "active": True}


def add_peer(db, now, raw, journal):
    object_value(raw, ("peer", "org", "role", "fingerprint"))
    org = active_org(db, raw["org"])["code"]
    code = ident(raw["peer"], "客户端")
    privilege, fingerprint = choice(raw["role"], ROLES, "角色"), hexadecimal(raw["fingerprint"])
    created = db.execute(
        "INSERT OR IGNORE INTO peers(code,org,role,fingerprint,enrolled) VALUES(?,?,?,?,?)",
        (code, org, privilege, fingerprint, now),
    ).rowcount
    if not created:
        refuse("exists", "客户端或证书摘要已登记")
    journal.record(db, now, "operator", "peer-enrolled", code, {"org": org, "role": privilege, "cert": fingerprint})
    return {"peer": code, "org": org, "role": privilege}


def add_bench(db, now, raw, journal):
    object_value(raw, ("bench", "org", "adapter", "title", "parallel"))
    code = ident(raw["bench"], "联调台")
    owner = active_org(db, raw["org"])["code"]
    adapter = choice(raw["adapter"], ADAPTERS, "模拟器")
    title, limit = human(raw["title"], "联调台标题", 100), integer(raw["parallel"], "并行占位", 1, 20)
    count = db.execute("INSERT OR IGNORE INTO benches(code,org,adapter,title,parallel,enrolled) VALUES(?,?,?,?,?,?)",
                       (code, owner, adapter, title, limit, now)).rowcount
    if not count:
        refuse("exists", "联调台标识已登记")
    journal.record(db, now, "operator", "bench-enrolled", code,
                   {"org": owner, "adapter": adapter, "parallel": limit, "title": title})
    return {"bench": code, "parallel": limit}


def stop_org(db, now, raw, journal):
    object_value(raw, ("org", "reason"))
    code, reason = ident(raw["org"], "机构"), human(raw["reason"])
    count = db.execute("UPDATE orgs SET active=0,closed=? WHERE code=? AND active=1", (now, code)).rowcount
    if count:
        journal.record(db, now, "operator", "org-closed", code, {"reason": reason})
    return {"org": code, "changed": bool(count)}


def stop_peer(db, now, raw, journal):
    object_value(raw, ("peer", "reason"))
    code, reason = ident(raw["peer"]), human(raw["reason"])
    count = db.execute("UPDATE peers SET active=0,disabled=? WHERE code=? AND active=1", (now, code)).rowcount
    if count:
        journal.record(db, now, "operator", "peer-disabled", code, {"reason": reason})
    return {"peer": code, "changed": bool(count)}


def stop_bench(db, now, raw, journal):
    object_value(raw, ("bench", "reason"))
    code, reason = ident(raw["bench"]), human(raw["reason"])
    count = db.execute("UPDATE benches SET active=0,disabled=? WHERE code=? AND active=1", (now, code)).rowcount
    if count:
        journal.record(db, now, "operator", "bench-disabled", code, {"reason": reason})
    return {"bench": code, "changed": bool(count)}


ACTIONS = {
    "add-org": add_org, "add-peer": add_peer, "add-bench": add_bench,
    "stop-org": stop_org, "stop-peer": stop_peer, "stop-bench": stop_bench,
}
