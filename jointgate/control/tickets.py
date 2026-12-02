"""给双向 TLS 证书绑定短时能力，不依赖可转移的身份声明。"""

import secrets

from ..values import digest, hexadecimal, ident, integer, json_bytes, json_value, matches, object_value, refuse, seal
from . import approvals, directory

LIFETIME = 90


def issue(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, ("grant",), ("seconds",))
    grant = approvals.request(db, raw["grant"])
    if grant["peer"] != peer.code:
        refuse("unknown", "没有可办理的联调申请")
    approvals.authorize(grant, now)
    until = min(now + integer(raw.get("seconds", LIFETIME), "凭据有效秒数", 1, LIFETIME), grant["ends"])
    value = {"format": 1, "nonce": secrets.token_hex(32), "peer": peer.code, "cert": peer.fingerprint,
             "grant": grant["code"], "slot_revision": grant["slot_revision"], "bench": grant["bench"],
             "operation": grant["operation"], "params": digest(json_value(grant["limits"])), "issued": now, "until": until}
    signature = seal(journal.key, "ticket", value)
    db.execute("INSERT INTO tickets VALUES(?,?,?,?,?,?,?,?)",
               (value["nonce"], grant["code"], peer.code, peer.fingerprint, now, until, json_bytes(value), signature))
    journal.record(db, now, peer.code, "ticket-issued", value["nonce"],
                   {"grant": grant["code"], "until": until, "cert": peer.fingerprint})
    return {"ticket": value, "signature": signature}


def checked(db, peer, now, raw, journal):
    directory.role(peer, "partner")
    object_value(raw, ("ticket", "signature"))
    value = object_value(raw["ticket"], ("format", "nonce", "peer", "cert", "grant", "slot_revision",
                                          "bench", "operation", "params", "issued", "until"))
    if not matches(seal(journal.key, "ticket", value), raw["signature"]):
        refuse("ticket_proof", "联调凭据无法核验")
    integer(value["format"], "格式", 1, 1)
    nonce = hexadecimal(value["nonce"])
    if (value["peer"], value["cert"]) != (peer.code, peer.fingerprint):
        refuse("ticket_identity", "联调凭据只限原证书")
    saved = db.execute("SELECT * FROM tickets WHERE nonce=?", (nonce,)).fetchone()
    if not saved or json_value(saved["payload"]) != value or saved["proof"] != raw["signature"]:
        refuse("ticket_proof", "联调凭据不在登记库中")
    if not value["issued"] <= now < value["until"]:
        refuse("ticket_time", "联调凭据不在有效期")
    grant = approvals.request(db, ident(value["grant"]))
    approvals.authorize(grant, now)
    if (value["peer"], value["bench"], value["operation"], value["slot_revision"]) != (
        grant["peer"], grant["bench"], grant["operation"], grant["slot_revision"],
    ) or value["params"] != digest(json_value(grant["limits"])):
        refuse("ticket_scope", "联调凭据与批准范围不符")
    return value, grant
