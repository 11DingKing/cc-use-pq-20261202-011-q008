"""独立复查授权账本的权威来源和历史凭据。"""

from ..control import directory, limits
from ..execution.models import supported
from ..values import digest, json_value, matches, seal


def exactly(events, kind, actor=None):
    candidates = events.get(kind, ())
    if len(candidates) != 1:
        return None
    item = candidates[0]
    return item if actor is None or item["actor"] == actor else None


def issue(group, key, reason):
    return {"group": group, "key": key, "reason": reason}


def registrations(db, events):
    bindings = (
        ("orgs", "org-opened", "org-closed", "opened", "closed", {"label": "label"}),
        ("peers", "peer-enrolled", "peer-disabled", "enrolled", "disabled",
         {"org": "org", "role": "role", "cert": "fingerprint"}),
        ("benches", "bench-enrolled", "bench-disabled", "enrolled", "disabled",
         {"org": "org", "adapter": "adapter", "parallel": "parallel", "title": "title"}),
    )
    for table, created_kind, closed_kind, starts, closed, fields in bindings:
        for row in db.execute(f"SELECT * FROM {table} ORDER BY code"):
            code = row["code"]
            relevant = events.get(code, {})
            created = exactly(relevant, created_kind, "operator")
            if not created or created["at"] != row[starts] or created["facts"] != {
                k: row[v] for k, v in fields.items()
            }:
                yield issue(table, code, "registration")
            stopped = exactly(relevant, closed_kind, "operator")
            if row["active"] not in (0, 1) or (bool(row["active"]) != (row[closed] is None)):
                yield issue(table, code, "active")
            if (row[closed] is not None) != bool(stopped) or (stopped and stopped["at"] != row[closed]):
                yield issue(table, code, "closure")


def windows(db, events):
    open_ranges = {}
    for row in db.execute("""SELECT s.*,b.adapter,b.org FROM slots s JOIN benches b ON b.code=s.bench
                             ORDER BY s.bench,s.starts,s.code"""):
        code = row["code"]
        parts = events.get(code, {})
        operations = json_value(row["operations"])
        new = exactly(parts, "window-opened")
        expected = {key: row[key] for key in ("bench", "starts", "ends", "quota")} | {"operations": operations, "limits": json_value(row["limits"])}
        if not new or new["at"] != row["created"] or new["facts"] != expected:
            yield issue("slot", code, "opening")
        actor = directory.actor_row(db, new["actor"]) if new else None
        if not actor or actor["role"] != "steward" or actor["org"] != row["org"]:
            yield issue("slot", code, "owner")
        if not row["created"] <= row["starts"] < row["ends"] or not 1 <= row["quota"] <= 100:
            yield issue("slot", code, "window")
        if (not isinstance(operations, list) or not operations or operations != sorted(set(operations))
                or not set(operations) <= supported(row["adapter"])):
            yield issue("slot", code, "operations")
        elif limits.create(json_value(row["limits"]), operations) != json_value(row["limits"]):
            yield issue("slot", code, "limits")
        stop = exactly(parts, "window-canceled")
        if row["canceled"] is not None:
            if not stop or stop["at"] != row["canceled"] or stop["facts"].get("revision") != row["revision"]:
                yield issue("slot", code, "closure")
        elif row["revision"] != 1 or stop is not None:
            yield issue("slot", code, "revision")
        else:
            for kind in operations:
                key = (row["bench"], kind)
                if open_ranges.get(key, 0) > row["starts"]:
                    yield issue("slot", code, "overlap")
                open_ranges[key] = max(open_ranges.get(key, 0), row["ends"])


def grants(db, events):
    for row in db.execute(
        """SELECT r.*,s.starts AS slot_starts,s.ends AS slot_ends,s.quota AS slot_quota,s.operations,s.limits AS slot_limits,
                  b.org AS owner,p.org,p.role FROM requests r JOIN slots s ON s.code=r.slot
           JOIN benches b ON b.code=s.bench JOIN peers p ON p.code=r.peer ORDER BY r.code"""
    ):
        code = row["code"]
        parts = events.get(code, {})
        submitted = exactly(parts, "grant-requested", row["peer"])
        expected = {key: row[key] for key in ("peer", "operation", "starts", "ends", "quota", "slot_revision")}
        stored_limits = json_value(row["limits"])
        expected |= {"window": row["slot"], "limits": stored_limits, "purpose_hash": digest(row["purpose"])}
        if not submitted or submitted["facts"] != expected or submitted["at"] != row["submitted"]:
            yield issue("grant", code, "request")
        if (row["role"] != "partner" or row["org"] == row["owner"] or
                not row["slot_starts"] <= row["starts"] < row["ends"] <= row["slot_ends"] or
                not 1 <= row["quota"] <= row["slot_quota"] or row["operation"] not in json_value(row["operations"])):
            yield issue("grant", code, "scope")
        elif limits.for_request(row["operation"], json_value(row["slot_limits"]), stored_limits) != stored_limits:
            yield issue("grant", code, "limits")
        votes = db.execute("""SELECT v.*,p.org,p.role FROM reviews v JOIN peers p ON p.code=v.peer
                              WHERE v.request=? ORDER BY v.at,v.kind""", (code,)).fetchall()
        actual = {(a["actor"], a["at"], a["facts"].get("kind"), a["facts"].get("approved"), a["facts"].get("note_hash"))
                  for a in parts.get("grant-reviewed", ())}
        expected_votes = {(v["peer"], v["at"], v["kind"], bool(v["approved"]), digest(v["note"])) for v in votes}
        if actual != expected_votes:
            yield issue("grant", code, "review_evidence")
        for vote in votes:
            valid_org = ((vote["kind"] == "steward" and vote["org"] == row["owner"]) or
                         (vote["kind"] == "safety" and vote["org"] not in {row["owner"], row["org"]}))
            if not valid_org or vote["kind"] != vote["role"] or not row["submitted"] <= vote["at"] < row["ends"]:
                yield issue("grant", code, "separation")
        state = "denied" if any(not v["approved"] for v in votes) else ("approved" if len(votes) == 2 else "pending")
        decided = max((v["at"] for v in votes), default=None) if state != "pending" else None
        if row["state"] != state or row["decided"] != decided:
            yield issue("grant", code, "state")
        stop = exactly(parts, "grant-stopped")
        if (row["stopped"] is None) != (stop is None) or (stop is not None and stop["at"] != row["stopped"]):
            yield issue("grant", code, "withdrawal")


def credentials(db, events, journal):
    for row in db.execute(
        """SELECT t.*,p.fingerprint AS known_cert,s.bench,r.operation,r.slot_revision,r.state,r.starts,r.ends,r.decided,r.stopped,r.limits
           FROM tickets t JOIN peers p ON p.code=t.peer JOIN requests r ON r.code=t.grant_code JOIN slots s ON s.code=r.slot
           ORDER BY t.issued,t.nonce"""
    ):
        code = row["nonce"]
        data = json_value(row["payload"])
        issued = exactly(events.get(code, {}), "ticket-issued", row["peer"])
        if not issued or issued["at"] != row["issued"] or issued["facts"] != {
            "grant": row["grant_code"], "until": row["until"], "cert": row["fingerprint"],
            "delegation": row["delegation"],
        }:
            yield issue("ticket", code, "issue")
        expected = {key: row[key] for key in ("nonce", "peer", "slot_revision", "bench", "operation", "issued", "until")}
        expected |= {"format": 1, "cert": row["fingerprint"], "grant": row["grant_code"],
                     "delegation": row["delegation"]}
        if row["delegation"] is None:
            expected["params"] = digest(json_value(row["limits"]))
        else:
            found = db.execute("SELECT * FROM delegations WHERE code=?", (row["delegation"],)).fetchone()
            if found is None or found["vendor"] != row["peer"] or found["grant_code"] != row["grant_code"]:
                yield issue("ticket", code, "delegation")
                continue
            expected["params"] = digest(json_value(found["limits"]))
        if expected != data or not matches(seal(journal.key, "ticket", data), row["proof"]):
            yield issue("ticket", code, "binding")
        if (row["known_cert"] != row["fingerprint"] or row["state"] != "approved" or
                not row["starts"] <= row["issued"] < row["until"] <= row["ends"] or
                row["decided"] is None or row["decided"] > row["issued"] or
                (row["stopped"] is not None and row["stopped"] < row["issued"])):
            yield issue("ticket", code, "time_scope")


def replacements(db, events):
    rows = db.execute(
        """SELECT x.*,p.org,p.role,p.disabled,p.active,n.org AS next_org,n.role AS next_role,n.enrolled
           FROM replacements x JOIN peers p ON p.code=x.prior JOIN peers n ON n.code=x.successor
           ORDER BY x.at,x.prior"""
    ).fetchall()
    indexed = set()
    for row in rows:
        original = row["prior"]
        indexed.add(original)
        item = exactly(events.get(original, {}), "peer-replaced", "operator")
        facts = {"replacement": row["successor"], "at": row["at"], "org": row["org"],
                 "role": row["role"], "reason": row["reason"]}
        if not item or item["at"] != row["at"] or item["facts"] != facts:
            yield issue("replacement", original, "evidence")
        if (row["org"], row["role"], row["at"], row["at"], 0) != (
            row["next_org"], row["next_role"], row["enrolled"], row["disabled"], row["active"],
        ):
            yield issue("replacement", original, "boundary")
    for subject, parts in events.items():
        if "peer-replaced" in parts and subject not in indexed:
            yield issue("replacement", subject, "missing_record")


def delegations(db, events):
    for row in db.execute(
        """SELECT d.*,r.peer AS grant_peer,r.operation AS grant_operation,r.limits AS grant_limits,
                  r.ends AS grant_ends,r.state AS grant_state,p.org AS partner_org,p.role AS partner_role,
                  v.org AS vendor_org,v.role AS vendor_role,b.org AS bench_org
           FROM delegations d JOIN requests r ON r.code=d.grant_code JOIN peers p ON p.code=d.partner
           JOIN peers v ON v.code=d.vendor JOIN slots s ON s.code=r.slot JOIN benches b ON b.code=s.bench
           ORDER BY d.code"""
    ):
        code = row["code"]
        parts = events.get(code, {})
        stored = json_value(row["limits"])
        proposed = exactly(parts, "delegation-proposed", row["partner"])
        expected = {"grant": row["grant_code"], "vendor": row["vendor"], "operation": row["operation"],
                    "limits": stored, "starts": row["proposed"], "ends": row["ends"],
                    "purpose_hash": digest(row["purpose"])}
        if not proposed or proposed["facts"] != expected or proposed["at"] != row["proposed"]:
            yield issue("delegation", code, "proposal")
        if (row["grant_peer"] != row["partner"] or row["partner"] == row["vendor"] or
                row["operation"] != row["grant_operation"] or row["state"] not in {"pending", "active", "revoked"}):
            yield issue("delegation", code, "scope")
        elif limits.narrow(row["operation"], json_value(row["grant_limits"]), stored) != stored:
            yield issue("delegation", code, "limits")
        if (row["partner_role"] != "partner" or row["vendor_role"] != "partner" or
                not row["proposed"] < row["ends"] <= row["grant_ends"] or
                row["vendor_org"] in {row["partner_org"], row["bench_org"]}):
            yield issue("delegation", code, "parties")
        decisions = parts.get("delegation-confirmed", ())
        revoked = exactly(parts, "delegation-revoked")
        if row["state"] == "pending":
            if decisions or revoked or row["confirmed"] is not None or row["revoked"] is not None:
                yield issue("delegation", code, "pending_state")
            continue
        approval = [item for item in decisions if item["facts"].get("approved")]
        if len(decisions) > 1 or (row["state"] == "active" and len(approval) != 1):
            yield issue("delegation", code, "confirmation_missing")
            continue
        if approval:
            confirmed = approval[0]
            expected_facts = {"approved": True, "vendor": row["vendor"], "limits": stored,
                              "ends": row["ends"], "note_hash": confirmed["facts"].get("note_hash")}
            if confirmed["facts"] != expected_facts:
                yield issue("delegation", code, "confirmation")
            reviewer = db.execute("SELECT org,role FROM peers WHERE code=?", (row["reviewer"],)).fetchone()
            if (confirmed["actor"] != row["reviewer"] or reviewer is None or reviewer["role"] != "steward"
                    or reviewer["org"] != row["bench_org"]):
                yield issue("delegation", code, "confirmation_authority")
            if row["state"] == "revoked":
                if bool(revoked) != (row["revoked"] is not None) or (revoked and (
                        revoked["at"] != row["revoked"] or revoked["facts"].get("reason") != row["reason"]
                        or revoked["actor"] not in {row["partner"], row["reviewer"]})):
                    yield issue("delegation", code, "revocation")
            elif revoked or row["revoked"] is not None or row["reason"] is not None:
                yield issue("delegation", code, "unexpected_revocation")
        elif decisions:
            rejected = decisions[0]
            reviewer = db.execute("SELECT org,role FROM peers WHERE code=?", (row["reviewer"],)).fetchone()
            if (row["state"] != "revoked" or row["confirmed"] is None or row["revoked"] is not None
                    or rejected["actor"] != row["reviewer"] or reviewer is None
                    or reviewer["role"] != "steward" or reviewer["org"] != row["bench_org"]
                    or row["confirmed"] != rejected["at"]):
                yield issue("delegation", code, "rejection")
        else:
            # 企业或资源方在确认前撤回委托，只留一条撤回记录。
            if (row["state"] != "revoked" or row["confirmed"] is not None or row["revoked"] is None
                    or not revoked or revoked["at"] != row["revoked"]
                    or revoked["facts"].get("reason") != row["reason"]
                    or revoked["actor"] not in {row["partner"], row["reviewer"]}):
                yield issue("delegation", code, "withdrawal")
