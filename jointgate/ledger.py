"""中心维护的防篡改事件链和固定截点摘要。"""

from .values import cursor, hexadecimal, integer, json_bytes, json_value, matches, object_value, seal

ZERO = "0" * 64
PURPOSE = "journal"
ANCHOR = "audit-report"


def entry(row):
    return {name: row[name] for name in ("ordinal", "at", "actor", "kind", "subject", "prior")} | {
        "facts": json_value(row["facts"])
    }


class Journal:
    def __init__(self, key):
        if type(key) is not bytes or len(key) != 32:
            raise ValueError("账本材料须为 32 字节")
        self.key = key

    def record(self, db, at, actor, kind, subject, facts):
        tail = db.execute("SELECT ordinal,digest FROM journal ORDER BY ordinal DESC LIMIT 1").fetchone()
        ordinal = tail["ordinal"] + 1 if tail is not None else 1
        prior = tail["digest"] if tail is not None else ZERO
        item = {"ordinal": ordinal, "at": at, "actor": actor, "kind": kind, "subject": subject,
                "facts": facts, "prior": prior}
        binding = seal(self.key, PURPOSE, item)
        db.execute("INSERT INTO journal VALUES(?,?,?,?,?,?,?,?)",
                   (ordinal, at, actor, kind, subject, json_bytes(facts), prior, binding))
        return binding

    def check(self, db, through=None):
        heading = ZERO
        last, at = 0, 0
        query = "SELECT * FROM journal"
        args = ()
        if through is not None:
            query += " WHERE ordinal<=?"
            args = (through,)
        for row in db.execute(query + " ORDER BY ordinal", args):
            if row["ordinal"] != last + 1 or row["prior"] != heading or row["at"] < at:
                return {"ok": False, "event": row["ordinal"], "reason": "ordering"}
            expected = seal(self.key, PURPOSE, entry(row))
            if not matches(expected, row["digest"]):
                return {"ok": False, "event": row["ordinal"], "reason": "signature"}
            last, at, heading = row["ordinal"], row["at"], row["digest"]
        return {"ok": through is None or last == through, "count": last, "head": heading, "at": at}

    def list(self, db, raw):
        object_value(raw, optional=("limit", "after"))
        after, limit = cursor(raw)
        results = db.execute("SELECT * FROM journal WHERE ordinal>? ORDER BY ordinal LIMIT ?",
                             (after, limit + 1)).fetchall()
        return {"items": [entry(row) | {"digest": row["digest"]} for row in results[:limit]],
                "next": results[limit - 1]["ordinal"] if len(results) > limit else None}

    def statement(self, db, raw):
        object_value(raw, optional=("through",))
        through = integer(raw["through"], "末事件") if "through" in raw else None
        checked = self.check(db, through)
        if not checked["ok"]:
            return {"ok": False, "verification": checked}
        scope = {"format": 1, "through": checked["count"], "head": checked["head"], "at": checked["at"]}
        return {"statement": scope, "signature": seal(self.key, ANCHOR, scope)}

    def verify(self, db, raw):
        object_value(raw, ("statement", "signature"))
        scope = object_value(raw["statement"], ("format", "through", "head", "at"))
        integer(scope["format"], "格式", 1, 1)
        through = integer(scope["through"], "记录数")
        hexadecimal(scope["head"])
        integer(scope["at"], "时刻")
        if not matches(seal(self.key, ANCHOR, scope), raw["signature"]):
            return {"valid": False, "reason": "signature"}
        actual = self.check(db, through)
        if not actual["ok"] or (actual["head"], actual["at"]) != (scope["head"], scope["at"]):
            return {"valid": False, "reason": "scope"}
        return {"valid": True, "through": through}
