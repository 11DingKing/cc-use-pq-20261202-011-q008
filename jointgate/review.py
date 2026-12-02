"""中心一致性检查将业务表、真实授权和工作流水相互核对。"""

from collections import defaultdict
import sqlite3

from . import ledger
from .integrity import authorities, operations
from .values import Refusal

MAX_REPORT = 80

CREATIONS = {"org-opened": ("orgs", "code"), "peer-enrolled": ("peers", "code"),
             "bench-enrolled": ("benches", "code"), "window-opened": ("slots", "code"),
             "grant-requested": ("requests", "code"), "delegation-proposed": ("delegations", "code"),
             "ticket-issued": ("tickets", "nonce"), "job-reserved": ("jobs", "number")}


def by_subject(db):
    index = defaultdict(lambda: defaultdict(list))
    for row in db.execute("SELECT * FROM journal ORDER BY ordinal"):
        item = ledger.entry(row)
        index[item["subject"]][item["kind"]].append(item)
    return index


def remaining(db, events):
    for subject, facts in events.items():
        for kind, (table, col) in CREATIONS.items():
            if kind not in facts:
                continue
            exists = db.execute(f"SELECT 1 FROM {table} WHERE {col}=?", (subject,)).fetchone()
            if not exists:
                yield authorities.issue(table, subject, "missing_record")
        if "request-committed" in facts:
            peer, reference = subject.split("/", 1)
            if not db.execute("SELECT 1 FROM idempotence WHERE peer=? AND reference=?", (peer, reference)).fetchone():
                yield authorities.issue("reference", subject, "missing_record")


def complete_review(db, events, journal):
    checks = {
        "registry": authorities.registrations(db, events),
        "calendar": authorities.windows(db, events),
        "renewal": authorities.replacements(db, events),
        "approvals": authorities.grants(db, events),
        "delegation": authorities.delegations(db, events),
        "tickets": authorities.credentials(db, events, journal),
        "operations": operations.jobs(db, events),
        "alerts": operations.alerts(db, events),
        "requests": operations.references(db, events),
        "coverage": remaining(db, events),
    }
    for label, stream in checks.items():
        try:
            yield from stream
        except (Refusal, TypeError, ValueError, KeyError, IndexError) as error:
            yield authorities.issue(label, "storage", type(error).__name__)


def inspect(db, journal):
    sqlite_ok = db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok"
    references = db.execute("PRAGMA foreign_key_check").fetchone() is None
    try:
        history = journal.check(db)
    except (Refusal, TypeError, sqlite3.Error):
        history = {"ok": False, "reason": "malformed"}
    details = []
    if sqlite_ok and references and history["ok"]:
        for item in complete_review(db, by_subject(db), journal):
            details.append(item)
            if len(details) == MAX_REPORT:
                break
    counts = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
              for table in ("orgs", "peers", "replacements", "benches", "slots", "requests", "delegations",
                            "tickets", "jobs", "attempts", "alerts")}
    return {"ok": sqlite_ok and references and history["ok"] and not details,
            "sqlite": sqlite_ok, "references": references, "history": history, "findings": details, "counts": counts}
