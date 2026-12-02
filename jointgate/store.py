"""接入办理与本地任务共用事务边界。"""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat

from .values import refuse, stamp

SCHEMA_VERSION = 4602
SCHEMA = (
    """CREATE TABLE meta(name TEXT PRIMARY KEY, value INTEGER NOT NULL);
       INSERT INTO meta VALUES('clock',0);""",
    """CREATE TABLE orgs(
       code TEXT PRIMARY KEY, label TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
       opened INTEGER NOT NULL, closed INTEGER
    );""",
    """CREATE TABLE peers(
       code TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES orgs(code), role TEXT NOT NULL,
       fingerprint TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1,
       enrolled INTEGER NOT NULL, disabled INTEGER
    );""",
    """CREATE TABLE replacements(
       prior TEXT PRIMARY KEY REFERENCES peers(code), successor TEXT NOT NULL UNIQUE REFERENCES peers(code),
       at INTEGER NOT NULL, reason TEXT NOT NULL, CHECK(prior!=successor)
    );""",
    """CREATE TABLE benches(
       code TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES orgs(code), adapter TEXT NOT NULL,
       title TEXT NOT NULL, parallel INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1,
       enrolled INTEGER NOT NULL, disabled INTEGER
    );""",
    """CREATE TABLE slots(
       code TEXT PRIMARY KEY, bench TEXT NOT NULL REFERENCES benches(code), starts INTEGER NOT NULL,
       ends INTEGER NOT NULL, operations BLOB NOT NULL, limits BLOB NOT NULL, quota INTEGER NOT NULL,
       created INTEGER NOT NULL, canceled INTEGER, revision INTEGER NOT NULL DEFAULT 1
    );""",
    """CREATE TABLE requests(
       code TEXT PRIMARY KEY, peer TEXT NOT NULL REFERENCES peers(code),
       slot TEXT NOT NULL REFERENCES slots(code), slot_revision INTEGER NOT NULL,
       operation TEXT NOT NULL, starts INTEGER NOT NULL, ends INTEGER NOT NULL,
       quota INTEGER NOT NULL, purpose TEXT NOT NULL, limits BLOB NOT NULL, submitted INTEGER NOT NULL,
       state TEXT NOT NULL, decided INTEGER, stopped INTEGER
    );""",
    """CREATE TABLE reviews(
       request TEXT NOT NULL REFERENCES requests(code), kind TEXT NOT NULL,
       peer TEXT NOT NULL REFERENCES peers(code), approved INTEGER NOT NULL, note TEXT NOT NULL,
       at INTEGER NOT NULL, PRIMARY KEY(request,kind)
    );""",
    """CREATE TABLE delegations(
       code TEXT PRIMARY KEY, grant_code TEXT NOT NULL REFERENCES requests(code),
       partner TEXT NOT NULL REFERENCES peers(code), vendor TEXT NOT NULL REFERENCES peers(code),
       operation TEXT NOT NULL, limits BLOB NOT NULL, purpose TEXT NOT NULL,
       proposed INTEGER NOT NULL, ends INTEGER NOT NULL, state TEXT NOT NULL,
       confirmed INTEGER, reviewer TEXT REFERENCES peers(code), revoked INTEGER, reason TEXT,
       CHECK(partner != vendor)
    );""",
    """CREATE TABLE tickets(
       nonce TEXT PRIMARY KEY, grant_code TEXT NOT NULL REFERENCES requests(code),
       peer TEXT NOT NULL REFERENCES peers(code), fingerprint TEXT NOT NULL,
       issued INTEGER NOT NULL, until INTEGER NOT NULL, payload BLOB NOT NULL, proof TEXT NOT NULL,
       delegation TEXT REFERENCES delegations(code)
    );""",
    """CREATE TABLE jobs(
       number INTEGER PRIMARY KEY, peer TEXT NOT NULL REFERENCES peers(code), call TEXT NOT NULL,
       grant_code TEXT NOT NULL REFERENCES requests(code), ticket TEXT NOT NULL REFERENCES tickets(nonce),
       bench TEXT NOT NULL REFERENCES benches(code), operation TEXT NOT NULL,
       args BLOB NOT NULL, args_hash TEXT NOT NULL, state TEXT NOT NULL,
       submitted INTEGER NOT NULL, deadline INTEGER NOT NULL, changed INTEGER NOT NULL,
       attempts INTEGER NOT NULL DEFAULT 0, worker TEXT, fence TEXT, claim_until INTEGER,
       result BLOB, failure TEXT, delegation TEXT REFERENCES delegations(code), UNIQUE(peer,call)
    );""",
    """CREATE TABLE attempts(
       job INTEGER NOT NULL REFERENCES jobs(number), generation INTEGER NOT NULL, worker TEXT NOT NULL,
       fence_hash TEXT NOT NULL, claimed INTEGER NOT NULL, until INTEGER NOT NULL,
       ended INTEGER, outcome TEXT, PRIMARY KEY(job,generation)
    );""",
    """CREATE TABLE alerts(
       ordinal INTEGER PRIMARY KEY, job INTEGER NOT NULL REFERENCES jobs(number), reason TEXT NOT NULL,
       opened INTEGER NOT NULL, assigned TEXT REFERENCES peers(code), resolution TEXT, resolved INTEGER,
       UNIQUE(job,reason)
    );""",
    """CREATE TABLE journal(
       ordinal INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
       kind TEXT NOT NULL, subject TEXT NOT NULL, facts BLOB NOT NULL,
       prior TEXT NOT NULL, digest TEXT NOT NULL
    );""",
    """CREATE TABLE idempotence(
       peer TEXT NOT NULL REFERENCES peers(code), reference TEXT NOT NULL,
       incoming TEXT NOT NULL, result BLOB NOT NULL, submitted INTEGER NOT NULL,
       PRIMARY KEY(peer,reference)
    );""",
    """CREATE INDEX window_time ON slots(bench,starts,ends);
       CREATE INDEX grant_peer ON requests(peer,code);
       CREATE INDEX grant_slot ON requests(slot,code);
       CREATE INDEX jobs_grant ON jobs(grant_code,number);
       CREATE INDEX jobs_delegation ON jobs(delegation,number);
       CREATE INDEX delegation_grant ON delegations(grant_code,code);
       CREATE INDEX jobs_work ON jobs(state,deadline,number);
       CREATE INDEX jobs_bench ON jobs(bench,state);
       CREATE INDEX journal_subject ON journal(subject,ordinal);
       CREATE INDEX tickets_grant ON tickets(grant_code,issued);""",
    """CREATE TRIGGER journal_no_edit BEFORE UPDATE ON journal BEGIN
       SELECT RAISE(ABORT,'journal is append only'); END;""",
    """CREATE TRIGGER journal_no_drop BEFORE DELETE ON journal BEGIN
       SELECT RAISE(ABORT,'journal is append only'); END;""",
)


class Database:
    def __init__(self, path):
        self.path = Path(path).absolute()

    def assert_private(self):
        status = self.path.lstat()
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o077:
            refuse("storage", "账本须是当前系统账号的私有普通文件")

    def connect(self):
        self.assert_private()
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=4)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    def initialize(self):
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            self.assert_private()
        else:
            os.close(fd)
        with self.transaction(write=True, setup=True) as db:
            version, = db.execute("PRAGMA user_version").fetchone()
            if version == SCHEMA_VERSION:
                return
            if version:
                refuse("storage", "账本格式不受支持")
            for block in SCHEMA:
                pending = ""
                for character in block:
                    pending += character
                    if character == ";" and sqlite3.complete_statement(pending):
                        db.execute(pending)
                        pending = ""
                if pending.strip():
                    db.execute(pending)
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    @contextmanager
    def transaction(self, write=False, setup=False):
        db = self.connect()
        try:
            version, = db.execute("PRAGMA user_version").fetchone()
            if not setup and version != SCHEMA_VERSION:
                refuse("storage", "须先初始化账本")
            if not write:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                refuse("busy", "账本暂忙，可以重试原办理")
            raise
        finally:
            db.close()


def business_time(db, observed, update=False):
    prior, = db.execute("SELECT value FROM meta WHERE name='clock'").fetchone()
    current = stamp(observed, prior)
    if update and current != prior:
        db.execute("UPDATE meta SET value=? WHERE name='clock'", (current,))
    return current


@contextmanager
def savepoint(db):
    db.execute("SAVEPOINT gateway_action")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO gateway_action")
        raise
    finally:
        db.execute("RELEASE gateway_action")
