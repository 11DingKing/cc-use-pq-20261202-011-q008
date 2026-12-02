from copy import deepcopy
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys

from jointgate import files, recovery
from jointgate.execution import worker

from support import Case


class Evidence(Case):
    def test_existing_statement_proves_same_prefix_after_new_events(self):
        ticket = self.prepare()
        prior = self.gate.local("statement", {})
        count = prior["statement"]["through"]
        self.trial.reserve(ticket, "report-added")
        worker.once(self.gate,"audit-worker")
        self.assertTrue(self.gate.local("verify-statement",prior)["valid"])
        self.assertGreater(self.gate.local("statement", {})["statement"]["through"], count)
        page = self.gate.local("events",{"after":count,"limit":2})
        self.assertEqual(page["items"][0]["prior"], prior["statement"]["head"])
        self.assertEqual(page["items"][1]["ordinal"],page["next"])
        tampered=deepcopy(prior)
        tampered["statement"]["through"]+=1
        self.assertEqual(self.gate.local("verify-statement",tampered),{"valid":False,"reason":"signature"})

    def test_recovery_copy_can_recreate_a_lost_manifest_without_mutation(self):
        first = self.trial.reserve(self.prepare(),"recovery")
        worker.once(self.gate,"snapshot-worker")
        saved = self.root / "saved.sqlite"
        statement = recovery.freeze(self.gate,saved)
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode),0o600)
        signed_again = recovery.attest(self.gate,saved)
        self.assertEqual(statement,signed_again)
        certified = recovery.confirm(self.gate,saved,statement)
        self.assertTrue(certified["valid"])
        self.assertEqual(certified["counts"]["jobs"],1)
        self.call("stop-grant",{"grant":"trial-one","reason":"试用停止"},"keeper")
        self.assertEqual(self.state(first["number"])["state"],"done")
        second=self.root / "other.sqlite"
        recovery.freeze(self.gate,second)
        self.assertEqual(recovery.confirm(self.gate,second,statement),{"valid":False,"reason":"content"})
        self.assertEqual(recovery.confirm(self.gate,saved,statement),certified)
        self.assertEqual(recovery.attest(self.gate,saved),signed_again)

    def test_projection_mismatch_is_not_covered_up_by_an_intact_chain(self):
        number=self.trial.reserve(self.prepare(),"attested")["number"]
        worker.once(self.gate,"audit-worker")
        with self.trial.database.transaction(write=True) as db:
            db.execute("UPDATE jobs SET result=? WHERE number=?", (b'{"invalid":true}',number))
        report=self.gate.local("inspect",{})
        self.assertFalse(report["ok"])
        self.assertTrue(report["history"]["ok"])
        self.assertIn({"group":"job","key":str(number),"reason":"result"},report["findings"])
        target=self.root / "refused.sqlite"
        with self.rejected("copy_integrity"):
            recovery.freeze(self.gate,target)
        self.assertFalse(target.exists())

    def test_receipt_binding_preserves_input_replay_evidence(self):
        number = self.trial.reserve(self.prepare(),"audit-ref",ref="saved-binding")["number"]
        self.call("cancel-job",{"job":number})
        done = self.call("job-receipt",{"job":number})
        self.assertEqual(done["receipt"]["status"],"stopped")
        self.assertTrue(self.gate.local("inspect",{})["ok"])
        with self.trial.database.transaction(write=True) as db:
            db.execute("UPDATE idempotence SET result=? WHERE peer='pilot' AND reference='saved-binding'",(b"{}",))
        errors = self.gate.local("inspect",{})["findings"]
        self.assertIn({"group":"reference","key":"pilot/saved-binding","reason":"replay_binding"},errors)

    def test_append_only_triggers_do_not_replace_security_check(self):
        ticket=self.prepare()
        self.trial.reserve(ticket,"history-test")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.trial.database.transaction(write=True) as db:
                db.execute("DELETE FROM journal WHERE ordinal=2")
        with self.trial.database.transaction(write=True) as db:
            db.execute("UPDATE requests SET purpose='改过的用途' WHERE code='trial-one'")
        status=self.gate.local("inspect",{})
        self.assertTrue(status["history"]["ok"])
        self.assertIn({"group":"grant","key":"trial-one","reason":"request"},status["findings"])

    def test_cli_uses_the_running_tls_gateway_and_keeps_private_output(self):
        case=self.trial.people["pilot"]
        data=files.save_json(self.root/"windows.json",{})
        answer=self.root/"answer.json"
        self.trial.window()
        args=[sys.executable,"-m","jointgate","call","--port",str(self.trial.port),"--ca",
              str(self.trial.certificates.ca),"--cert",str(case["cert"]),"--tls-key",str(case["key"]),
              "windows","through-cli",str(data),"--output",str(answer)]
        result = subprocess.run(args, text=True, capture_output=True, cwd=Path(__file__).resolve().parents[1])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(stat.S_IMODE(answer.stat().st_mode),0o600)
        self.assertEqual(files.load_json(answer)["items"][0]["code"],"morning")
        repeated = subprocess.run(args, text=True, capture_output=True, cwd=Path(__file__).resolve().parents[1])
        self.assertEqual(repeated.returncode,2)
        self.assertIn('"error":"exists"',repeated.stderr)
        self.assertEqual(files.load_json(answer)["items"][0]["code"],"morning")
