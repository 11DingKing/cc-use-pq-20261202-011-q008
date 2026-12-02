from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

from jointgate.execution import worker
from jointgate.values import Refusal

from support import Case


class Operations(Case):
    def test_call_normalization_and_idempotence_survive_reissue(self):
        ticket = self.prepare(quota=2)
        args = {"channels":["temperature","humidity"],"samples":3}
        first = self.trial.reserve(ticket,"read-once",args,ref="same-reference")
        self.assertEqual(self.trial.reserve(ticket,"read-once",args,ref="same-reference"),first)
        self.advance(3)
        new_ticket = self.trial.ticket()
        self.assertNotEqual(ticket["ticket"]["nonce"],new_ticket["ticket"]["nonce"])
        same = self.trial.reserve(new_ticket,"read-once",args | {"channels":["humidity","temperature"]})
        self.assertEqual(same["number"],first["number"])
        self.assertTrue(same["repeated"])
        self.assertEqual(same["deadline"],first["deadline"])
        with self.rejected("call_conflict"):
            self.trial.reserve(new_ticket,"read-once",args | {"samples":4})
        self.assertEqual(self.call("grant-state",{"grant":"trial-one"})["recorded_calls"],1)
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_capacity_failure_does_not_charge_and_can_retry_same_reference(self):
        ticket = self.prepare(quota=3)
        alpha = self.trial.reserve(ticket,"alpha")
        beta = self.trial.reserve(ticket,"beta")
        with self.rejected("capacity"):
            self.trial.reserve(ticket,"gamma",ref="retry-gamma")
        self.assertEqual(self.call("grant-state",{"grant":"trial-one"})["recorded_calls"],2)
        full = self.gate.local("console", {})["items"][0]
        self.assertEqual((full["waiting"],full["available_after_sweep"]),(2,0))
        self.call("cancel-job",{"job":alpha["number"]})
        gamma = self.trial.reserve(ticket,"gamma",ref="retry-gamma")
        self.assertFalse(gamma["repeated"])
        self.assertNotEqual(beta["number"],gamma["number"])
        worker.drain(self.gate,"bounded",10)
        with self.rejected("quota"):
            self.trial.reserve(ticket,"delta")
        self.assertEqual(self.call("grant-state",{"grant":"trial-one"})["recorded_calls"],3)
        self.assertEqual(len(self.call("job-list",{"state":"done"})["items"]),2)
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_parallel_distinct_calls_cannot_overbook_shared_bench(self):
        ticket = self.prepare(quota=5)
        self.trial.add("second-pilot","factory","partner")
        self.call("request-grant",{"grant":"second","window":"morning","operation":"read-sensors",
             "starts":self.now,"ends":self.now+150,"quota":4,"purpose":"并行试用"},actor="second-pilot")
        self.trial.approve("second")
        second = self.call("issue-ticket",{"grant":"second"},actor="second-pilot")
        def submit(n):
            try:
                return self.trial.reserve(ticket if n % 2 == 0 else second, f"distinct-{n}",
                                          peer="pilot" if n % 2 == 0 else "second-pilot")
            except Refusal as error:
                return error.code
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(submit,range(6)))
        self.assertEqual(results.count("capacity"),4)
        self.assertEqual(len({r["number"] for r in results if isinstance(r,dict)}),2)
        self.assertEqual(self.gate.local("console",{})["items"][0]["waiting"],2)
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_parallel_retry_reserves_one_slot_and_consumes_one_charge(self):
        ticket = self.prepare(quota=1)
        def reserve(_):
            return self.trial.reserve(ticket,"shared",ref="shared-ref")
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies=list(pool.map(reserve,range(4)))
        self.assertEqual(replies,[replies[0]]*4)
        self.assertEqual(self.call("grant-state",{"grant":"trial-one"})["recorded_calls"],1)
        self.assertEqual(self.gate.local("inspect",{})["counts"]["jobs"],1)
        with self.rejected("quota"):
            self.trial.reserve(ticket,"new-charge")

    def test_retry_cannot_reactivate_after_claim_deadline(self):
        ticket = self.prepare()
        number = self.trial.reserve(ticket,"keep")["number"]
        old = self.claim("worker-a")
        self.advance(15)
        local = self.gate.local("console", {})["items"][0]
        self.assertEqual(local["needs_sweep"],1)
        self.assertEqual(local["working"],0)
        self.assertEqual(local["requeues_after_sweep"],1)
        self.assertEqual(local["available_after_sweep"],1)
        with self.rejected("claim_stale"):
            self.finish(old)
        self.assertEqual(self.state(number)["state"],"reserved")
        fresh = self.claim("worker-b")
        self.assertEqual(fresh["generation"],2)
        self.assertNotEqual(fresh["fence"],old["fence"])
        with self.rejected("claim_stale"):
            self.gate.local("release-claim",self.attempt(old))
        self.finish(fresh)
        trace = self.gate.local("trace-job",{"job":number})
        self.assertEqual([r["outcome"] for r in trace["attempts"]],["claim_expired","done"])
        self.assertEqual(trace["ticket"]["nonce"],ticket["ticket"]["nonce"])
        self.assertEqual(self.state(number)["attempts"],2)
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_worker_explicit_handoff_has_no_effect_from_previous_token(self):
        number = self.trial.reserve(self.prepare(),"give-back")["number"]
        original = self.claim("worker-a")
        yielded = self.gate.local("release-claim", self.attempt(original))
        self.assertEqual(yielded["state"],"reserved")
        successor = self.claim("worker-b")
        with self.rejected("claim_stale"):
            self.finish(original)
        with self.rejected("result"):
            self.gate.local("complete",self.attempt(successor)|{"result":{"made-up":True}})
        self.assertEqual(self.state(number)["state"],"working")
        self.finish(successor)
        saved = self.gate.local("trace-job",{"job":number})
        self.assertEqual([p["outcome"] for p in saved["attempts"]],["worker_yield","done"])
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_saturation_alert_has_independent_real_resolution(self):
        number = self.trial.reserve(self.prepare(),"crashed")["number"]
        self.trial.add("next-reviewer","safety-office","safety")
        self.trial.add("inside-reviewer","lab","safety")
        for generation in range(1,4):
            work=self.claim()
            self.assertEqual(work["generation"],generation)
            self.advance(15)
        self.assertEqual(self.gate.local("sweep",{})["failed"],1)
        self.assertEqual(self.state(number)["state"],"failed")
        external = self.call("alerts",{},"reviewer")["items"][0]
        self.assertEqual(external["job"],number)
        self.assertEqual(self.call("alerts",{},"inside-reviewer")["items"],[])
        candidate = {"alert":external["ordinal"]}
        with self.rejected("alert_assignee"):
            self.call("resolve-alert",candidate | {"note":"未领办"},"reviewer")
        self.assertTrue(self.call("assign-alert",candidate,"reviewer")["changed"])
        with self.rejected("alert_busy"):
            self.call("assign-alert",candidate,"next-reviewer")
        self.assertTrue(self.call("resolve-alert",candidate | {"note":"重新核对合成实验台"},"reviewer")["changed"])
        self.assertEqual(self.call("alerts",{},"reviewer")["items"],[])
        closed = self.call("alerts",{"state":"resolved"},"reviewer")["items"][0]
        self.assertEqual(closed["resolution"],"重新核对合成实验台")
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_receipt_remains_checkable_after_result_access_is_revoked(self):
        job = self.trial.reserve(self.prepare(),"receipt")["number"]
        with self.rejected("receipt_pending"):
            self.call("job-receipt",{"job":job})
        worker.once(self.gate,"receipt-worker")
        result = self.call("job-result",{"job":job})
        self.assertEqual(result["data"]["output"]["series"][0]["samples"],[231,235,234])
        original = self.call("job-receipt",{"job":job})
        self.call("stop-grant",{"grant":"trial-one","reason":"试用结束"},"keeper")
        with self.rejected("grant_closed"):
            self.call("job-result",{"job":job})
        self.assertEqual(self.call("job-receipt",{"job":job}),original)
        self.assertEqual(self.call("job-receipt",{"job":job},"reviewer"),original)
        self.assertNotIn("samples",original["receipt"])
        self.assertTrue(self.gate.local("verify-receipt",original)["valid"])
        edited=deepcopy(original)
        edited["receipt"]["status"]="expired"
        self.assertEqual(self.gate.local("verify-receipt",edited),{"valid":False,"reason":"signature"})

    def test_new_ticket_does_not_extend_already_reserved_operation(self):
        self.prepare()
        short = self.trial.ticket(seconds=8)
        first = self.trial.reserve(short,"short-only")
        progress = self.claim()
        self.advance(7)
        newer = self.trial.ticket()
        repeated = self.trial.reserve(newer,"short-only")
        self.assertEqual(repeated["deadline"],first["deadline"])
        self.advance(1)
        with self.rejected("claim_stale"):
            self.finish(progress)
        self.assertEqual(self.state(first["number"])["failure"],"job_deadline")
        second = self.trial.reserve(newer,"now-try")
        self.assertGreater(second["deadline"],first["deadline"])
        self.assertEqual(self.gate.local("inspect",{})["counts"]["jobs"],2)
