from jointgate.execution import worker

from support import Case


class Controls(Case):
    def test_independent_approval_and_exact_scope(self):
        self.trial.add("host-safety", "lab", "safety")
        self.trial.add("factory-safety", "factory", "safety")
        self.trial.window(limits={"read-sensors": {"channels": ["humidity","temperature"], "max_samples": 5}})
        requested = self.trial.request(limits={"channels":["temperature"],"max_samples":3})
        self.assertEqual(requested["limits"], {"channels":["temperature"],"max_samples":3})
        data = {"grant":"trial-one","approved":True,"note":"审核明确参数"}
        for actor in ("host-safety","factory-safety"):
            with self.rejected("unknown"):
                self.call("review-grant",data,actor)
        self.assertEqual(self.call("review-grant",data,"keeper")["approved_roles"],1)
        with self.rejected("grant_closed"):
            self.trial.ticket()
        self.assertEqual(self.call("review-grant",data,"reviewer")["approved_roles"],2)
        ticket = self.trial.ticket()
        with self.rejected("parameters"):
            self.trial.reserve(ticket,"wrong-sensor",{"channels":["humidity"],"samples":3})
        with self.rejected("parameters"):
            self.trial.reserve(ticket,"too-many",{"channels":["temperature"],"samples":4})
        valid = self.trial.reserve(ticket,"allowed")
        worker.once(self.gate, "owner-worker")
        self.assertEqual(self.state(valid["number"])["state"],"done")
        state = self.call("grant-state",{"grant":"trial-one"})
        self.assertEqual(state["recorded_calls"],1)
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_earliest_start_last_valid_second_and_no_backwards_reopening(self):
        self.trial.window(starts=self.start+12,ends=self.start+100)
        self.trial.request(starts=self.start+16,ends=self.start+22)
        self.trial.approve()
        with self.rejected("grant_time"):
            self.trial.ticket()
        self.advance(16)
        ticket = self.trial.ticket(seconds=40)
        self.assertEqual(ticket["ticket"]["until"], self.start+22)
        self.advance(5)
        reserved = self.trial.reserve(ticket,"last-call")
        self.assertEqual(reserved["deadline"],self.start+22)
        self.advance(1)
        self.assertEqual(self.state(reserved["number"])["state"],"expired")
        self.trial.clock.now = self.start+18
        with self.rejected("grant_time"):
            self.trial.ticket()
        self.assertEqual(self.gate.local("console",{})["at"],self.start+22)

    def test_review_retries_keep_exact_original_outcome(self):
        self.trial.window()
        self.trial.request()
        vote = {"grant":"trial-one","approved":True,"note":"资源范围准确"}
        first = self.call("review-grant",vote,"keeper","stable-vote")
        self.assertEqual(first["state"],"pending")
        done = self.call("review-grant",vote,"reviewer","stable-vote")
        self.assertEqual(done["state"],"approved")
        self.assertEqual(self.call("review-grant",vote,"keeper","stable-vote"),first)
        with self.rejected("reference_conflict"):
            self.call("review-grant",vote | {"note":"不同决定"},"keeper","stable-vote")
        real = self.call("grant-state",{"grant":"trial-one"})
        self.assertEqual(real["state"],"approved")
        self.assertEqual({v["kind"] for v in real["reviews"]},{"steward","safety"})

    def test_rejection_is_final_and_review_queue_is_role_scoped(self):
        self.trial.add("other-keeper","factory","steward")
        self.trial.add("other-pilot","safety-office","partner")
        self.trial.window()
        self.trial.request("alpha")
        self.trial.request("beta")
        pager = self.call("grants",{"state":"unreviewed","limit":1},"reviewer")
        self.assertEqual(pager["next"],"alpha")
        self.assertEqual(pager["items"][0]["votes"],0)
        self.assertEqual(self.call("grants",{},"other-keeper")["items"],[])
        self.assertEqual(self.call("grants",{},"other-pilot")["items"],[])
        with self.rejected("unknown"):
            self.call("grant-state",{"grant":"alpha"},"other-pilot")
        latest = self.call("grants",{"after":"alpha","state":"unreviewed"},"keeper")
        self.assertEqual([r["code"] for r in latest["items"]],["beta"])
        body={"grant":"alpha","approved":False,"note":"用途需要重新申请"}
        self.assertEqual(self.call("review-grant",body,"reviewer")["state"],"denied")
        with self.rejected("review_state"):
            self.call("review-grant",body | {"approved":True},"keeper")
        ended = self.call("grants",{"state":"ended"},"reviewer")
        self.assertEqual([r["code"] for r in ended["items"]],["alpha"])
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_windows_allow_adjacent_or_disjoint_capabilities(self):
        first = self.trial.window("first",operations=["read-sensors"],ends=self.start+90)
        self.assertEqual(first["revision"],1)
        with self.rejected("overlap"):
            self.trial.window("duplicate",operations=["read-sensors"],starts=self.start+80)
        separate = self.trial.window("separate",operations=["compare-batch"],ends=self.start+90)
        self.assertEqual(separate["operations"],["compare-batch"])
        adjacent = self.trial.window("adjacent",operations=["read-sensors"],starts=self.start+90)
        self.assertEqual(adjacent["starts"],self.start+90)
        with self.rejected("value"):
            self.trial.window("invalid",operations=["check-capacity"])
        page = self.call("windows",{"limit":2})
        self.assertEqual([r["code"] for r in page["items"]],["adjacent","first"])
        remaining = self.call("windows",{"after":page["next"]})
        self.assertEqual([r["code"] for r in remaining["items"]],["separate"])
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_a_narrower_grant_cannot_exceed_a_window(self):
        self.trial.window(limits={"read-sensors":{"channels":["voltage"],"max_samples":6}})
        with self.rejected("value"):
            self.trial.request(limits={"channels":["temperature"]})
        with self.rejected("value"):
            self.trial.request(limits={"max_samples":7})
        with self.rejected("value"):
            self.trial.request(quota=8)
        with self.rejected("shape"):
            self.trial.request(limits={"network":"unused"})
        actual = self.trial.request(limits={"max_samples":2})
        self.assertEqual(actual["limits"],{"channels":["voltage"],"max_samples":2})
        self.assertEqual(self.gate.local("inspect",{})["counts"]["requests"],1)

    def test_stop_window_ends_pending_requests_and_runs(self):
        ticket = self.prepare()
        accepted = self.trial.reserve(ticket,"inflight")
        running = self.claim()
        self.trial.request("left-pending")
        stopped = self.call("cancel-window",{"window":"morning","reason":"停止场地试用"},"keeper")
        self.assertEqual(stopped["revision"],2)
        self.assertTrue(stopped["changed"])
        self.assertEqual(self.state(accepted["number"])["failure"],"window_closed")
        with self.rejected("claim_stale"):
            self.finish(running)
        self.assertEqual(self.call("grants",{"state":"unreviewed"},"reviewer")["items"],[])
        with self.rejected("review_state"):
            self.call("review-grant",{"grant":"left-pending","approved":True,"note":"晚批准"},"reviewer")
        self.assertEqual(self.call("windows",{})["items"],[])
        statement = self.gate.local("statement",{})
        self.assertTrue(self.gate.local("verify-statement",statement)["valid"])
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_cycle_model_supports_bounded_nested_inputs(self):
        self.gate.local("add-bench",{"bench":"cycle","org":"lab","adapter":"cycle-model","title":"试用节拍","parallel":1})
        self.trial.window("cycle-window",bench="cycle",operations=["estimate-cycle"],
                          limits={"estimate-cycle":{"cells":["inspection","packing"],"max_units":5}})
        self.trial.request("cycle-grant",window="cycle-window",operation="estimate-cycle",
                           limits={"max_repetitions":2})
        self.trial.approve("cycle-grant")
        ticket = self.trial.ticket("cycle-grant")
        with self.rejected("parameters"):
            self.trial.reserve(ticket,"not-granted",{"steps":[{"cell":"calibration","units":3}],"repetitions":2})
        allowed = self.trial.reserve(ticket,"cycle-plan",{
            "steps":[{"cell":"packing","units":5},{"cell":"inspection","units":2}],"repetitions":2})
        worker.once(self.gate,"cycle-worker","cycle")
        out = self.call("job-result",{"job":allowed["number"]})["data"]["output"]
        self.assertEqual(out["one_cycle_seconds"],72)
        self.assertEqual(out["all_seconds"],144)
        self.assertTrue(self.gate.local("inspect",{})["ok"])
