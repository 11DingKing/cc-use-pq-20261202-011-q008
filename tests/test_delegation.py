from concurrent.futures import ThreadPoolExecutor

from jointgate.execution import worker
from jointgate.values import Refusal

from support import Case


class Delegation(Case):
    def prepared(self, **grant):
        self.trial.window(quota=10)
        self.trial.request(**grant)
        self.trial.approve()
        self.pilot_ticket = self.trial.ticket()
        return self.pilot_ticket

    def test_concurrent_partner_and_vendor_fill_one_shared_quota(self):
        self.prepared(quota=2)
        delegated = self.prepare_delegation()
        tickets = {"pilot": self.pilot_ticket, "contractor": delegated}

        def submit(index):
            actor = "pilot" if index % 2 == 0 else "contractor"
            try:
                return self.trial.reserve(tickets[actor], f"shared-{index}", peer=actor)
            except Refusal as error:
                return error.code

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(submit, range(4)))
        accepted = [one for one in results if isinstance(one, dict)]
        self.assertEqual(len(accepted), 2)
        self.assertTrue(all(one in {"capacity", "quota"} for one in results if one not in accepted))
        self.assertEqual({one["grant_code"] for one in accepted}, {"trial-one"})
        worker.drain(self.gate, "shared-worker", 2)
        self.assertEqual(self.call("grant-state", {"grant": "trial-one"})["recorded_calls"], 2)
        with self.rejected("quota"):
            self.trial.reserve(self.pilot_ticket, "partner-over")
        with self.rejected("quota"):
            self.trial.reserve(delegated, "vendor-over", peer="contractor")
        self.assertEqual(self.call("delegation-state", {"delegation": "delegation-one"})["delegated_calls"],
                         len([one for one in accepted if one["delegation"] is not None]))
        self.assertTrue(self.gate.local("inspect", {})["ok"])

    def prepare_delegation(self, code="delegation-one", **change):
        self.trial.delegate(code, **change)
        self.trial.confirm_delegation(code)
        return self.trial.vendor_ticket(code)

    def test_partner_delegates_to_vendor_under_confirmed_terms(self):
        self.prepared(quota=6)
        proposed = self.trial.delegate()
        self.assertEqual(proposed["state"], "pending")
        self.assertEqual(proposed["vendor"], "contractor")
        with self.rejected("delegation_closed"):
            self.trial.vendor_ticket()
        terms = {"delegation": "delegation-one", "approved": True, "vendor": "contractor",
                 "limits": {"channels": ["temperature"], "max_samples": 5},
                 "ends": self.now + 120, "note": "扩大范围"}
        with self.rejected("delegation_terms"):
            self.call("review-delegation", terms, "keeper")
        confirmed = self.trial.confirm_delegation()
        self.assertEqual(confirmed["state"], "active")
        vendor_ticket = self.trial.vendor_ticket()
        self.assertEqual(vendor_ticket["ticket"]["delegation"], "delegation-one")
        self.assertEqual(vendor_ticket["ticket"]["peer"], "contractor")
        with self.rejected("parameters"):
            self.trial.reserve(vendor_ticket, "outside", {"channels": ["humidity"], "samples": 2},
                               peer="contractor")
        job = self.trial.reserve(vendor_ticket, "delegated-read", {"channels": ["temperature"], "samples": 3},
                                 peer="contractor")
        self.assertEqual(job["delegation"], "delegation-one")
        self.assertEqual(job["grant_code"], "trial-one")
        worker.once(self.gate, "vendor-worker")
        self.assertEqual(self.state(job["number"], "contractor")["state"], "done")
        with self.rejected("unknown"):
            self.call("job-result", {"job": job["number"]}, "contractor")
        result = self.call("job-result", {"job": job["number"]})
        self.assertEqual(result["data"]["output"]["series"][0]["samples"], [231, 235, 234])
        receipt = self.call("job-receipt", {"job": job["number"]}, "contractor")
        self.assertEqual(receipt["receipt"]["vendor"], "contractor")
        self.assertEqual(receipt["receipt"]["confirmed_by"], "keeper")
        self.assertEqual(receipt["receipt"]["delegated_by"], "pilot")
        self.assertNotIn("data", receipt["receipt"])
        self.assertTrue(self.gate.local("verify-receipt", receipt)["valid"])
        self.assertTrue(self.gate.local("inspect", {})["ok"])

    def test_partner_and_vendor_share_the_original_quota(self):
        self.prepared(quota=2)
        delegated = self.prepare_delegation()
        first = self.trial.reserve(self.pilot_ticket, "partner-call")
        second = self.trial.reserve(delegated, "vendor-call", peer="contractor")
        self.assertEqual({first["grant_code"], second["grant_code"]}, {"trial-one"})
        self.assertEqual(self.call("grant-state", {"grant": "trial-one"})["recorded_calls"], 2)
        with self.rejected("quota"):
            self.trial.reserve(delegated, "vendor-extra", peer="contractor")
        with self.rejected("quota"):
            self.trial.reserve(self.pilot_ticket, "partner-extra")
        self.assertTrue(self.gate.local("inspect", {})["ok"])

    def test_vendor_retry_keeps_one_charge_and_one_initiator(self):
        self.prepared(quota=6)
        delegated = self.prepare_delegation()
        args = {"channels": ["temperature"], "samples": 4}
        first = self.trial.reserve(delegated, "retry-call", args, ref="vendor-lost", peer="contractor")
        repeated = self.trial.reserve(delegated, "retry-call", args, ref="vendor-retry", peer="contractor")
        self.assertEqual(repeated, first | {"repeated": True})
        self.assertEqual(self.call("grant-state", {"grant": "trial-one"})["recorded_calls"], 1)
        with self.rejected("call_conflict"):
            self.trial.reserve(delegated, "retry-call", args | {"samples": 2}, peer="contractor")
        with self.rejected("unknown"):
            self.state(first["number"], "pilot")
        self.assertEqual(self.state(first["number"], "contractor")["number"], first["number"])
        trace = self.gate.local("trace-job", {"job": first["number"]})
        self.assertEqual(trace["job"]["delegation"], "delegation-one")
        self.assertEqual(trace["events"][0]["actor"], "contractor")

    def test_revocation_stops_only_delegated_work_and_keeps_charged_quota(self):
        self.prepared(quota=6)
        delegated = self.prepare_delegation()
        vendor_job = self.trial.reserve(delegated, "vendor-running", peer="contractor")
        partner_job = self.trial.reserve(self.pilot_ticket, "partner-running")
        claimed = self.claim("busy-worker")
        self.assertIn(claimed["job"], {vendor_job["number"], partner_job["number"]})
        revoked = self.call("revoke-delegation", {"delegation": "delegation-one", "reason": "改由企业自办"}, "pilot")
        self.assertTrue(revoked["changed"])
        self.assertEqual(self.state(vendor_job["number"], "contractor")["state"], "stopped")
        self.assertEqual(self.state(vendor_job["number"], "contractor")["failure"], "delegation_closed")
        if claimed["job"] == partner_job["number"]:
            with self.rejected("claim_stale"):
                self.finish(claimed)
            self.advance(15)
        newest = self.claim("busy-worker")
        self.assertEqual(newest["job"], partner_job["number"])
        self.finish(newest)
        self.assertEqual(self.state(partner_job["number"])["state"], "done")
        self.assertEqual(self.call("grant-state", {"grant": "trial-one"})["recorded_calls"], 2)
        with self.rejected("delegation_closed"):
            self.trial.vendor_ticket()
        with self.rejected("delegation_closed"):
            self.trial.reserve(delegated, "vendor-late", peer="contractor")
        self.assertTrue(self.gate.local("inspect", {})["ok"])

    def test_vendor_cannot_subdelegate_and_partner_reads_own_result(self):
        self.prepared(quota=6)
        delegated = self.prepare_delegation()
        self.trial.add("second-vendor", "vendor-shop", "partner")
        with self.rejected("unknown"):
            self.call("propose-delegation", {"delegation": "second", "grant": "trial-one",
                       "vendor": "second-vendor", "operation": "read-sensors",
                       "limits": {"channels": ["temperature"], "max_samples": 2},
                       "ends": self.now + 60, "purpose": "转授"}, "contractor")
        job = self.trial.reserve(delegated, "vendor-read", peer="contractor")
        worker.once(self.gate, "vendor-worker")
        self.assertEqual(self.call("job-state", {"job": job["number"]}, "contractor")["number"], job["number"])
        with self.rejected("unknown"):
            self.call("job-state", {"job": job["number"]}, "pilot")
        with self.rejected("unknown"):
            self.call("job-result", {"job": job["number"]}, "contractor")
        self.assertEqual(self.call("job-result", {"job": job["number"]})["job"], job["number"])
        self.assertEqual(self.call("delegations", {}, "contractor")["items"][0]["code"], "delegation-one")
        self.assertEqual(self.call("delegations", {}, "reviewer")["items"][0]["code"], "delegation-one")
        self.assertEqual(self.call("delegations", {}, "keeper")["items"][0]["code"], "delegation-one")
        self.assertTrue(self.gate.local("inspect", {})["ok"])
