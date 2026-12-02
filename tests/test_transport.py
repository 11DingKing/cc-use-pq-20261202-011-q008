from copy import deepcopy
import socket
import ssl
import struct

from jointgate.network import frames, trust
from jointgate.network.service import Connection
from jointgate.values import Refusal

from support import Case


class Communications(Case):
    def test_tls_admission_uses_actual_leaf_not_body_strings(self):
        ticket = self.prepare()
        self.trial.add("other","factory","partner")
        self.trial.people["not-listed"] = self.trial.certificates.issue("not-listed")
        with self.rejected("identity"):
            self.call("windows",{},"not-listed")
        with self.rejected("ticket_identity"):
            self.trial.reserve(ticket,"cross-certificate",peer="other")
        copied = deepcopy(ticket)
        copied["ticket"]["peer"]="other"
        copied["ticket"]["cert"]=self.trial.people["other"]["fingerprint"]
        with self.rejected("ticket_proof"):
            self.trial.reserve(copied,"own-name",peer="other")
        legal=self.trial.reserve(ticket,"real-owner")
        with self.rejected("unknown"):
            self.state(legal["number"],"other")
        self.assertEqual(self.gate.local("inspect",{})["counts"]["jobs"],1)

    def test_missing_client_certificate_and_wrong_host_fail_transport(self):
        regular = self.trial.people["pilot"]
        with self.rejected("tls"):
            self.trial.connection("pilot","wrong-host.example").call("windows","query-main",{})
        bare = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        bare.minimum_version = ssl.TLSVersion.TLSv1_3
        bare.set_alpn_protocols(["jointgate/1"])
        bare.load_verify_locations(cafile=self.trial.certificates.ca)
        with self.assertRaises(Refusal) as caught:
            Connection(bare,self.trial.port).call("windows","no-cert",{})
        self.assertIn(caught.exception.code,{"tls","incomplete","transport"})
        self.assertEqual(self.call("windows",{})["items"],[])
        self.assertEqual(trust.read_fingerprint(regular["cert"]),regular["fingerprint"])

    def test_unnegotiated_application_protocol_cannot_submit(self):
        detail = self.trial.people["pilot"]
        context = trust.client(self.trial.certificates.ca,detail["cert"],detail["key"])
        context.set_alpn_protocols(["other/1"])
        with socket.create_connection(("127.0.0.1",self.trial.port)) as sock:
            with context.wrap_socket(sock,server_hostname="localhost") as secured:
                denied = frames.receive(secured,frames.RESPONSE_LIMIT)
        self.assertEqual(denied["error"]["code"],"tls_protocol")
        self.assertIsNone(denied["reference"])
        self.assertEqual(self.gate.local("inspect",{})["counts"]["jobs"],0)

    def raw_frame(self, payload, length=None):
        detail = self.trial.people["pilot"]
        context = trust.client(self.trial.certificates.ca,detail["cert"],detail["key"])
        with socket.create_connection(("127.0.0.1",self.trial.port),timeout=3) as raw:
            with context.wrap_socket(raw,server_hostname="localhost") as secured:
                secured.sendall(struct.pack("!I",len(payload) if length is None else length)+payload)
                return frames.receive(secured,frames.RESPONSE_LIMIT)

    def test_frames_accept_only_bounded_unique_integer_json(self):
        invalid=[
            (b"{}",frames.REQUEST_LIMIT+1,"size"),
            (b'{"format":1,"format":1}',None,"shape"),
            (b'{"budget":4.1}',None,"shape"),
            (b'{"budget":NaN}',None,"shape"),
            (b'\xff',None,"shape"),
        ]
        for data,length,reason in invalid:
            with self.subTest(reason=reason,payload=data):
                error=self.raw_frame(data,length)
                self.assertEqual(error["error"]["code"],reason)
                self.assertIsNone(error["reference"])
        self.assertEqual(self.call("windows",{})["items"],[])

    def test_network_does_not_expose_local_control_or_evidence(self):
        for request in ("add-org","claim","inspect","events","verify-receipt","complete","replace-peer"):
            with self.subTest(request=request):
                with self.rejected("action"):
                    self.call(request,{})
        self.assertTrue(self.gate.local("inspect",{})["ok"])

    def test_certificate_replacement_closes_old_jobs_without_inheriting(self):
        pending=self.trial.reserve(self.prepare(),"old-peer")["number"]
        previous=self.claim()
        new=self.trial.certificates.issue("pilot-new")
        self.trial.people["pilot-new"]=new
        changed=self.gate.local("replace-peer",{"prior":"pilot","replacement":"pilot-new",
                   "fingerprint":new["fingerprint"],"reason":"替换试用终端证书"})
        self.assertEqual(changed["registration"]["org"],"factory")
        with self.rejected("identity"):
            self.state(pending)
        with self.rejected("unknown"):
            self.state(pending,"pilot-new")
        with self.rejected("unknown"):
            self.call("issue-ticket",{"grant":"trial-one"},"pilot-new")
        with self.rejected("claim_stale"):
            self.finish(previous)
        trace=self.gate.local("trace-job",{"job":pending})
        self.assertEqual(trace["job"]["failure"],"peer_closed")
        self.assertEqual(trace["attempts"][0]["outcome"],"peer_closed")
        old_list=self.gate.local("clients",{"org":"factory","state":"closed"})
        self.assertEqual(old_list["items"][0]["successor"],"pilot-new")
        lineage=self.gate.local("credential-history",{"peer":"pilot-new"})["lineage"]
        self.assertEqual(lineage[0]["prior"],"pilot")
        self.assertTrue(self.gate.local("inspect",{})["ok"])
