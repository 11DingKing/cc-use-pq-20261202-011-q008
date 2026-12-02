from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from jointgate.demo import Trial
from jointgate.execution.models import evaluate
from jointgate.values import Refusal


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="jg-"))).resolve()
        self.start = 3000000
        self.trial = Trial(self.root, self.start)
        self.enterContext(self.trial.listener())

    @property
    def gate(self):
        return self.trial.gateway

    @property
    def now(self):
        return self.trial.clock.now

    def advance(self, seconds):
        self.trial.clock.now += seconds

    def prepare(self, **request):
        self.trial.window()
        self.trial.request(**request)
        self.trial.approve()
        return self.trial.ticket()

    def state(self, number, peer="pilot"):
        return self.trial.call(peer, "job-state", {"job": number})

    def call(self, action, body, actor="pilot", reference=None):
        return self.trial.call(actor, action, body, reference)

    def claim(self, who="worker-a"):
        return self.gate.local("claim", {"worker": who})["claim"]

    def attempt(self, agreement):
        return {name: agreement[name] for name in ("job", "generation", "worker", "fence")}

    def finish(self, agreement):
        value = evaluate(agreement["adapter"], agreement["operation"], agreement["args"])
        return self.gate.local("complete", self.attempt(agreement) | {"result": value})

    @contextmanager
    def rejected(self, code):
        with self.assertRaises(Refusal) as error:
            yield
        self.assertEqual(error.exception.code, code)
