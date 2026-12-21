"""Synthetic validation of attribution, including negative controls."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class LabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "flows.jsonl"
        self.probe = self.root / "probe.log"
        timestamp = "2026-01-01T00:00:00Z"
        self.flow = dict(pid=123, timestamp=timestamp, id="a", proto="udp", handling="core",
                         remoteEndpoint="192.0.2.1:4444")
        self.update = dict(flowID="a", timestamp=timestamp, closedAt=timestamp,
                           chain=["DIRECT"], uploadBytes=128, downloadBytes=128)
        self.probe.write_text("pid=123 time=1767225600 mode=connected target=192.0.2.1 port=4444\n"
                              " time=1767225600 reply=0 from=192.0.2.1 port=4444 bytes=128 echo=1 "
                              "pktinfo=0 dst=- ifindex=0 ctrunc=0 so_error=0\n")

    def write(self):
        self.log.write_text(json.dumps(self.flow) + "\n" + json.dumps(self.update) + "\n")

    def verify(self, group, expected):
        self.write()
        result = subprocess.run([sys.executable, HERE / "verify.py", group, self.probe, "--log-dir", self.root],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)

    def test_group_and_route(self):
        self.verify("B", True)
        self.verify("C", False)
        self.verify("D", False)
        self.update["chain"] = ["proxy"]
        self.verify("C", True)
        self.verify("B", False)
        self.flow.update(handling="direct", reason="native-udp")
        self.verify("D", True)
        self.flow["reason"] = "core-unavailable"
        self.verify("D", False)

    def test_inconclusive_evidence_rejected(self):
        for key, value in [("pid", 999), ("timestamp", "2026-01-01T00:01:30Z"),
                           ("remoteEndpoint", "192.0.2.1:5555")]:
            original = self.flow[key]
            self.flow[key] = value
            self.verify("B", False)
            self.flow[key] = original
        self.update["downloadBytes"] = 0
        self.verify("B", False)
        self.update["downloadBytes"] = 128
        self.probe.write_text(self.probe.read_text().replace("from=192.0.2.1", "from=192.0.2.2"))
        self.verify("B", False)

    def test_missing_download_is_not_zero(self):
        for value, expected in [(0, 1), (None, 0), (128, 0)]:
            self.update["downloadBytes"] = value
            self.write()
            result = subprocess.check_output([sys.executable, HERE / "loop_check.py", self.log, "--minimum", "1"],
                                             text=True)
            self.assertTrue(result.strip().endswith(f"pairs {expected}"), result)


if __name__ == "__main__":
    unittest.main()
