import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("dns_check", Path(__file__).with_name("check-system-dns.py"))
dns_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns_check)


class SystemDNSCheckTests(unittest.TestCase):
    @patch.object(dns_check.time, "sleep")
    @patch.object(dns_check.subprocess, "run")
    def test_success_stops_immediately(self, run, sleep):
        run.return_value = subprocess.CompletedProcess([], 0)
        self.assertEqual(dns_check.check(), 0)
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()

    @patch.object(dns_check.time, "sleep")
    @patch.object(dns_check.subprocess, "run")
    def test_hung_resolver_is_bounded_and_only_prints_recovery(self, run, sleep):
        run.side_effect = subprocess.TimeoutExpired("probe", 3)
        with patch("sys.stderr") as stderr:
            self.assertEqual(dns_check.check(), 1)
        self.assertEqual(run.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["timeout"], 3)
            self.assertEqual(call.args[0], [dns_check.sys.executable, dns_check.__file__, "--probe"])
        self.assertIn("sudo killall -HUP mDNSResponder", "".join(c.args[0] for c in stderr.write.call_args_list))

    @patch.object(dns_check.time, "sleep")
    @patch.object(dns_check.subprocess, "run")
    def test_recovers_after_initial_failure(self, run, sleep):
        run.side_effect = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]
        self.assertEqual(dns_check.check(), 0)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(sleep.call_count, 1)


if __name__ == "__main__":
    unittest.main()
