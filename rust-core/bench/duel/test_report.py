"""Small deterministic checks independent of host performance."""
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import report


class ReportTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "example.jsonl"
        self.rows = [dict(reference=report.REFERENCE, rounds=2, cases="direct,socks5,ss",
                          udp=True, arch="arm64", connections=1500, window="3s", warm="700ms")]
        for mode in report.MODES:
            for i, order in enumerate([report.CORES, report.CORES[::-1]], start=1):
                for core in order:
                    # Paired speed ratios are 1 and 2. A ratio of medians would
                    # instead give 7/4 because reference changes between pairs.
                    ref = 1 if i == 1 else 3
                    factor = i if core == "approute" else 1
                    m = {key: ref * factor for key, _, _ in report.RATE}
                    m.update({key: ref / factor for key, _, _ in report.OTHER + report.CPU})
                    m.update(udp_lost=0, sampled_ms=98, lifetime_ms=100)
                    for stage in ["D", "U", "E", "udp", "connect"]:
                        m[f"upstream_{stage}_ms"] = 2
                    self.rows.append(dict(core=core, mode=mode, round=i, metrics=m))

    def load(self):
        self.path.write_text("\n".join(map(json.dumps, self.rows)), encoding="utf-8")
        return report.load(self.path)

    def test_paired_summary(self):
        result = io.StringIO()
        with redirect_stdout(result):
            report.report(*self.load())
        self.assertIn("15 项处理速率 ↑ | +50.0%", result.getvalue())
        self.assertIn("15 项单位工作量 CPU ↓ | -25.0%", result.getvalue())

    def test_stages_only(self):
        self.rows[0].update(connect_only=True, udp=False)
        for row in self.rows[1:]:
            m = row["metrics"]
            row["metrics"] = {k: m[k] for k in (
                "connect_s", "cpu_connect", "p50_us", "p95_us", "rss_MiB",
                "sampled_ms", "lifetime_ms", "upstream_connect_ms"
            )}
            row["metrics"].update(open_p50_us=42, echo_close_p50_us=31)
        result = io.StringIO()
        with redirect_stdout(result):
            report.report(*self.load())
        self.assertIn("42.0 | 31.0", result.getvalue())
        self.assertNotIn("15 项处理速率", result.getvalue())

    def test_missing_pair(self):
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.load()

    def test_duplicate_result(self):
        self.rows[-1] = self.rows[-2]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load()

    def test_idle_upstream(self):
        self.rows[-1]["metrics"]["upstream_udp_ms"] = 0
        with self.assertRaisesRegex(ValueError, "upstream idle"):
            self.load()


if __name__ == "__main__":
    unittest.main()
