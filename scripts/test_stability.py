import copy
from types import SimpleNamespace
import unittest

from stability import measure


class RecoveryReport(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(seconds=15, idle=10, recovery_ms=5000, rss_growth_mib=32)
        start = dict(phase="start", ms=0, round=0, fd=15, rss=4096, rejected=0, tcp=0, first_ms=0)
        self.rows = [start, dict(start, phase="stall", fd=111), dict(start, phase="idle")]
        for i in range(1, 52):
            self.rows.append(dict(start, phase="recovered", ms=10000+i*100, round=i,
                                  rejected=2600+(i-1)*52, tcp=i*20, udp=i*20, dns=i*20, first_ms=i))
        self.rows.append(dict(self.rows[-1], phase="end"))

    def test_transient_fd_and_rss_peaks(self):
        self.rows[7]["rss"] *= 20
        result = measure("ios", self.rows, self.args)
        self.assertEqual((result["fd_settled_max"], result["p95_ms"], result["max_ms"]), (15, 49, 51))

    def test_async_release_is_visible(self):
        for r in self.rows:
            r.update(before_drain=29, drain_ms=7)
        metrics = measure("android", self.rows, self.args)
        self.assertEqual((metrics["fd_before_drain_max"], metrics["drain_max_ms"]), (29, 7))
        self.assertEqual(metrics["fd_settled_max"], 15)

    def test_regressions(self):
        for label, index, change in [
            ("idle leak", 2, dict(fd=18)),
            ("fd leak", -1, dict(fd=24)),
            ("slow recovery", 5, dict(first_ms=5010)),
            ("missing tcp", 9, dict(tcp=0)),
            ("missing udp", 10, dict(udp=0)),
            ("missing dns", 11, dict(dns=0)),
            ("unexpected success", 12, dict(rejected=0)),
            ("short idle", 2, dict(ms=8000)),
            ("missing rounds", 13, dict(round=14)),
            ("incomplete", -1, dict(phase="recovered")),
        ]:
            with self.subTest(label=label), self.assertRaises(ValueError):
                rows = copy.deepcopy(self.rows)
                rows[index].update(change)
                measure("android", rows, self.args)

    def test_sustained_growth(self):
        for row in self.rows[15:20]:
            row["rss"] += 33 * 1024
        with self.assertRaisesRegex(ValueError, "常驻内存"):
            measure("ios", self.rows, self.args)

    def test_missing_results(self):
        for rows in ([], self.rows[:-1], self.rows[1:], self.rows[:2]+self.rows[3:]):
            with self.assertRaises(ValueError):
                measure("ios", rows, self.args)


if __name__ == "__main__":
    unittest.main()
