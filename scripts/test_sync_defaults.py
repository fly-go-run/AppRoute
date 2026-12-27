"""Exercise the build contract in a disposable checkout, without any SDK."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CATALOG = "rust-core/defaults.json"
EXAMPLE = "deploy/linux/config.example.yaml"
SCRIPT = "scripts/sync-defaults.py"
OUTPUTS = ("rust-core/src/generated_defaults.rs", "Shared/ProxyDefaults.swift",
           "Android/app/src/main/java/org/approute/android/ProxyDefaults.kt")


class DefaultsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in (SCRIPT, CATALOG, EXAMPLE, "TransparentProxy/RuleSets/manifest.txt", *OUTPUTS):
            dest = self.root / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(ROOT / name, dest)
        self.data = json.loads((self.root / CATALOG).read_text())

    def sync(self, check=False, success=True):
        (self.root / CATALOG).write_text(json.dumps(self.data))
        args = [sys.executable, str(self.root / SCRIPT)]
        if check:
            args.append("--check")
        result = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result.stderr

    def test_one_edit_propagates_and_check_does_not_write(self):
        self.sync(check=True)
        self.data["ruleInterval"] = 78239
        self.data["fakeIPRange"] = "198.19.0.1/17"
        error = self.sync(check=True, success=False)
        for name in OUTPUTS:
            self.assertIn(name, error)
            self.assertEqual((ROOT / name).read_bytes(), (self.root / name).read_bytes())
        self.sync()
        for name in OUTPUTS:
            text = (self.root / name).read_text()
            self.assertIn("78239", text)
            self.assertIn("198.19.0.1/17", text)
        self.sync(check=True)

    def test_gateway_follows_group_default_and_install_does_not_touch_other_fields(self):
        self.data["services"] = [[name, "$select" if name == "苹果服务" else target]
                                 for name, target in self.data["services"]]
        self.data["dns"]["gatewayInstall"][0] = "192.0.2.53:53"
        before = (self.root / EXAMPLE).read_text()
        self.sync()
        self.assertIn("RULE-SET,geosite-apple,节点选择", (self.root / OUTPUTS[0]).read_text())
        self.assertEqual((self.root / EXAMPLE).read_text(), before.replace("223.5.5.5:53", "192.0.2.53:53"))

    def test_invalid_policy_does_not_generate_partial_files(self):
        original = self.data
        for key, value in [
            ("countrySet", "geosite-cn"),
            ("sets", original["sets"][:-1]),
            ("services", [["Claude", "Claude"]] + original["services"][1:]),
            ("gatewayPrefix", ["unknown"]),
            ("compactPrefix", ["geoip-cn"]),
        ]:
            with self.subTest(key=key):
                self.data = {**original, key: value}
                self.sync(success=False)
                for name in (*OUTPUTS, EXAMPLE):
                    self.assertEqual((ROOT / name).read_bytes(), (self.root / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
