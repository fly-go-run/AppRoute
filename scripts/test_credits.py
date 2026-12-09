#!/usr/bin/env python3
"""python3 scripts/test_credits.py"""
import importlib.util
import os
import re
import unittest

here = os.path.dirname(__file__)
spec = importlib.util.spec_from_file_location("gen_credits", os.path.join(here, "gen-credits.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


class CreditsTests(unittest.TestCase):
    def test_every_section_of_third_party_md_is_listed_with_licence_and_link(self):
        with open(os.path.join(here, "..", "THIRD_PARTY.md"), encoding="utf-8") as f:
            items = gen.entries(f.read())
        names = [i["name"] for i in items]
        self.assertNotIn("mihomo (Meta branch)", names)
        self.assertIn("approute-rules rule sets (bundled snapshot)", names)
        page = gen.render(items)
        self.assertNotIn('href="https://github.com/metacubex/mihomo"', page)
        self.assertTrue(all(i["url"] or i["includes"] for i in items), "every entry needs a project link or a member list")

    def test_shipped_libraries_are_credited_with_their_licences(self):
        with open(os.path.join(here, "..", "THIRD_PARTY.md"), encoding="utf-8") as f:
            items = gen.entries(f.read())
        by_name = {re.sub(r"\s*\([^)]*\)\s*$", "", i["name"]): i for i in items}
        # MPL-2.0 needs the notice and the source address with the build.
        for name in ["XTLS/Xray-core", "XTLS/REALITY"]:
            self.assertEqual(by_name[name]["license"], "MPL-2.0", name)
            self.assertTrue(by_name[name]["url"], name)
        for name, license in [("apernet/hysteria", "MIT"), ("apernet/quic-go", "MIT"), ("tailscale.com", "BSD-3-Clause"),
                              ("refraction-networking/utls", "BSD-3-Clause"), ("apernet/hysteria BBR congestion controller", "MIT"),
                              ("gopkg.in/yaml.v3", "MIT and Apache-2.0"), ("dlclark/regexp2", "MIT"),
                              ("Go standard library and runtime", "BSD-3-Clause")]:
            self.assertEqual(by_name.get(name, {}).get("license"), license, name)
        page = gen.render(items)
        for shown in ["Xray-core", "REALITY", "Hysteria", "tsnet", "uTLS"]:
            self.assertIn(shown.lower(), page.lower(), shown)
        # A dependency group lists its members in the panel, not only its own heading.
        group = next(i for i in items if i["name"].startswith("Xray-core's other dependencies"))
        self.assertIn("google.golang.org/grpc", group["includes"])
        self.assertIn("google.golang.org/grpc", page)

    def test_every_direct_dependency_of_the_go_modules_is_in_third_party_md(self):
        with open(os.path.join(here, "..", "THIRD_PARTY.md"), encoding="utf-8") as f:
            doc = f.read().lower()
        for module in ["core", "V2"]:
            with open(os.path.join(here, "..", module, "go.mod"), encoding="utf-8") as f:
                text = f.read()
            mod_match = re.search(r"^module\s+(\S+)", text, re.M)
            own_root = mod_match.group(1).rsplit("/", 1)[0] + "/" if mod_match else ""
            for block in re.findall(r"require \((.*?)\)", text, re.S):
                for line in block.strip().splitlines():
                    if "// indirect" in line:
                        continue
                    path = line.split()[0]
                    if own_root and path.startswith(own_root):
                        continue  # our own module
                    parts = path.split("/")
                    key = "/".join(parts[1:3]) if parts[0] == "github.com" else path
                    self.assertIn(key.lower(), doc, f"{module}/go.mod requires {path}, which THIRD_PARTY.md does not mention")

    def test_a_heading_without_a_licence_is_not_an_entry_and_ends_the_previous_one(self):
        items = gen.entries("## A — MIT\n- Project: https://a.example/a\n### Ours\n- Project: https://b.example/b\n"
                            "### Group — MIT\n- Includes: x/y (MIT), z/w (BSD-3-Clause).\n")
        self.assertEqual([(i["name"], i["url"], i["includes"]) for i in items],
                         [("A", "https://a.example/a", None), ("Group", None, "x/y (MIT), z/w (BSD-3-Clause)")])

    def test_trailing_parenthetical_is_not_displayed(self):
        page = gen.render([{"name": "approute-rules rule sets (bundled snapshot)", "license": "MIT", "url": None}])
        self.assertIn("approute-rules rule sets<", page)
        self.assertNotIn("bundled snapshot", page)

    def test_markup_in_a_name_is_escaped(self):
        page = gen.render([{"name": "<b>x</b>", "license": "MIT", "url": None}])
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)


if __name__ == "__main__":
    unittest.main()
