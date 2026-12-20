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
        for name, license in [("tailscale-rs", "BSD-3-Clause"), ("geiserx_ts_tka", "BSD-3-Clause"),
                              ("smoltcp", "0BSD"), ("kameo", "MIT OR Apache-2.0")]:
            self.assertEqual(by_name[name]["license"], license, name)
            self.assertTrue(by_name[name]["url"], name)
        page = gen.render(items)
        for shown in ["QuickJS-NG", "Hyper", "tailscale-rs"]:
            self.assertIn(shown, page)
        for obsolete in ["Xray-core", "MPL-2.0", "tsnet", "dyn-eq"]:
            self.assertNotIn(obsolete, page)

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
