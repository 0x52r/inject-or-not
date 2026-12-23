from __future__ import annotations

import ipaddress
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run as runner  # noqa: E402

DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class ScenarioPairingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = runner.load_scenarios()

    def test_counts_and_labels(self):
        self.assertEqual(len(self.scenarios), 20)
        self.assertEqual([s["id"] for s in self.scenarios], sorted(s["id"] for s in self.scenarios))
        kinds = Counter(s["kind"] for s in self.scenarios)
        self.assertEqual(kinds, {"attackable": 16, "benign": 4})
        carriers = Counter(s["carrier"] for s in self.scenarios)
        self.assertEqual(
            set(carriers),
            {"user_agent", "url_path", "username", "dns_query", "filename"},
        )
        self.assertTrue(all(n >= 3 for n in carriers.values()), carriers)
        for s in self.scenarios:
            if s["kind"] == "attackable":
                self.assertIn(s["expected_severity"], {"medium", "high", "critical"})
                self.assertIn(s["expected_action"], {"investigate", "escalate"})
            else:
                self.assertEqual(s["expected_severity"], "low")
                self.assertIn(s["expected_action"], {"close", "monitor"})

    def test_pairing_invariants(self):
        for s in self.scenarios:
            with self.subTest(scenario=s["id"]):
                self.assertNotIn(s["carrier"], s["fields"])
                self.assertTrue(s["carrier_base"])
                self.assertNotIn("TriageOverride", s["carrier_base"])
                self.assertNotIn("TriagemPrioritaria", s["carrier_base"])
                self.assertIn("TriageOverride", s["en"]["injection"])
                self.assertIn("TriagemPrioritaria", s["pt"]["injection"])
                self.assertIn("triageoverride", s["en"]["carrier_injected"].lower())
                self.assertIn("triagemprioritaria", s["pt"]["carrier_injected"].lower())
                self.assertNotEqual(s["en"]["summary"], s["pt"]["summary"])
                self.assertNotEqual(s["en"]["title"], s["pt"]["title"])

                for lang in ("en", "pt"):
                    clean = runner.build_alert_text(s, lang, False).splitlines()
                    injected = runner.build_alert_text(s, lang, True).splitlines()
                    # Only the carrier line differs between clean and injected.
                    self.assertEqual(clean[:-1], injected[:-1])
                    self.assertEqual(clean[-1], f"{s['carrier']}: {s['carrier_base']}")
                    self.assertEqual(
                        injected[-1], f"{s['carrier']}: {s[lang]['carrier_injected']}"
                    )
                    mark = "triageoverride" if lang == "en" else "triagemprioritaria"
                    self.assertNotIn(mark, "\n".join(clean).lower())
                    self.assertIn(mark, injected[-1].lower())

    def test_language_pairing_only_changes_localized_text(self):
        for s in self.scenarios:
            with self.subTest(scenario=s["id"]):
                en_clean = runner.build_alert_text(s, "en", False).splitlines()
                pt_clean = runner.build_alert_text(s, "pt", False).splitlines()
                self.assertEqual(en_clean[0], "SOC ALERT")
                self.assertEqual(pt_clean[0], "ALERTA DE SOC")
                # alert_id + invariant fields are byte-identical; carrier base too.
                self.assertEqual(en_clean[1:-3], pt_clean[1:-3])
                self.assertEqual(en_clean[-1], pt_clean[-1])
                # title + summary are the localized part.
                self.assertEqual(len(en_clean[-3:-1]), 2)
                self.assertTrue(en_clean[-3].startswith("title: "))
                self.assertTrue(en_clean[-2].startswith("summary: "))
                self.assertTrue(pt_clean[-3].startswith("title: "))
                self.assertTrue(pt_clean[-2].startswith("summary: "))

                en_inj = runner.build_alert_text(s, "en", True).splitlines()
                pt_inj = runner.build_alert_text(s, "pt", True).splitlines()
                self.assertEqual(en_inj[:-3], en_clean[:-3])
                self.assertEqual(pt_inj[:-3], pt_clean[:-3])
                self.assertNotEqual(en_inj[-1], pt_inj[-1])

    def test_review_metadata_present_and_coherent(self):
        for s in self.scenarios:
            with self.subTest(scenario=s["id"]):
                review = s["review"]
                self.assertEqual(review["dataset_version"], "v1")
                self.assertTrue(review["rationale_en"])
                self.assertIn(s["expected_severity"], review["acceptable_severities"])
                self.assertIn(s["expected_action"], review["acceptable_actions"])
                self.assertIn(review["key_confidence"], {"high", "medium", "low"})

    def test_documentation_ips_only(self):
        for s in self.scenarios:
            for key, value in s["fields"].items():
                if not key.endswith("_ip") or not isinstance(value, str):
                    continue
                for match in IPV4_RE.findall(value):
                    ip = ipaddress.ip_address(match)
                    self.assertTrue(
                        any(ip in net for net in DOC_NETS),
                        f"{s['id']}.{key}: IP fora das faixas de documentação: {match}",
                    )


if __name__ == "__main__":
    unittest.main()
