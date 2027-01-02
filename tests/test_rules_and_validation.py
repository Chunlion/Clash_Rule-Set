import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import build_rules
import validate


class RulesAndValidationTests(unittest.TestCase):
    def test_duplicate_region_tokens_are_rejected(self):
        with self.assertRaisesRegex(AssertionError, "duplicate filter token"):
            validate._assert_unique_regex_tokens("Anchor_EU", "Slovenia|Serbia|Slovenia")
        with self.assertRaisesRegex(AssertionError, "duplicate filter token"):
            validate._assert_unique_regex_tokens(
                "Anchor_EU",
                "(?<![a-z])(?:SI|SVN)(?![a-z])|(?<![a-z])(?:RS|SI)(?![a-z])",
            )

    def test_anchor_other_drift_is_rejected(self):
        config = validate.load_yaml(ROOT / "Rule-Set_DNS-Leak_Lite.yaml")
        config["Anchor_OT"] = config["Anchor_OT"].replace("Serbia|", "")
        with self.assertRaisesRegex(AssertionError, "Anchor_OT"):
            validate.validate_region_filters(config)

    def test_cross_ruleset_conflict_and_redundancy_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            rules_dir = Path(directory)
            (rules_dir / "Direct-custom.yaml").write_text(
                "domain_suffix_set:\n  - example.com\n", encoding="utf-8"
            )
            (rules_dir / "Crypto-extra.yaml").write_text(
                "domain_suffix_set:\n  - api.example.com\n", encoding="utf-8"
            )
            (rules_dir / "Crypto-custom.yaml").write_text(
                "domain_suffix_set:\n  - sub.api.example.com\n", encoding="utf-8"
            )
            conflicts = build_rules.find_cross_ruleset_conflicts(rules_dir)
            self.assertEqual(len(conflicts), 2)
            redundancies = build_rules.find_cross_ruleset_redundancies(rules_dir)
            self.assertEqual(len(redundancies), 1)
            self.assertIn("Crypto-custom.yaml", redundancies[0])
            self.assertIn("Crypto-extra.yaml", redundancies[0])

    def test_default_mihomo_path_honors_env_var(self):
        with mock.patch.dict(os.environ, {"MIHOMO_PATH": "/custom/mihomo"}, clear=False):
            self.assertEqual(build_rules.default_mihomo_path(), "/custom/mihomo")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MIHOMO_PATH", None)
            self.assertEqual(build_rules.default_mihomo_path(), "mihomo")


if __name__ == "__main__":
    unittest.main()
