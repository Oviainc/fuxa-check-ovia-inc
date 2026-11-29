#!/usr/bin/env python3
"""Offline unit tests for fuxa_check.

Run with: python3 -m unittest test_fuxa_check -v
Standard library only. No network access.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import fuxa_check as checker

HERE = os.path.dirname(os.path.abspath(__file__))
AFFECTED = "1.3.2-2809"


def verdict_of(**kwargs):
    return checker.evaluate(**kwargs)["verdict"]


class VersionParsingTests(unittest.TestCase):
    def test_parse_affected_build_with_suffix(self):
        base, suffix = checker.parse_version("1.3.2-2809")
        self.assertEqual(base, (1, 3, 2))
        self.assertEqual(suffix, "2809")

    def test_parse_plain_release(self):
        base, suffix = checker.parse_version("1.3.3")
        self.assertEqual(base, (1, 3, 3))
        self.assertIsNone(suffix)

    def test_parse_v_prefixed(self):
        base, suffix = checker.parse_version("v1.3.3")
        self.assertEqual(base, (1, 3, 3))
        self.assertIsNone(suffix)

    def test_parse_embedded_in_text(self):
        base, suffix = checker.parse_version("FUXA 1.3.2-2809 (docker)")
        self.assertEqual(base, (1, 3, 2))
        self.assertEqual(suffix, "2809")

    def test_parse_garbage_returns_none(self):
        self.assertIsNone(checker.parse_version("not-a-version"))
        self.assertIsNone(checker.parse_version(""))
        self.assertIsNone(checker.parse_version(None))
        self.assertIsNone(checker.parse_version("1.3"))

    def test_classify_affected_exact_build(self):
        self.assertEqual(checker.classify_version(AFFECTED), "affected")

    def test_classify_patched_floor(self):
        self.assertEqual(
            checker.classify_version("1.3.3"), "patched_per_talos"
        )

    def test_classify_later_versions_patched(self):
        self.assertEqual(
            checker.classify_version("1.4.0"), "patched_per_talos"
        )
        self.assertEqual(
            checker.classify_version("2.0.0"), "patched_per_talos"
        )
        self.assertEqual(
            checker.classify_version("v1.3.4"), "patched_per_talos"
        )

    def test_classify_plain_132_without_suffix_unknown(self):
        # The affected build on record carries the -2809 suffix.
        # A bare 1.3.2 cannot be settled against the record.
        self.assertEqual(checker.classify_version("1.3.2"), "unknown")

    def test_classify_other_132_build_unknown(self):
        self.assertEqual(checker.classify_version("1.3.2-2700"), "unknown")

    def test_classify_earlier_versions_unknown(self):
        # The sources state no affected range, so earlier versions
        # get no guessed class.
        self.assertEqual(checker.classify_version("1.3.1"), "unknown")
        self.assertEqual(checker.classify_version("1.2.9"), "unknown")
        self.assertEqual(checker.classify_version("0.9.0"), "unknown")

    def test_classify_unparseable_unknown(self):
        self.assertEqual(checker.classify_version("garbage"), "unknown")
        self.assertEqual(checker.classify_version(""), "unknown")
        self.assertEqual(checker.classify_version(None), "unknown")


class TristateTests(unittest.TestCase):
    def test_true_spellings(self):
        for value in (True, 1, "true", "TRUE", "yes", "enabled", "on"):
            self.assertIs(checker.parse_tristate(value), True, repr(value))

    def test_false_spellings(self):
        for value in (False, 0, "false", "False", "no", "disabled", "off"):
            self.assertIs(checker.parse_tristate(value), False, repr(value))

    def test_unknown_spellings(self):
        for value in (None, "", "unknown", "n/a", "maybe"):
            self.assertIsNone(checker.parse_tristate(value), repr(value))


class ExposureTests(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(checker.normalize_exposure("internet"), "internet")
        self.assertEqual(checker.normalize_exposure("LAN"), "lan-only")
        self.assertEqual(checker.normalize_exposure("lan-only"), "lan-only")
        self.assertEqual(
            checker.normalize_exposure("localhost"), "localhost"
        )

    def test_unknown_values(self):
        self.assertEqual(checker.normalize_exposure(None), "unknown")
        self.assertEqual(checker.normalize_exposure(""), "unknown")
        self.assertEqual(checker.normalize_exposure("dmz"), "unknown")


class VerdictMatrixTests(unittest.TestCase):
    def test_exposed_guest_chain_confirmed(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled=True,
            guest_token_issuance=True,
            network_exposure="internet",
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertTrue(result["cluster_risk"])
        self.assertEqual(len(result["chain_notes"]), 1)
        self.assertIn("confirmed", result["chain_notes"][0])

    def test_exposed_guest_disabled_still_exposed(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled=True,
            guest_token_issuance=False,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertIn("stands on its own", result["chain_notes"][0])

    def test_exposed_guest_unknown_still_exposed(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled=True,
            guest_token_issuance=None,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertIn("unverified", result["chain_notes"][0])

    def test_exposed_accepts_string_facts(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled="true",
            guest_token_issuance="yes",
            network_exposure="internet",
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(result["nodered_enabled"], "true")
        self.assertEqual(result["guest_token_issuance"], "true")

    def test_not_exposed_nodered_disabled_with_cluster_risk(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled=False,
            guest_token_issuance=True,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_NOT_EXPOSED)
        self.assertTrue(result["cluster_risk"])
        joined = " ".join(result["reasons"])
        self.assertIn("CLUSTER RISK", joined)
        self.assertIn("CVE-2026-42949", joined)
        self.assertIn("does NOT depend", joined)

    def test_unknown_when_nodered_unknown_on_affected_build(self):
        result = checker.evaluate(
            fuxa_version=AFFECTED,
            nodered_enabled=None,
            guest_token_issuance=True,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_UNKNOWN)
        self.assertTrue(result["cluster_risk"])

    def test_patched_per_talos(self):
        result = checker.evaluate(
            fuxa_version="1.3.3",
            nodered_enabled=True,
            guest_token_issuance=True,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_PATCHED)
        self.assertFalse(result["cluster_risk"])
        self.assertIn("no fixed version", result["fix_source_caveat"])

    def test_patched_later_version(self):
        self.assertEqual(
            verdict_of(fuxa_version="1.4.2", nodered_enabled=True),
            checker.VERDICT_PATCHED,
        )

    def test_unknown_for_other_versions(self):
        for version in ("1.3.2", "1.3.2-2700", "1.3.1", "1.2.0",
                        "garbage", "", None):
            self.assertEqual(
                verdict_of(fuxa_version=version, nodered_enabled=True),
                checker.VERDICT_UNKNOWN,
                repr(version),
            )

    def test_exposure_never_gates_verdict(self):
        for exposure in ("internet", "lan-only", "localhost", "unknown"):
            self.assertEqual(
                verdict_of(
                    fuxa_version=AFFECTED,
                    nodered_enabled=True,
                    network_exposure=exposure,
                ),
                checker.VERDICT_EXPOSED,
                exposure,
            )
            self.assertEqual(
                verdict_of(
                    fuxa_version=AFFECTED,
                    nodered_enabled=False,
                    network_exposure=exposure,
                ),
                checker.VERDICT_NOT_EXPOSED,
                exposure,
            )

    def test_every_verdict_carries_remediation_and_caveat(self):
        cases = [
            dict(fuxa_version=AFFECTED, nodered_enabled=True),
            dict(fuxa_version=AFFECTED, nodered_enabled=False),
            dict(fuxa_version=AFFECTED, nodered_enabled=None),
            dict(fuxa_version="1.3.3", nodered_enabled=True),
            dict(fuxa_version="1.2.0", nodered_enabled=True),
        ]
        for kwargs in cases:
            result = checker.evaluate(**kwargs)
            self.assertTrue(result["remediation"], kwargs)
            self.assertIn("1.3.3", result["remediation"], kwargs)
            self.assertIn("no fixed version", result["fix_source_caveat"])
            self.assertIn("KEV", result["status_note"])


class InventoryTests(unittest.TestCase):
    def test_exposed_sample_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.json")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_patched_disabled_sample_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "patched-disabled-inventory.json")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(verdicts[0], checker.VERDICT_PATCHED)
        self.assertEqual(verdicts[1], checker.VERDICT_NOT_EXPOSED)

    def test_exposed_sample_csv_matches_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.csv")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_json_list_form(self):
        text = json.dumps([
            {"name": "a", "version": AFFECTED, "nodered": "false"},
            {"name": "b", "version": "1.3.3", "nodered": "true"},
        ])
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "a")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_NOT_EXPOSED,
        )
        self.assertEqual(
            checker.evaluate(**instances[1])["verdict"],
            checker.VERDICT_PATCHED,
        )

    def test_csv_text_with_aliases(self):
        text = (
            "host,version,nodered,guest_tokens,exposure\n"
            "hmi-9,1.3.2-2809,true,true,internet\n"
        )
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "hmi-9")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_EXPOSED,
        )

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text("   ")

    def test_non_object_entry_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text(json.dumps([42]))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = checker.main(argv)
        return code, buffer.getvalue()

    def test_cli_single_exposed_exit_1(self):
        code, out = self.run_cli([
            "--version", AFFECTED, "--nodered", "true",
            "--guest-tokens", "true", "--exposure", "internet",
        ])
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: EXPOSED", out)
        self.assertIn("CLUSTER RISK", out)

    def test_cli_single_patched_exit_0(self):
        code, out = self.run_cli([
            "--version", "1.3.3", "--nodered", "true",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: PATCHED-PER-TALOS", out)

    def test_cli_single_not_exposed_exit_0(self):
        code, out = self.run_cli([
            "--version", AFFECTED, "--nodered", "false",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: NOT EXPOSED VIA THIS PATH", out)

    def test_cli_no_args_exit_2(self):
        code = checker.main([])
        self.assertEqual(code, 2)

    def test_cli_inventory_exposed_exit_1(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(HERE, "samples", "exposed-inventory.json"),
        ])
        self.assertEqual(code, 1)
        self.assertIn("Summary: 3 instance(s) checked.", out)
        self.assertIn("EXPOSED: 3", out)

    def test_cli_inventory_patched_disabled_exit_0(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(HERE, "samples", "patched-disabled-inventory.json"),
        ])
        self.assertEqual(code, 0)
        self.assertIn("PATCHED-PER-TALOS: 1", out)
        self.assertIn("NOT EXPOSED VIA THIS PATH: 1", out)

    def test_cli_json_output_parseable(self):
        code, out = self.run_cli([
            "--version", AFFECTED, "--nodered", "true", "--json",
        ])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload[0]["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(payload[0]["cve"], "CVE-2026-42922")

    def test_cli_missing_inventory_file_exit_2(self):
        code = checker.main(["--inventory", "/nonexistent/nope.json"])
        self.assertEqual(code, 2)

    def test_cli_temp_csv_inventory(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False
        ) as handle:
            handle.write(
                "name,fuxa_version,nodered_enabled,"
                "guest_token_issuance,network_exposure\n"
                "tmp-hmi,1.3.3,true,false,lan-only\n"
            )
            path = handle.name
        try:
            code, out = self.run_cli(["--inventory", path])
            self.assertEqual(code, 0)
            self.assertIn("VERDICT: PATCHED-PER-TALOS", out)
        finally:
            os.unlink(path)


class LocalOnlyTests(unittest.TestCase):
    def test_no_network_modules_imported(self):
        path = os.path.join(HERE, "fuxa_check.py")
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("socket", "urllib", "requests", "http.client",
                       "ftplib", "telnetlib", "subprocess"):
            self.assertNotIn("import " + banned, source, banned)
            self.assertNotIn("from " + banned, source, banned)


if __name__ == "__main__":
    unittest.main()
