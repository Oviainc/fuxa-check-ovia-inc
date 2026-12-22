#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""
FUXA SCADA/HMI exposure checker -- the CVE-2026-42922 cluster.

Checks one question per FUXA instance, from facts the operator
supplies: does the Node-RED authorization bypass published by Cisco
Talos as TALOS-2026-2419 (CVE-2026-42922, CVSS 3.1 9.8) reach the
instance, and do the two cluster partners in the same build apply?

Encoded facts (verified Nov 27, 2026; sources in README.md):
  - CVE-2026-42922 (CVSS 3.1 9.8, CWE-285): frangoteam FUXA
    1.3.2-2809, authorization bypass in /nodered. The allowDashboard
    callback verifies the JWT signature and never inspects the
    decoded identity or permission level. The /api/heartbeat route
    mints valid guest tokens for unauthenticated users. Chain: an
    unauthenticated user takes a guest JWT from /api/heartbeat,
    presents the token to /nodered, deploys malicious Node-RED
    flows, and executes arbitrary commands on the HMI host.
    Node-RED is an optional FUXA integration, disabled unless
    explicitly enabled.
  - CVE-2026-42949 (CVSS 3.1 5.6, TALOS-2026-2417): /api/runscript
    authorization/execution mismatch in the same build, allowing
    unauthenticated privileged script execution. The runscript path
    does not depend on the Node-RED integration.
  - CVE-2026-40063 (CVSS 3.1 5.3, TALOS-2026-2418): information
    disclosure in /nodered/fuxa/scripts in the same build, leaking
    script identifiers -- the knowledge the 42949 chain needs.
  - Fix status is SPLIT across the sources, and every report from
    the checker says so plainly: the CVE record lists no fixed
    version, while the Talos vendor note says the flaw was
    addressed in FUXA v1.3.3 (middleware rejects guest JWTs and
    refresh tokens, and requires an authenticated non-guest user
    or a valid API key).
  - As of Nov 27, 2026: no listing in the CISA Known Exploited
    Vulnerabilities catalog, no exploitation in the wild reported
    in the sources checked, EPSS 0.55% for CVE-2026-42922. No
    report from the checker claims otherwise.

Local-only by design (standing rule, Nov 27, 2026): cyber tools
run on the operator's own estate and make NO network calls of any
kind. The checker never probes, never fetches, and never scans.
Verdicts come only from supplied facts: command-line flags for one
instance, or an operator-supplied JSON/CSV inventory file.

Standard library only. Runs fully offline.
"""

import argparse
import csv
import json
import re
import sys

CVE_MAIN = "CVE-2026-42922"
CVE_RUNSCRIPT = "CVE-2026-42949"
CVE_SCRIPTS_LEAK = "CVE-2026-40063"

AFFECTED_BUILD = "1.3.2-2809"
AFFECTED_BASE = (1, 3, 2)
AFFECTED_SUFFIX = "2809"
FIXED_PER_TALOS_BASE = (1, 3, 3)

VERDICT_EXPOSED = "EXPOSED"
VERDICT_NOT_EXPOSED = "NOT EXPOSED VIA THIS PATH"
VERDICT_PATCHED = "PATCHED-PER-TALOS"
VERDICT_UNKNOWN = "UNKNOWN-NEEDS-MANUAL-CHECK"

FIX_SOURCE_CAVEAT = (
    "Fix-source caveat: the CVE record for CVE-2026-42922 lists no "
    "fixed version. The statement that the flaw was addressed in "
    "FUXA v1.3.3 comes from the Talos vendor note alone (middleware "
    "rejects guest JWTs and refresh tokens and requires an "
    "authenticated non-guest user or a valid API key). The two "
    "sources are split, and the checker reports both rather than "
    "settling the question."
)

STATUS_NOTE = (
    "Status note: as of Nov 27, 2026, CVE-2026-42922 has no CISA "
    "KEV listing and no exploitation in the wild reported in the "
    "sources checked; EPSS 0.55%."
)

CLUSTER_RISK_LINE = (
    "CLUSTER RISK: build 1.3.2-2809 also carries CVE-2026-42949 "
    "(CVSS 3.1 5.6) -- an authorization/execution mismatch in "
    "/api/runscript allowing unauthenticated privileged script "
    "execution. The runscript path does NOT depend on the Node-RED "
    "integration, so disabling Node-RED does not close the cluster. "
    "CVE-2026-40063 (CVSS 3.1 5.3) leaks script identifiers through "
    "/nodered/fuxa/scripts, supplying knowledge the runscript chain "
    "needs."
)

REMEDIATION = {
    VERDICT_EXPOSED: (
        "Upgrade FUXA to 1.3.3 or later per the Talos vendor note "
        "(the CVE record lists no fixed version -- see the "
        "fix-source caveat). Until the upgrade lands: disable the "
        "Node-RED integration, or restrict network reachability of "
        "/nodered and /api/heartbeat to trusted operator networks "
        "only; require authenticated non-guest users or valid API "
        "keys for dashboard access; review every deployed Node-RED "
        "flow for unknown or unexpected flows and remove any flow "
        "nobody on the operator team can account for. Apply the "
        "same upgrade to close the cluster partners "
        "(CVE-2026-42949 /api/runscript, CVE-2026-40063 script "
        "identifier disclosure), then re-run the checker."
    ),
    VERDICT_NOT_EXPOSED: (
        "The Node-RED integration is disabled, so the "
        "CVE-2026-42922 /nodered path is closed on the checked "
        "instance. Keep Node-RED disabled unless operations require "
        "the integration. The cluster is not closed: "
        "CVE-2026-42949 reaches /api/runscript without Node-RED, so "
        "restrict network reachability of /api/runscript and "
        "upgrade FUXA to 1.3.3 or later per the Talos vendor note "
        "on the normal patch cycle (the CVE record lists no fixed "
        "version -- see the fix-source caveat)."
    ),
    VERDICT_PATCHED: (
        "No action required for the CVE-2026-42922 cluster on the "
        "checked instance, per the Talos vendor note for 1.3.3 and "
        "later. Keep the Talos advisory on file next to the CVE "
        "record, because the record itself lists no fixed version. "
        "Where access allows, confirm the fixed middleware "
        "behaviour directly: guest JWTs and refresh tokens "
        "rejected at /nodered, authenticated non-guest user or "
        "valid API key required. Stay on the normal patch cycle."
    ),
    VERDICT_UNKNOWN: (
        "Confirm three facts by hand, then re-run the checker: "
        "(1) the exact FUXA version including the build suffix, "
        "from the instance itself or the deployment record -- the "
        "affected build on record is exactly 1.3.2-2809; (2) "
        "whether the Node-RED integration is enabled; (3) whether "
        "/api/heartbeat guest token issuance is enabled or has "
        "been observed. Until the facts settle, restrict network "
        "reachability of /nodered, /api/heartbeat and "
        "/api/runscript to trusted operator networks as a "
        "precaution, and plan the upgrade to 1.3.3 or later per "
        "the Talos vendor note."
    ),
}


# ---------------------------------------------------------------------------
# Fact parsing: versions and tri-state inputs
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z][0-9A-Za-z.\-]*))?",
    re.IGNORECASE,
)


def parse_version(raw):
    """
    Parse a FUXA version string.

    Returns (base_tuple, suffix_or_None), for example
    "1.3.2-2809" -> ((1, 3, 2), "2809") and "v1.3.3" ->
    ((1, 3, 3), None). Returns None when no three-part version
    can be found in the supplied text.
    """
    if raw is None:
        return None
    match = _VERSION_RE.search(str(raw).strip())
    if not match:
        return None
    base = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    suffix = match.group(4)
    return base, suffix


def classify_version(raw):
    """
    Classify a FUXA version string against the encoded facts.

    Returns one of: affected, patched_per_talos, unknown.
    Only the exact affected build on record (1.3.2-2809) earns the
    affected class, and only a base version at or past 1.3.3 earns
    patched_per_talos. Earlier versions, other builds of 1.3.2,
    and unparseable strings return unknown on purpose: the
    sources state no affected range, so no range gets guessed.
    """
    parsed = parse_version(raw)
    if parsed is None:
        return "unknown"
    base, suffix = parsed
    if base >= FIXED_PER_TALOS_BASE:
        return "patched_per_talos"
    if base == AFFECTED_BASE and suffix == AFFECTED_SUFFIX:
        return "affected"
    return "unknown"


_TRUE_WORDS = ("true", "yes", "on", "1", "enabled", "enable", "y")
_FALSE_WORDS = ("false", "no", "off", "0", "disabled", "disable", "n")


def parse_tristate(value):
    """
    Normalize a tri-state fact to True, False, or None (unknown).

    Accepts booleans, numbers, and the usual string spellings.
    Anything unrecognized, empty, or missing returns None, which
    the verdict logic treats as unknown -- never as false.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in _TRUE_WORDS:
        return True
    if text in _FALSE_WORDS:
        return False
    return None


_EXPOSURE_ALIASES = {
    "internet": "internet",
    "public": "internet",
    "internet-facing": "internet",
    "wan": "internet",
    "lan": "lan-only",
    "lan-only": "lan-only",
    "lan only": "lan-only",
    "internal": "lan-only",
    "localhost": "localhost",
    "local": "localhost",
    "loopback": "localhost",
    "unknown": "unknown",
    "": "unknown",
}


def normalize_exposure(value):
    """Normalize network exposure to internet / lan-only / localhost / unknown."""
    if value is None:
        return "unknown"
    text = str(value).strip().lower()
    return _EXPOSURE_ALIASES.get(text, "unknown")


def _tristate_word(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "unknown"


# ---------------------------------------------------------------------------
# Core verdict logic
# ---------------------------------------------------------------------------

def evaluate(name="", fuxa_version=None, nodered_enabled=None,
             guest_token_issuance=None, network_exposure=None):
    """
    Core verdict logic. Pure function, fully testable offline.

    name: optional instance label from the operator inventory.
    fuxa_version: version string, for example 1.3.2-2809 or 1.3.3.
    nodered_enabled: tri-state -- True, False, or None (unknown).
        Raw strings and booleans are normalized here.
    guest_token_issuance: tri-state -- whether /api/heartbeat
        guest token minting is enabled or has been observed.
    network_exposure: internet / lan-only / localhost / unknown.
        Exposure is severity context only, never a gate: no
        exposure value changes a verdict.
    """
    nodered = parse_tristate(nodered_enabled)
    guest = parse_tristate(guest_token_issuance)
    exposure = normalize_exposure(network_exposure)
    version_class = classify_version(fuxa_version)

    reasons = []
    chain_notes = []
    cluster_risk = False

    if version_class == "patched_per_talos":
        verdict = VERDICT_PATCHED
        reasons.append(
            "FUXA version "
            + repr(str(fuxa_version))
            + " sits at or past 1.3.3, the version the Talos vendor "
            "note names as addressing CVE-2026-42922."
        )
        reasons.append(FIX_SOURCE_CAVEAT)
    elif version_class == "unknown":
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "FUXA version "
            + repr(str(fuxa_version))
            + " cannot be settled against the encoded facts. The "
            "affected build on record is exactly 1.3.2-2809 and "
            "the Talos fix note names 1.3.3; earlier versions, "
            "other 1.3.2 builds, and unparseable strings fall "
            "outside both statements, and the sources state no "
            "affected range to guess from."
        )
    else:  # affected build 1.3.2-2809
        cluster_risk = True
        if nodered is True:
            verdict = VERDICT_EXPOSED
            reasons.append(
                "Affected build 1.3.2-2809 with the Node-RED "
                "integration enabled: the /nodered allowDashboard "
                "callback verifies the JWT signature and never "
                "inspects the decoded identity or permission "
                "level, so any validly signed token reaches "
                "Node-RED flow deployment and command execution "
                "on the HMI host (CVE-2026-42922, CVSS 3.1 9.8)."
            )
            if guest is True:
                chain_notes.append(
                    "Chain step confirmed on supplied facts: "
                    "/api/heartbeat guest token issuance is "
                    "enabled or observed, so the unauthenticated "
                    "entry point of the published chain is open "
                    "-- an unauthenticated user can mint a guest "
                    "JWT and present the token to /nodered."
                )
            elif guest is False:
                chain_notes.append(
                    "Chain step narrowed, verdict unchanged: "
                    "guest token issuance is reported disabled or "
                    "not observed, which narrows the "
                    "unauthenticated entry point, but the "
                    "allowDashboard callback flaw stands on its "
                    "own -- any validly signed token, guest or "
                    "otherwise, passes a signature-only check."
                )
            else:
                chain_notes.append(
                    "Chain step unverified: guest token issuance "
                    "on /api/heartbeat was supplied as unknown. "
                    "The verdict does not depend on the guest "
                    "step, because the allowDashboard callback "
                    "flaw stands on its own; confirm the "
                    "/api/heartbeat behaviour by hand."
                )
        elif nodered is False:
            verdict = VERDICT_NOT_EXPOSED
            reasons.append(
                "Affected build 1.3.2-2809, but the Node-RED "
                "integration is disabled, and Node-RED is an "
                "optional integration that stays off unless "
                "explicitly enabled. The CVE-2026-42922 /nodered "
                "path is closed on the checked instance."
            )
            reasons.append(CLUSTER_RISK_LINE)
        else:
            verdict = VERDICT_UNKNOWN
            reasons.append(
                "Affected build 1.3.2-2809, but Node-RED "
                "enablement was supplied as unknown. Exposure "
                "through CVE-2026-42922 turns entirely on whether "
                "the optional Node-RED integration is enabled, so "
                "no verdict can be settled until that fact is "
                "confirmed."
            )
            reasons.append(CLUSTER_RISK_LINE)

    if exposure == "internet":
        reasons.append(
            "Exposure context: internet-facing. Network exposure "
            "never changes a verdict, but an internet-facing HMI "
            "raises the urgency of every remediation step."
        )
    elif exposure == "lan-only":
        reasons.append(
            "Exposure context: LAN-only. Network exposure never "
            "changes a verdict; reachability is limited to the "
            "local network on the supplied facts."
        )
    elif exposure == "localhost":
        reasons.append(
            "Exposure context: localhost only. Network exposure "
            "never changes a verdict; reachability is limited to "
            "the host itself on the supplied facts."
        )
    else:
        reasons.append(
            "Exposure context: unknown. Network exposure never "
            "changes a verdict; the exposure value only sets "
            "urgency context, and no value was settled here."
        )

    return {
        "name": str(name or ""),
        "cve": CVE_MAIN,
        "cluster": [CVE_MAIN, CVE_RUNSCRIPT, CVE_SCRIPTS_LEAK],
        "version_input": "" if fuxa_version is None else str(fuxa_version),
        "version_class": version_class,
        "nodered_enabled": _tristate_word(nodered),
        "guest_token_issuance": _tristate_word(guest),
        "network_exposure": exposure,
        "verdict": verdict,
        "cluster_risk": cluster_risk,
        "reasons": reasons,
        "chain_notes": chain_notes,
        "remediation": REMEDIATION[verdict],
        "fix_source_caveat": FIX_SOURCE_CAVEAT,
        "status_note": STATUS_NOTE,
    }


# ---------------------------------------------------------------------------
# Inventory loading: JSON or CSV files supplied by the operator
# ---------------------------------------------------------------------------

_KEY_ALIASES = {
    "name": ("name", "instance", "host", "label"),
    "fuxa_version": ("fuxa_version", "version", "fuxa version"),
    "nodered_enabled": (
        "nodered_enabled", "nodered", "node_red_enabled", "node-red",
    ),
    "guest_token_issuance": (
        "guest_token_issuance", "guest_tokens", "guest_token",
        "heartbeat_guest_tokens",
    ),
    "network_exposure": ("network_exposure", "exposure", "network"),
}


def _pick(row, field):
    """Read a field from an inventory row through the alias table."""
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    for alias in _KEY_ALIASES[field]:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def normalize_instance(row, index=0):
    """Turn one raw inventory row into evaluate() arguments."""
    if not isinstance(row, dict):
        raise ValueError(
            "Inventory entry %d is not an object: %r" % (index, row)
        )
    name = _pick(row, "name")
    return {
        "name": "" if name is None else str(name),
        "fuxa_version": _pick(row, "fuxa_version"),
        "nodered_enabled": _pick(row, "nodered_enabled"),
        "guest_token_issuance": _pick(row, "guest_token_issuance"),
        "network_exposure": _pick(row, "network_exposure"),
    }


def load_inventory_text(text):
    """Parse inventory text as JSON first, then as CSV."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Inventory file is empty.")
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, dict):
            rows = data.get("instances")
            if rows is None:
                rows = [data]
        else:
            rows = data
        if not isinstance(rows, list):
            raise ValueError("JSON inventory must be a list of instances.")
        return [normalize_instance(row, i) for i, row in enumerate(rows)]
    reader = csv.DictReader(stripped.splitlines())
    if reader.fieldnames is None:
        raise ValueError("CSV inventory has no header row.")
    return [
        normalize_instance(row, i) for i, row in enumerate(reader)
    ]


def load_inventory_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return load_inventory_text(handle.read())


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_human(result):
    print("Instance: " + (result["name"] or "unnamed"))
    print("CVE: " + result["cve"] + " (FUXA Node-RED authorization bypass)")
    print(
        "Cluster: " + ", ".join(result["cluster"])
    )
    print("FUXA version checked: " + (result["version_input"] or "not supplied"))
    print("Version class: " + result["version_class"])
    print("Node-RED enabled: " + result["nodered_enabled"])
    print("Guest token issuance: " + result["guest_token_issuance"])
    print("Network exposure: " + result["network_exposure"])
    print("VERDICT: " + result["verdict"])
    for reason in result["reasons"]:
        print("Reason: " + reason)
    for note in result["chain_notes"]:
        print("Chain: " + note)
    if result["cluster_risk"] and result["verdict"] == VERDICT_EXPOSED:
        print(CLUSTER_RISK_LINE)
    print("Remediation: " + result["remediation"])
    print(result["status_note"])


def print_summary(results):
    counts = {}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
    print("=" * 60)
    print("Summary: %d instance(s) checked." % len(results))
    for verdict in (
        VERDICT_EXPOSED,
        VERDICT_NOT_EXPOSED,
        VERDICT_PATCHED,
        VERDICT_UNKNOWN,
    ):
        if counts.get(verdict):
            print("  %s: %d" % (verdict, counts[verdict]))


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "FUXA SCADA/HMI exposure checker for the "
            "CVE-2026-42922 cluster (TALOS-2026-2419 / 2418 / "
            "2417). Local-only: no network calls, no probing. "
            "Single-instance mode takes facts from flags; "
            "inventory mode reads an operator-supplied JSON or "
            "CSV file."
        )
    )
    parser.add_argument(
        "--version",
        dest="version",
        default=None,
        help="FUXA version for single-instance mode, for example 1.3.2-2809",
    )
    parser.add_argument(
        "--nodered",
        dest="nodered",
        default=None,
        choices=("true", "false", "unknown"),
        help="Whether the Node-RED integration is enabled.",
    )
    parser.add_argument(
        "--guest-tokens",
        dest="guest_tokens",
        default=None,
        choices=("true", "false", "unknown"),
        help="Whether /api/heartbeat guest token issuance is enabled or observed.",
    )
    parser.add_argument(
        "--exposure",
        dest="exposure",
        default=None,
        help="Network exposure context: internet, lan-only, localhost, unknown.",
    )
    parser.add_argument(
        "--name",
        dest="name",
        default="",
        help="Instance label for single-instance mode.",
    )
    parser.add_argument(
        "--inventory",
        dest="inventory",
        default=None,
        help="Path to an operator-supplied JSON or CSV inventory file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    results = []

    try:
        if args.inventory:
            instances = load_inventory_file(args.inventory)
            for instance in instances:
                results.append(evaluate(**instance))
        elif args.version is not None or args.nodered is not None:
            results.append(
                evaluate(
                    name=args.name,
                    fuxa_version=args.version,
                    nodered_enabled=args.nodered,
                    guest_token_issuance=args.guest_tokens,
                    network_exposure=args.exposure,
                )
            )
        else:
            build_parser().print_help(sys.stderr)
            print(
                "\nSupply --version and/or --nodered for a single "
                "instance, or --inventory for a file.",
                file=sys.stderr,
            )
            return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for index, result in enumerate(results):
            if index:
                print("-" * 60)
            print_human(result)
        if len(results) > 1:
            print_summary(results)

    if any(item["verdict"] == VERDICT_EXPOSED for item in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
