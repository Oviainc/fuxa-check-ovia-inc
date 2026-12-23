# FUXA Check, an OVIA original

Check FUXA SCADA and HMI installations against CVE-2026-42922 and the Cisco Talos FUXA vulnerability cluster, from supplied facts or an inventory file.

Sample output, single-instance mode on an exposed instance:

```text
Instance: plant-a-hmi-01
CVE: CVE-2026-42922 (FUXA Node-RED authorization bypass)
VERDICT: EXPOSED
Chain: Chain step confirmed on supplied facts: /api/heartbeat guest
token issuance is enabled or observed, so the unauthenticated entry
point of the published chain is open -- an unauthenticated user can
mint a guest JWT and present the token to /nodered.
```

Run it: `python3 fuxa_check.py --version 1.3.2-2809 --nodered true --guest-tokens true --exposure internet --name plant-a-hmi-01`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the FUXA SCADA/HMI checker, built by OVIA from the CVE watch: a local, offline checker for the frangoteam FUXA vulnerability cluster published by Cisco Talos, headed by CVE-2026-42922 at CVSS 9.8. Verdicts come only from facts the operator supplies, and nothing supplied to the checker leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

The Talos cluster against the FUXA 1.3.2-2809 build is an authorisation failure at the top of the severity scale: the signature gets checked, the identity never does. SCADA and HMI estates are exactly where a checker must never probe, fetch or scan, so the tool was built local-only from the first line: command-line flags for one instance, or an operator-supplied inventory file for the estate.

# FUXA SCADA/HMI Checker — the CVE-2026-42922 Cluster

A local, offline checker for the frangoteam FUXA vulnerability
cluster published by Cisco Talos on the 1.3.2-2809 build:
CVE-2026-42922 (CVSS 3.1 **9.8**) with cluster partners
CVE-2026-42949 (5.6) and CVE-2026-40063 (5.3). Python 3, standard
library only.

**Local-only by design.** Cyber tools run on the operator's own
estate, and the checker makes no network calls of any kind: no
probing, no fetching, no scanning. Verdicts come only from facts
the operator supplies — command-line flags for one instance, or an
operator-supplied JSON/CSV inventory file. Nothing supplied to the
checker leaves the machine.

## The cluster

### CVE-2026-42922 — signature checked, identity never checked (9.8)

- Advisory: TALOS-2026-2419; weakness CWE-285 (improper
  authorization)
- Affected build on record: FUXA **1.3.2-2809**
- Detail: the `allowDashboard` callback guarding `/nodered`
  verifies the JWT signature and never inspects the decoded
  identity or permission level. The `/api/heartbeat` route mints
  valid guest tokens for unauthenticated users. The published
  chain runs: unauthenticated user takes a guest JWT from
  `/api/heartbeat`, presents the token to `/nodered`, deploys
  malicious Node-RED flows, and executes arbitrary commands on
  the HMI host.
- Node-RED is an optional FUXA integration, disabled unless
  explicitly enabled. Enablement is the fact the verdict turns
  on.

### CVE-2026-42949 — runscript authorization mismatch (5.6)

- Advisory: TALOS-2026-2417
- Detail: an authorization/execution mismatch in
  `/api/runscript` on the same build lets an unauthenticated
  attacker execute a privileged script. The runscript path does
  **not** depend on the Node-RED integration, so disabling
  Node-RED never closes the cluster on an affected build.

### CVE-2026-40063 — script identifier disclosure (5.3)

- Advisory: TALOS-2026-2418; weakness CWE-200
- Detail: `/nodered/fuxa/scripts` leaks script information to a
  specially crafted unauthenticated request — the identifiers
  the runscript chain needs.

### Fix status — the sources are split, and reports say so

The CVE record for CVE-2026-42922 lists **no fixed version**. The
Talos vendor note says the flaw was addressed in FUXA **v1.3.3**:
the middleware rejects guest JWTs and refresh tokens and requires
an authenticated non-guest user or a valid API key. The checker
encodes both statements, names the patched verdict
PATCHED-PER-TALOS, and prints the split-source caveat with every
patched verdict instead of settling a question the sources leave
open.

Status as of November 27, 2026: no listing in the CISA Known
Exploited Vulnerabilities catalog, no exploitation in the wild
reported in the sources checked, EPSS 0.55% for CVE-2026-42922.
Reports from the checker never claim otherwise.

## Usage

Single-instance mode — facts from flags:

```bash
python3 fuxa_check.py --version 1.3.2-2809 --nodered true --guest-tokens true --exposure internet --name plant-a-hmi-01
python3 fuxa_check.py --version 1.3.3 --nodered true
```

Flags: `--version` (FUXA version, build suffix included when
known), `--nodered` (`true` / `false` / `unknown`),
`--guest-tokens` (`true` / `false` / `unknown` — whether
`/api/heartbeat` guest token issuance is enabled or has been
observed), `--exposure` (`internet` / `lan-only` / `localhost` /
`unknown`, severity context only, never a gate), `--name`
(instance label), `--json` (machine-readable output).

Inventory mode — a JSON or CSV file the operator supplies:

```bash
python3 fuxa_check.py --inventory samples/exposed-inventory.json
python3 fuxa_check.py --inventory samples/exposed-inventory.csv
python3 fuxa_check.py --inventory samples/patched-disabled-inventory.json
```

JSON form is a list of instance objects, or an object with an
`instances` list. CSV form takes a header row. Recognised keys:
`name`, `fuxa_version` (alias `version`), `nodered_enabled`
(alias `nodered`), `guest_token_issuance` (alias `guest_tokens`),
`network_exposure` (alias `exposure`). Tri-state values accept
booleans and the usual spellings (`true/yes/enabled`,
`false/no/disabled`, `unknown`); anything unrecognized counts as
unknown, never as false.

Exit codes: `1` when any checked instance returns EXPOSED, `0`
when none does, `2` on a usage or input error.

Sample output, single-instance mode on an exposed instance:

```text
Instance: plant-a-hmi-01
CVE: CVE-2026-42922 (FUXA Node-RED authorization bypass)
VERDICT: EXPOSED
Chain: Chain step confirmed on supplied facts: /api/heartbeat guest
token issuance is enabled or observed, so the unauthenticated entry
point of the published chain is open -- an unauthenticated user can
mint a guest JWT and present the token to /nodered.
```

## Verdicts

Version classes encoded in the checker:

- **Affected** — exactly `1.3.2-2809`, the build on record. The
  sources state no affected range, so no range is guessed:
  earlier versions, other 1.3.2 builds, and a bare `1.3.2` with
  no build suffix all classify as unknown.
- **Patched per Talos** — base version at or past `1.3.3`.
- **Unknown** — everything else, including unparseable strings.

| Version class | Node-RED enabled | Verdict |
|---|---|---|
| 1.3.2-2809 (affected) | true | EXPOSED |
| 1.3.2-2809 (affected) | false | NOT EXPOSED VIA THIS PATH, plus a CLUSTER RISK line for CVE-2026-42949 |
| 1.3.2-2809 (affected) | unknown | UNKNOWN-NEEDS-MANUAL-CHECK |
| 1.3.3 or later | any | PATCHED-PER-TALOS, with the split-source caveat |
| Any other version, or unparseable | any | UNKNOWN-NEEDS-MANUAL-CHECK |

Guest token issuance never gates the EXPOSED verdict: the
signature-only callback flaw stands on its own. A `true` value
confirms the published unauthenticated chain end to end and
raises the urgency wording; a `false` value narrows the entry
point and the output says so; an `unknown` value leaves the chain
step marked unverified. Network exposure likewise never changes
a verdict — an internet-facing HMI only raises urgency.

Remediation attached to each verdict:

- **EXPOSED** — upgrade to 1.3.3 or later per the Talos vendor
  note; until then disable the Node-RED integration or restrict
  reachability of `/nodered` and `/api/heartbeat` to trusted
  operator networks; require authenticated non-guest users or
  valid API keys; review every deployed Node-RED flow for
  unknown flows and remove any flow nobody can account for.
- **NOT EXPOSED VIA THIS PATH** — Node-RED disabled closes the
  42922 path; keep the integration disabled unless operations
  require the integration, restrict `/api/runscript`
  reachability (CVE-2026-42949 needs no Node-RED), and upgrade
  on the normal cycle.
- **PATCHED-PER-TALOS** — no action for the cluster per the
  Talos note; keep the advisory on file beside the CVE record,
  and confirm the fixed middleware behaviour (guest and refresh
  tokens rejected) where access allows.
- **UNKNOWN-NEEDS-MANUAL-CHECK** — confirm the exact version
  including build suffix, Node-RED enablement, and guest token
  issuance by hand, then re-run; restrict `/nodered`,
  `/api/heartbeat` and `/api/runscript` reachability as a
  precaution until the facts settle.

## Limits

- **Supplied facts only.** The checker never probes a running
  FUXA instance. A verdict is exactly as good as the version,
  enablement, and issuance facts supplied; a wrong fact produces
  a wrong verdict with no way for the checker to catch the
  error.
- **Split fix sources.** The patched verdict rests on the Talos
  vendor note alone; the CVE record lists no fixed version.
  Operators who need a vendor-confirmed fix statement should
  take the question to frangoteam directly.
- **One build on record.** Only 1.3.2-2809 is encoded as
  affected, because the advisories name that build and state no
  range. Deployments on other builds return
  UNKNOWN-NEEDS-MANUAL-CHECK rather than a guessed verdict.
- **Cluster coverage is build-bound.** The cluster partner
  lines print for the affected build. A patched-per-Talos
  verdict covers the cluster only to the extent the Talos fix
  note covers the /nodered flaw; the runscript and disclosure
  partners carry no separate fix statement in the sources
  checked.
- **No exploitation claim.** No CISA KEV listing and no
  in-the-wild reporting stand on record as of November 27, 2026,
  and no output from the checker suggests otherwise.

## Tests

Offline unit tests cover the full verdict matrix (exposed with
guest chain confirmed, narrowed, and unverified; Node-RED
disabled with the cluster risk line; Node-RED unknown; patched
floor and later versions; unknown versions), version parsing
including the `1.3.2-2809` build suffix, tri-state and exposure
normalization, inventory mode in JSON and CSV against both
sample files, CLI exit codes, and a guard test confirming no
network or subprocess module appears in the checker source:

```bash
python3 -m unittest test_fuxa_check -v
```

## Sources

- Cisco Talos — TALOS-2026-2419 (CVE-2026-42922): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2419
- Cisco Talos — TALOS-2026-2417 (CVE-2026-42949): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2417
- Cisco Talos — TALOS-2026-2418 (CVE-2026-40063): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2418
- Rapid7 — CVE-2026-42922: https://www.rapid7.com/db/vulnerabilities/cve-2026-42922/
- Rapid7 — CVE-2026-42949: https://www.rapid7.com/db/vulnerabilities/cve-2026-42949/
- Rapid7 — CVE-2026-40063: https://www.rapid7.com/db/vulnerabilities/cve-2026-40063/
- NVD — CVE-2026-42922: https://nvd.nist.gov/vuln/detail/CVE-2026-42922
- NVD — CVE-2026-42949: https://nvd.nist.gov/vuln/detail/CVE-2026-42949
- NVD — CVE-2026-40063: https://nvd.nist.gov/vuln/detail/CVE-2026-40063

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
