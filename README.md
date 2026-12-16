# Detection as Code

[![detection CI](https://github.com/piormorte/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/piormorte/detection-as-code/actions/workflows/ci.yml)
![rules](https://img.shields.io/badge/Sigma_rules-12-1F3A5F)
![ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-v20-C11111)

Windows detection rules written in **Sigma**, managed like software: every rule is linted, unit-tested against
malicious *and* benign events, converted to **Splunk SPL** and to **KQL for Microsoft Sentinel and Defender XDR**, and
mapped to **MITRE ATT&CK**, automatically, on every push.

This is how mature SOC and detection engineering teams work: a rule change goes through review and CI before it
reaches the SIEM, so a typo cannot silently break a detection and a too-broad rule cannot flood analysts with alerts.

```mermaid
flowchart LR
    A[Sigma rule<br/>rules/*.yml] --> B[sigma check<br/>spec + ATT&CK tags]
    A --> C[pytest<br/>true and false positives]
    A --> D[pySigma<br/>Splunk backend]
    D --> E[savedsearches.conf<br/>queries.spl]
    A --> K[pySigma<br/>Kusto backend]
    K --> L[KQL: Sentinel<br/>and Defender XDR]
    A --> F[ATT&CK Navigator layer<br/>coverage table]
```

## 🎯 Coverage

12 rules, 12 ATT&CK techniques. Full table with links: [docs/coverage.md](docs/coverage.md).
View the heatmap in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2Fpiormorte%2Fdetection-as-code%2Fmain%2Fdocs%2Fattack-layer.json).

| Tactic | Rules |
|---|---|
| Execution | PowerShell encoded command (T1059.001), download cradle in a script block (T1059.001, T1105) |
| Persistence | `schtasks /create` (T1053.005), Run/RunOnce keys (T1547.001), `net user /add` and event 4720 (T1136.001), added to Administrators (T1098) |
| Credential access | Mimikatz keywords (T1003.001), `reg save` of SAM/SYSTEM/SECURITY (T1003.002) |
| Stealth / defense impairment | `certutil` download (T1105, T1218), Security log cleared (T1685.005) |
| Impact | shadow copies deleted (T1490) |

Four of these rules (encoded PowerShell, scheduled task, Run key, account created) are Sigma versions of detections
from my [Splunk Detection Lab](https://github.com/piormorte/splunk-detection-lab), where they fired on real Windows
telemetry. Their test events, and the `net user /add` ones, reuse the command lines of that lab's attack simulations.
The other rules are tested on sample events only.

## 🧪 What CI checks

| Step | Tool | Fails when |
|---|---|---|
| Lint | `sigma check --fail-on-issues` | the rule breaks the Sigma spec or uses an ATT&CK tag that does not exist |
| True positives | `pytest` + `dac/sigma_eval.py` | the rule does **not** fire on an attack sample |
| False positives | same | the rule fires on a benign sample (for example a task created by SYSTEM) |
| Metadata | `tests/test_metadata.py` | missing UUID, level, references, false positives, ATT&CK mapping or naming convention |
| Build | pySigma Splunk backend | the rule cannot be converted to SPL |
| KQL | `tests/test_kql.py` (own CI job) | a rule is dropped without a written reason, a KQL string keeps a Sigma wildcard, or a query uses the wrong table or field for its event |
| Freshness | `tools/build.py --check`, `tools/build_kql.py --check` | the committed SPL, KQL, coverage table or Navigator layer is out of date |

Each rule has a case file in [`tests/cases/`](tests/cases) with events that **must** match and events that must
**not**. For example, the scheduled task rule must fire on `schtasks /create` by a user, and must stay quiet when
`NT AUTHORITY\SYSTEM` (or `AUTORIDADE NT\SISTEMA` on Portuguese Windows) registers an updater.

The CI was also checked the other way around: removing the SYSTEM filter from that rule makes two tests fail.

## 🔷 KQL for Microsoft Sentinel and Defender XDR

The same rules are converted to KQL in [`dist/kql/`](dist/kql), for two places a SOC runs them:

| File | Runs on | Rules |
|---|---|---|
| [`defender_xdr.kql`](dist/kql/defender_xdr.kql) | Defender XDR advanced hunting (`DeviceProcessEvents`, `DeviceRegistryEvents`) | 8 of 12 |
| [`sentinel_securityevent.kql`](dist/kql/sentinel_securityevent.kql) | Microsoft Sentinel, Windows Security events (`SecurityEvent`) | 11 of 12 |

Which rule runs where, and why the others do not, is in [`dist/kql/README.md`](dist/kql/README.md). For example,
Defender XDR has no table for Security events 4720, 4732 and 1102, and script block logging (4104) does not land in
`SecurityEvent`. The build fails if a rule is dropped without such a reason.

Converting to a second query language found real problems that SPL hid:

- **A wildcard KQL cannot use.** The Run key rule used values ending in `\`; the KQL backend turned them into
  `endswith "...\Run*"`, and KQL string operators take `*` literally, so that query would never match. The rule
  now matches on the key path, which also fits how Defender XDR and event 4657 report it (without the value name).
  A test now fails if any KQL string keeps a wildcard.
- **Field names differ per event.** Event 4657 names the writing process `ProcessName`, not `NewProcessName`
  (which only exists in 4688), and Defender XDR keeps the `NT AUTHORITY` part of an account in `AccountDomain`.
  `tools/build_kql.py` corrects both on top of the backend's mappings, and tests pin them.

The KQL build has its own environment ([`requirements-kql.txt`](requirements-kql.txt)) and CI job, because the
pySigma Kusto backend still requires pySigma 1.x. The queries are generated and tested in CI, but have not been run
against a live Sentinel or Defender tenant.

## 🗂️ Structure

```text
rules/windows/
  process_creation/     Sysmon 1 / Security 4688
  registry_set/         Sysmon 13 / Security 4657
  builtin/security/     Windows Security log (4720, 4732, 1102)
  powershell/ps_script/ PowerShell Script Block Logging (4104)
tests/
  cases/                attack and benign events, one file per rule
  test_rules.py         every rule against its cases
  test_metadata.py      quality gates
  test_engine.py        tests for the evaluator itself
dac/sigma_eval.py       small Sigma evaluator used by the tests
tools/build.py          generates dist/splunk/ and docs/
tools/build_kql.py      generates dist/kql/ (own environment: requirements-kql.txt)
dist/splunk/            savedsearches.conf and queries.spl (generated)
dist/kql/               KQL for Defender XDR and Sentinel, and which rule runs where (generated)
docs/                   coverage table and ATT&CK Navigator layer (generated)
```

## 🚀 Run it

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

sigma check --fail-on-issues rules/               # lint
python -m pytest                                  # 150+ tests (the 12 KQL tests run in their own environment)
sigma convert -t splunk -p splunk_windows rules/  # print the SPL
python tools/build.py                             # regenerate dist/splunk/ and docs/

# KQL, in a second environment
python -m venv .venv-kql && . .venv-kql/bin/activate
pip install -r requirements-kql.txt
python -m pytest tests/test_kql.py && python tools/build_kql.py
```

To use the rules in Splunk, copy [`dist/splunk/savedsearches.conf`](dist/splunk/savedsearches.conf) into an app's
`local/` folder, or paste a query from [`dist/splunk/queries.spl`](dist/splunk/queries.spl) into the search bar.
In Sentinel or Defender, paste a query from [`dist/kql/`](dist/kql) into Logs or Advanced hunting.

## ➕ Adding a rule

1. Write `rules/windows/<log source>/<prefix>_<name>.yml` with a new UUID, ATT&CK tags, false positives and a level.
2. Add `tests/cases/<same name>.yml` with at least one event that must match and one benign event that must not.
3. Run `python -m pytest` and `python tools/build.py` (and `tools/build_kql.py` in the KQL environment), then commit
   the rule, its cases and the regenerated files.

## 📝 Design notes

- **Why test with a small evaluator instead of a SIEM?** Tests run in under a second, with no Splunk instance,
  on every push. The evaluator in `dac/sigma_eval.py` implements the part of the Sigma spec these rules use
  (modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `windash`, wildcards and full condition syntax)
  and has its own tests. Production queries still come from the official pySigma backend.
- **Field names** follow the Sigma/Sysmon taxonomy (`Image`, `CommandLine`, `TargetObject`). With native 4688
  events, map `NewProcessName` to `Image`, as the Splunk Detection Lab does at search time.
- **Language-independent**: the Administrators rule uses the group SID `S-1-5-32-544`, not its name, so it works on
  non-English Windows, where the group is called, for example, *Administradores*.
- **ATT&CK v20**: tags use the current tactics, where Defense Evasion was split into *Stealth* and
  *Defense Impairment*; `sigma check` validates them against the live ATT&CK data.

## ⚠️ Limits

- These rules are a starting point, not a complete ruleset. Every environment needs tuning of its false positives.
- Keyword-based rules (Mimikatz, download cradles) are easy to bypass with obfuscation; they catch common,
  unmodified tooling and should be combined with behavioral detections.

---

Author: **Yuri Martins** · [LinkedIn](https://www.linkedin.com/in/yuri-martins-soc/) · [GitHub](https://github.com/piormorte)
