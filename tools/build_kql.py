"""Convert the Sigma rules to KQL for Microsoft Sentinel and Microsoft Defender XDR.

* dist/kql/defender_xdr.kql          Defender XDR advanced hunting (DeviceProcessEvents, DeviceRegistryEvents...)
* dist/kql/sentinel_securityevent.kql  Microsoft Sentinel, Windows Security events in the SecurityEvent table
* dist/kql/README.md                 which rule runs on which platform, and why some do not

This script runs in its own environment (requirements-kql.txt): the Kusto backend for pySigma still
requires pySigma 1.x, while the rest of the repository uses pySigma 2.x. CI runs it in a separate job.

Run `python tools/build_kql.py`; CI runs `python tools/build_kql.py --check`.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, FieldMappingTransformation

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = sorted((ROOT / "rules").rglob("*.yml"))


def sentinel_extras() -> ProcessingPipeline:
    """Adjustments for the SecurityEvent table, applied before the backend's own pipeline.

    * Process creation and registry rules get an EventID filter (4688 / 4657): their field names also
      appear in other events, so without it the queries would scan and match more than intended.
    * Provider_Name (the event's provider in Sysmon-style rules) is the EventSourceName column.
    """
    return ProcessingPipeline(
        name="sentinel SecurityEvent adjustments",
        priority=5,
        items=[
            ProcessingItem(
                identifier="sentinel_4688",
                transformation=AddConditionTransformation({"EventID": 4688}),
                rule_conditions=[LogsourceCondition(category="process_creation", product="windows")],
            ),
            ProcessingItem(
                identifier="sentinel_4657",
                transformation=AddConditionTransformation({"EventID": 4657}),
                rule_conditions=[LogsourceCondition(category="registry_set", product="windows")],
            ),
            ProcessingItem(
                identifier="sentinel_provider",
                transformation=FieldMappingTransformation({"Provider_Name": "EventSourceName"}),
            ),
        ],
    )


def sentinel_after() -> ProcessingPipeline:
    """Runs after the backend's pipeline: event 4657 names the writing process ProcessName (NewProcessName only
    exists in 4688), but the backend maps both Image and ProcessName to NewProcessName for every event."""
    return ProcessingPipeline(
        name="sentinel 4657 process field",
        priority=20,
        items=[
            ProcessingItem(
                identifier="sentinel_4657_process",
                transformation=FieldMappingTransformation({"NewProcessName": "ProcessName"}),
                rule_conditions=[LogsourceCondition(category="registry_set", product="windows")],
            )
        ],
    )


def xdr_extras() -> ProcessingPipeline:
    """Sysmon's User is "DOMAIN\\name" ("NT AUTHORITY\\SYSTEM"). Defender XDR splits it, and the rules match on
    the domain part ("AUTHORI" for NT AUTHORITY / AUTORITE NT), so User maps to AccountDomain, not AccountName."""
    return ProcessingPipeline(
        name="defender xdr adjustments",
        priority=5,
        items=[
            ProcessingItem(
                identifier="xdr_user_domain",
                transformation=FieldMappingTransformation({"User": "AccountDomain"}),
                rule_conditions=[LogsourceCondition(category="process_creation", product="windows")],
            )
        ],
    )


@dataclass
class Target:
    file: str
    title: str
    needs: str
    pipeline: callable

    def convert(self, rule_yaml: str) -> str:
        backend = KustoBackend(processing_pipeline=self.pipeline())
        return backend.convert(SigmaCollection.from_yaml(rule_yaml))[0]


TARGETS = [
    Target(
        "dist/kql/defender_xdr.kql",
        "Microsoft Defender XDR advanced hunting",
        "Devices onboarded to Defender for Endpoint (also works in Sentinel with the Defender XDR connector)",
        lambda: xdr_extras() + microsoft_xdr_pipeline(),
    ),
    Target(
        "dist/kql/sentinel_securityevent.kql",
        "Microsoft Sentinel: SecurityEvent table",
        "Windows Security events sent to Sentinel by the Azure Monitor Agent. Process rules need event 4688 "
        "with command-line auditing; the registry rule needs event 4657 and a SACL on the Run keys",
        lambda: sentinel_extras() + azure_monitor_pipeline(query_table="SecurityEvent") + sentinel_after(),
    ),
]

# Rules that cannot run on a target, and why. A rule that fails to convert and is not listed here fails the
# build, so nothing is dropped silently.
UNSUPPORTED = {
    "dist/kql/defender_xdr.kql": {
        "win_security_user_created": "Windows Security event 4720 is not a Defender XDR table "
        "(use the SecurityEvent version, or DeviceEvents ActionType UserAccountCreated)",
        "win_security_member_added_to_admins": "Windows Security event 4732 is not a Defender XDR table "
        "(use the SecurityEvent version, or DeviceEvents ActionType UserAccountAddedToLocalGroup)",
        "win_security_audit_log_cleared": "Windows Security event 1102 is not a Defender XDR table "
        "(use the SecurityEvent version)",
        "posh_ps_download_cradle": "PowerShell script block logging (4104) is not in Defender XDR tables",
    },
    "dist/kql/sentinel_securityevent.kql": {
        "posh_ps_download_cradle": "Event 4104 is in the PowerShell/Operational channel, which lands in the "
        "Event table with the script block inside EventData XML, not in SecurityEvent",
    },
}


def build() -> dict[str, str]:
    outputs: dict[str, str] = {}
    matrix: dict[str, dict[str, str]] = {}
    for target in TARGETS:
        lines = [
            f"// {target.title}",
            f"// Needs: {target.needs}.",
            "// Generated by tools/build_kql.py from the Sigma rules in rules/. Do not edit by hand.",
            "",
        ]
        skipped = UNSUPPORTED.get(target.file, {})
        for path in RULE_FILES:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            stem = path.stem
            matrix.setdefault(stem, {"title": raw["title"]})
            if stem in skipped:
                matrix[stem][target.file] = "no"
                continue
            query = target.convert(path.read_text(encoding="utf-8"))
            matrix[stem][target.file] = "yes"
            lines += [f"// {raw['title']}  ({path.relative_to(ROOT).as_posix()}, level {raw['level']})", query, ""]
        outputs[target.file] = "\n".join(lines)
    outputs["dist/kql/README.md"] = readme(matrix)
    return outputs


def readme(matrix: dict[str, dict[str, str]]) -> str:
    out = [
        "# KQL queries for Microsoft Sentinel and Defender XDR",
        "",
        "Generated by `tools/build_kql.py` from the same Sigma rules as the Splunk searches. Do not edit by hand.",
        "",
    ]
    for target in TARGETS:
        out += [f"- [`{Path(target.file).name}`]({Path(target.file).name}): {target.title}. Needs: {target.needs}."]
    out += ["", "| Rule | Defender XDR | Sentinel (SecurityEvent) |", "|---|---|---|"]
    mark = {"yes": "✅", "no": "-"}
    for stem, row in sorted(matrix.items(), key=lambda kv: kv[1]["title"]):
        cells = [mark[row[t.file]] for t in TARGETS]
        out.append(f"| {row['title']} | {' | '.join(cells)} |")
    out += ["", "## Why some rules do not convert", ""]
    for target in TARGETS:
        for stem, why in sorted(UNSUPPORTED.get(target.file, {}).items()):
            out.append(f"- **{matrix[stem]['title']}** on {target.title}: {why}.")
    out += [
        "",
        "## Known differences from the Sysmon/Splunk version",
        "",
        "- **Scheduled task rule on SecurityEvent:** the rule ignores tasks created by `NT AUTHORITY` accounts. In",
        "  event 4688, SYSTEM appears as the computer account (`PC$`) in its own domain, so on Sentinel this filter",
        "  only removes LOCAL SERVICE and NETWORK SERVICE: expect more alerts from tasks that SYSTEM creates.",
        "- **Run key rule:** Defender XDR and event 4657 report the key path without the value name; the rule",
        "  matches on the key path, so it works the same in all three platforms.",
    ]
    out += [
        "",
        "These queries are generated and checked in CI, but have not been run against a live Sentinel or",
        "Defender tenant. Field names follow the pySigma Kusto backend mappings.",
        "",
    ]
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if a generated file is out of date")
    args = parser.parse_args()

    outputs = build()
    stale = []
    for rel, content in outputs.items():
        target = ROOT / rel
        if args.check:
            if not target.exists() or target.read_text(encoding="utf-8") != content:
                stale.append(rel)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")
            print(f"wrote {rel}")
    if stale:
        print("Out of date, run `python tools/build_kql.py` and commit:", *stale, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
