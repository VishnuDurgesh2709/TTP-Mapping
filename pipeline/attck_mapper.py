"""
attck_mapper.py
───────────────
Pipeline Stage 5 — ATT&CK Mapper

Reads the Evidence Store and enriches each record with a full
MITRE ATT&CK mapping:

  - Tactic coverage  (which kill-chain phases are observed)
  - Technique list   (T-IDs with confidence, source engine)
  - Sub-technique resolution
  - ATT&CK Navigator layer JSON for visualisation
  - Coverage score per tactic (0-1)

Output per sample:  output/attck_map/<sample>.json
Navigator layer:    output/attck_map/<sample>_navigator.json

Usage
-----
    python attck_mapper.py
    python attck_mapper.py --sample MagicRAT
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────────────
# ATT&CK TACTIC ORDERING
# ──────────────────────────────────────────────────────────────────────────────

TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

TACTIC_SHORT_MAP = {
    "Recon":               "Reconnaissance",
    "InitialAccess":       "Initial Access",
    "Execution":           "Execution",
    "Persistence":         "Persistence",
    "PrivilegeEscalation": "Privilege Escalation",
    "DefenseEvasion":      "Defense Evasion",
    "CredentialAccess":    "Credential Access",
    "Discovery":           "Discovery",
    "LateralMovement":     "Lateral Movement",
    "Collection":          "Collection",
    "CommandAndControl":   "Command and Control",
    "Exfiltration":        "Exfiltration",
    "Impact":              "Impact",
}

# Canonical tactic short names used throughout the pipeline
TACTIC_CANONICAL = {v: v for v in TACTIC_ORDER}
TACTIC_CANONICAL.update(TACTIC_SHORT_MAP)

# ──────────────────────────────────────────────────────────────────────────────
# TECHNIQUE METADATA
# IDs, names, and primary tactic for every T-ID that appears in the pipeline.
# ──────────────────────────────────────────────────────────────────────────────

TECHNIQUE_META: dict[str, dict[str, str]] = {
    "T1003":     {"name": "OS Credential Dumping",              "tactic": "Credential Access"},
    "T1003.001": {"name": "LSASS Memory",                       "tactic": "Credential Access"},
    "T1021.001": {"name": "Remote Desktop Protocol",            "tactic": "Lateral Movement"},
    "T1021.002": {"name": "SMB/Windows Admin Shares",           "tactic": "Lateral Movement"},
    "T1046":     {"name": "Network Service Discovery",          "tactic": "Discovery"},
    "T1047":     {"name": "Windows Management Instrumentation", "tactic": "Execution"},
    "T1048":     {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    "T1053":     {"name": "Scheduled Task/Job",                 "tactic": "Execution"},
    "T1053.005": {"name": "Scheduled Task",                     "tactic": "Persistence"},
    "T1055":     {"name": "Process Injection",                  "tactic": "Defense Evasion"},
    "T1055.001": {"name": "Dynamic-link Library Injection",     "tactic": "Defense Evasion"},
    "T1057":     {"name": "Process Discovery",                  "tactic": "Discovery"},
    "T1059.001": {"name": "PowerShell",                         "tactic": "Execution"},
    "T1059.005": {"name": "Visual Basic",                       "tactic": "Execution"},
    "T1071":     {"name": "Application Layer Protocol",         "tactic": "Command and Control"},
    "T1071.004": {"name": "DNS",                                "tactic": "Command and Control"},
    "T1078":     {"name": "Valid Accounts",                     "tactic": "Defense Evasion"},
    "T1082":     {"name": "System Information Discovery",       "tactic": "Discovery"},
    "T1087":     {"name": "Account Discovery",                  "tactic": "Discovery"},
    "T1105":     {"name": "Ingress Tool Transfer",              "tactic": "Command and Control"},
    "T1110":     {"name": "Brute Force",                        "tactic": "Credential Access"},
    "T1112":     {"name": "Modify Registry",                    "tactic": "Defense Evasion"},
    "T1127":     {"name": "Trusted Developer Utilities Proxy Execution", "tactic": "Defense Evasion"},
    "T1133":     {"name": "External Remote Services",           "tactic": "Initial Access"},
    "T1189":     {"name": "Drive-by Compromise",                "tactic": "Initial Access"},
    "T1195":     {"name": "Supply Chain Compromise",            "tactic": "Initial Access"},
    "T1195.002": {"name": "Compromise Software Supply Chain",   "tactic": "Initial Access"},
    "T1204":     {"name": "User Execution",                     "tactic": "Execution"},
    "T1210":     {"name": "Exploitation of Remote Services",    "tactic": "Lateral Movement"},
    "T1218":     {"name": "System Binary Proxy Execution",      "tactic": "Defense Evasion"},
    "T1218.005": {"name": "Mshta",                              "tactic": "Defense Evasion"},
    "T1218.010": {"name": "Regsvr32",                           "tactic": "Defense Evasion"},
    "T1218.011": {"name": "Rundll32",                           "tactic": "Defense Evasion"},
    "T1486":     {"name": "Data Encrypted for Impact",          "tactic": "Impact"},
    "T1490":     {"name": "Inhibit System Recovery",            "tactic": "Impact"},
    "T1497":     {"name": "Virtualization/Sandbox Evasion",     "tactic": "Defense Evasion"},
    "T1505.003": {"name": "Web Shell",                          "tactic": "Persistence"},
    "T1543.003": {"name": "Windows Service",                    "tactic": "Persistence"},
    "T1547":     {"name": "Boot or Logon Autostart Execution",  "tactic": "Persistence"},
    "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactic": "Persistence"},
    "T1552.002": {"name": "Credentials in Registry",            "tactic": "Credential Access"},
    "T1559.001": {"name": "Component Object Model",             "tactic": "Execution"},
    "T1564.004": {"name": "NTFS File Attributes",               "tactic": "Defense Evasion"},
    "T1566.001": {"name": "Spearphishing Attachment",           "tactic": "Initial Access"},
    "T1566.002": {"name": "Spearphishing Link",                 "tactic": "Initial Access"},
    "T1574.002": {"name": "DLL Side-Loading",                   "tactic": "Persistence"},
}


def _resolve_tactic(raw: str | None) -> str:
    if not raw:
        return "Unknown"
    return TACTIC_CANONICAL.get(raw, raw)


# ──────────────────────────────────────────────────────────────────────────────
# NAVIGATOR LAYER BUILDER
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_SCORE = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.50,
    "low": 0.25,
}

SEVERITY_COLOR = {
    "low":      "#ffdf80",
    "medium":   "#ff8c00",
    "high":     "#ff4500",
    "critical": "#8b0000",
}


def build_navigator_layer(
    sample_name: str,
    techniques: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Build an ATT&CK Navigator v4.x layer JSON for the sample.
    """
    layer_techniques = []
    for tech in techniques:
        tid     = tech["technique_id"]
        conf    = tech.get("confidence", 0.5)
        sev     = tech.get("max_severity", "medium")
        color   = SEVERITY_COLOR.get(sev, "#ff8c00")
        comment = f"Confidence: {conf:.2f} | Severity: {sev} | Source: {tech.get('source_engines', [])}"

        entry: dict[str, Any] = {
            "techniqueID": tid,
            "score":       round(conf * 100),
            "color":       color,
            "comment":     comment,
            "enabled":     True,
            "metadata":    [
                {"name": "confidence", "value": str(round(conf, 3))},
                {"name": "severity",   "value": sev},
            ],
        }

        # Sub-technique handling
        if "." in tid:
            entry["showSubtechniques"] = True

        layer_techniques.append(entry)

    return {
        "name":        f"ATT&CK Map – {sample_name}",
        "versions":    {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain":      "enterprise-attack",
        "description": f"Auto-generated by attck_mapper.py for sample: {sample_name}",
        "filters": {
            "platforms": ["Windows", "Linux", "macOS"],
        },
        "sorting":     3,
        "layout": {
            "layout":          "side",
            "aggregateFunction": "max",
            "showID":          True,
            "showName":        True,
        },
        "hideDisabled": False,
        "techniques":  layer_techniques,
        "gradient": {
            "colors":  ["#ffffff", "#ff6666"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Low",      "color": SEVERITY_COLOR["low"]},
            {"label": "Medium",   "color": SEVERITY_COLOR["medium"]},
            {"label": "High",     "color": SEVERITY_COLOR["high"]},
            {"label": "Critical", "color": SEVERITY_COLOR["critical"]},
        ],
        "metadata":    [],
        "links":       [],
        "showTacticRowBackground": True,
        "tacticRowBackground":     "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent":  False,
    }


# ──────────────────────────────────────────────────────────────────────────────
# CORE MAPPER
# ──────────────────────────────────────────────────────────────────────────────

def map_to_attck(evidence: dict[str, Any]) -> dict[str, Any]:
    """
    Produce a full ATT&CK mapping from an evidence store record.
    """
    sample_name = evidence.get("sample_name", "unknown")
    hits        = evidence.get("analytics_hits", [])
    conf_scores = evidence.get("confidence_scores", {})

    # ── Aggregate techniques ──────────────────────────────────────────────────
    tech_map: dict[str, dict[str, Any]] = {}

    for hit in hits:
        ttp = hit.get("ttp")
        if not ttp:
            continue

        meta     = TECHNIQUE_META.get(ttp, {})
        tactic   = _resolve_tactic(hit.get("tactic") or meta.get("tactic"))
        name     = meta.get("name", ttp)
        conf     = max(hit.get("confidence", 0.0),
                       conf_scores.get(ttp, 0.0))
        severity = hit.get("severity", "medium")
        engine   = hit.get("engine", "unknown")

        if ttp not in tech_map:
            tech_map[ttp] = {
                "technique_id":   ttp,
                "technique_name": name,
                "tactic":         tactic,
                "confidence":     conf,
                "max_severity":   severity,
                "source_engines": [],
                "rule_ids":       [],
                "matched_indicators": [],
            }
        entry = tech_map[ttp]
        entry["confidence"]   = max(entry["confidence"], conf)
        
        rule_id = hit.get("rule_id", "")
        if rule_id and rule_id not in entry["rule_ids"]:
            entry["rule_ids"].append(rule_id)
            
        if engine not in entry["source_engines"]:
            entry["source_engines"].append(engine)
        for ind in hit.get("matched_indicators", []):
            if ind not in entry["matched_indicators"]:
                entry["matched_indicators"].append(ind)

        if (SEVERITY_SCORE.get(severity, 0) >
                SEVERITY_SCORE.get(entry["max_severity"], 0)):
            entry["max_severity"] = severity

    # Also include any TTPs from confidence_scores not already covered
    for ttp, score in conf_scores.items():
        if ttp not in tech_map:
            meta   = TECHNIQUE_META.get(ttp, {})
            tactic = _resolve_tactic(meta.get("tactic"))
            tech_map[ttp] = {
                "technique_id":       ttp,
                "technique_name":     meta.get("name", ttp),
                "tactic":             tactic,
                "confidence":         score,
                "max_severity":       "medium",
                "source_engines":     ["matcher"],
                "rule_ids":           [],
                "matched_indicators": [],
            }

    techniques = sorted(tech_map.values(),
                        key=lambda t: (-t["confidence"], t["technique_id"]))

    # ── Tactic coverage ───────────────────────────────────────────────────────
    tactic_techniques: dict[str, list[str]] = {}
    for tech in techniques:
        tac = tech["tactic"]
        tactic_techniques.setdefault(tac, []).append(tech["technique_id"])

    tactic_coverage = {
        tac: {
            "techniques":      tids,
            "technique_count": len(tids),
            "max_confidence":  max(
                tech_map[t]["confidence"] for t in tids
            ),
        }
        for tac, tids in tactic_techniques.items()
    }

    # Order by kill-chain position
    ordered_tactics = [t for t in TACTIC_ORDER if t in tactic_coverage]

    # ── Build Navigator layer ─────────────────────────────────────────────────
    navigator_layer = build_navigator_layer(sample_name, techniques)

    return {
        "sample_name":        sample_name,
        "total_techniques":   len(techniques),
        "total_tactics":      len(tactic_coverage),
        "tactics_observed":   ordered_tactics,
        "tactic_coverage":    tactic_coverage,
        "techniques":         techniques,
        "navigator_layer":    navigator_layer,
    }


# ──────────────────────────────────────────────────────────────────────────────
# BATCH RUNNER
# ──────────────────────────────────────────────────────────────────────────────

STORE_DIR  = Path("output") / "evidence_store"
OUTPUT_DIR = Path("output") / "attck_map"


def process_all(store_dir: Path, output_dir: Path) -> None:
    log = logging.getLogger(__name__)
    json_files = sorted(store_dir.glob("*.json"))
    json_files = [f for f in json_files if not f.name.startswith("_")]
    if not json_files:
        log.warning("No evidence records in %s", store_dir)
        return

    output_dir.mkdir(parents=True, exist_ok=True)

    for json_path in json_files:
        try:
            with json_path.open(encoding="utf-8") as fh:
                evidence = json.load(fh)

            attck_map = map_to_attck(evidence)
            stem      = json_path.stem

            map_path = output_dir / f"{stem}.json"
            with map_path.open("w", encoding="utf-8") as fh:
                json.dump({k: v for k, v in attck_map.items()
                           if k != "navigator_layer"}, fh, indent=4)

            nav_path = output_dir / f"{stem}_navigator.json"
            with nav_path.open("w", encoding="utf-8") as fh:
                json.dump(attck_map["navigator_layer"], fh, indent=2)

            log.info(
                "  %-25s | techniques=%-3d tactics=%-2d tactics=%s",
                stem,
                attck_map["total_techniques"],
                attck_map["total_tactics"],
                ",".join(attck_map["tactics_observed"]) or "none",
            )
        except Exception as exc:
            log.error("FAILED %s: %s", json_path.name, exc)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Map evidence store records to MITRE ATT&CK",
    )
    p.add_argument("--store",  type=Path, default=STORE_DIR)
    p.add_argument("--output", type=Path, default=OUTPUT_DIR)
    p.add_argument("--sample", type=str, default=None)
    p.add_argument("--log", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(level=getattr(logging, args.log),
                        format="%(asctime)s  %(levelname)-8s  %(message)s",
                        datefmt="%H:%M:%S", stream=sys.stdout)

    if args.sample:
        store_path = args.store / f"{args.sample}.json"
        if not store_path.exists():
            logging.getLogger(__name__).error("Not found: %s", store_path)
            return 1
        args.output.mkdir(parents=True, exist_ok=True)
        with store_path.open(encoding="utf-8") as fh:
            evidence = json.load(fh)
        attck_map = map_to_attck(evidence)
        print(json.dumps({k: v for k, v in attck_map.items()
                          if k != "navigator_layer"}, indent=2))
    else:
        process_all(args.store, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
