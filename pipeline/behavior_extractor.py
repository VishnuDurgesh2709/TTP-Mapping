"""
behavior_extractor.py
─────────────────────
Pipeline Stage 2 — Behavior Extractor

Reads normalised JSONL records produced by log_normalizer.py and maps
each event to one or more ATT&CK-aligned behaviour indicators.

Output per sample:
  output/extracted_behaviors/<stem>.json
  {
    "sample_name":       str,
    "behavior_sequence": [str, ...],   # chronological, consec-deduped
    "behavior_counts":   {str: int},
    "total_events":      int,
    "mapped_events":     int,
    "skipped_events":    int,
    "eventid_counts":    {str: int},
    "unmapped_eventids": [int, ...],
  }

Usage
-----
    python behavior_extractor.py
    python behavior_extractor.py --input output/normalised/sample.jsonl
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────────────
# MAPPING TABLES
# ──────────────────────────────────────────────────────────────────────────────

EVENT_MAPPING: dict[int, list[str]] = {
    1:  ["CreateProcessInternal"],
    3:  ["InternetConnect"],
    7:  ["LdrLoadDll"],
    8:  ["CreateRemoteThread"],
    10: ["OpenProcess"],
    11: ["NtCreateFile"],
    12: ["NtCreateKey"],
    13: ["RegSetValueEx"],
    17: ["CreateNamedPipe"],
    22: ["DnsQuery"],
}

CONDITIONAL_MAPPING: dict[int, list[dict[str, Any]]] = {
    # ── T1003 Credential Dumping ──────────────────────────────────────────────
    10: [
        {"field": "target_image",  "contains": "lsass.exe",  "emit": ["ReadProcessMemory"]},
        {"field": "granted_access","contains": "0x1fffff",   "emit": ["ReadProcessMemory"]},
        {"field": "granted_access","contains": "0x1f3fff",   "emit": ["ReadProcessMemory"]},
        {"field": "granted_access","contains": "0x143a",     "emit": ["ReadProcessMemory"]},
    ],
    # ── T1547 Registry Persistence ────────────────────────────────────────────
    13: [
        {"field": "target_object", "contains": "\\Run",      "emit": ["PersistenceRegistry"]},
        {"field": "target_object", "contains": "\\RunOnce",  "emit": ["PersistenceRegistry"]},
        {"field": "target_object", "contains": "\\Services", "emit": ["PersistenceService"]},
        {"field": "target_object", "contains": "\\Winlogon", "emit": ["PersistenceRegistry"]},
    ],
    # ── T1082 / T1057 Discovery ───────────────────────────────────────────────
    1: [
        {"field": "command_line", "contains": "tasklist",              "emit": ["ProcessDiscovery"]},
        {"field": "command_line", "contains": "wmic process",          "emit": ["ProcessDiscovery"]},
        {"field": "command_line", "contains": "powershell get-process", "emit": ["ProcessDiscovery"]},
        {"field": "command_line", "contains": "systeminfo",            "emit": ["SystemDiscovery"]},
        {"field": "command_line", "contains": "hostname",              "emit": ["SystemDiscovery"]},
        {"field": "command_line", "contains": "whoami",                "emit": ["SystemDiscovery"]},
        {"field": "command_line", "contains": "ipconfig",              "emit": ["SystemDiscovery"]},
        {"field": "command_line", "contains": "net user",              "emit": ["AccountDiscovery"]},
        {"field": "command_line", "contains": "net group",             "emit": ["AccountDiscovery"]},
        {"field": "command_line", "contains": "net localgroup",        "emit": ["AccountDiscovery"]},
        {"field": "command_line", "contains": "nltest",                "emit": ["DomainDiscovery"]},
        {"field": "command_line", "contains": "powershell -enc",       "emit": ["ObfuscatedExecution"]},
        {"field": "command_line", "contains": "powershell -e ",        "emit": ["ObfuscatedExecution"]},
        {"field": "command_line", "contains": "cmd /c",                "emit": ["ShellExecution"]},
        {"field": "command_line", "contains": "schtasks",              "emit": ["ScheduledTask"]},
        {"field": "command_line", "contains": "reg add",               "emit": ["RegSetValueEx"]},
        {"field": "command_line", "contains": "certutil",              "emit": ["FileDownload"]},
        {"field": "command_line", "contains": "bitsadmin",             "emit": ["FileDownload"]},
        {"field": "command_line", "contains": "wscript",               "emit": ["ScriptExecution"]},
        {"field": "command_line", "contains": "cscript",               "emit": ["ScriptExecution"]},
        {"field": "command_line", "contains": "mshta",                 "emit": ["ScriptExecution"]},
        {"field": "command_line", "contains": "rundll32",              "emit": ["LdrLoadDll"]},
        {"field": "command_line", "contains": "regsvr32",              "emit": ["LdrLoadDll"]},
        {"field": "command_line", "contains": "sc create",             "emit": ["CreateService"]},
        {"field": "command_line", "contains": "sc start",              "emit": ["StartService"]},
        {"field": "command_line", "contains": "mimikatz",              "emit": ["CredentialDump"]},
        {"field": "command_line", "contains": "sekurlsa",              "emit": ["CredentialDump"]},
        {"field": "command_line", "contains": "procdump",              "emit": ["MiniDumpWriteDump"]},
    ],
    # ── T1021.002 SMB Lateral Movement ────────────────────────────────────────
    3: [
        {"field": "destination_port", "contains": "445",  "emit": ["SMB"]},
        {"field": "destination_port", "contains": "139",  "emit": ["SMB"]},
        {"field": "destination_port", "contains": "80",   "emit": ["InternetConnect"]},
        {"field": "destination_port", "contains": "443",  "emit": ["InternetConnect"]},
        {"field": "destination_port", "contains": "8080", "emit": ["InternetConnect"]},
        {"field": "destination_port", "contains": "3389", "emit": ["RDP"]},
        {"field": "destination_port", "contains": "22",   "emit": ["SSH"]},
        {"field": "destination_port", "contains": "25",   "emit": ["SMTP"]},
        {"field": "destination_port", "contains": "21",   "emit": ["FTP"]},
    ],
    # ── T1055 Process Injection ────────────────────────────────────────────────
    8: [
        {"field": "target_image", "contains": "explorer.exe",   "emit": ["ProcessInjection"]},
        {"field": "target_image", "contains": "svchost.exe",    "emit": ["ProcessInjection"]},
        {"field": "target_image", "contains": "notepad.exe",    "emit": ["ProcessInjection"]},
    ],
}

# ──────────────────────────────────────────────────────────────────────────────
# INDICATOR MAPPING
# ──────────────────────────────────────────────────────────────────────────────

def map_record_to_indicators(record: dict[str, Any]) -> list[str]:
    event_id: int | None = record.get("event_id")
    if event_id is None:
        return []

    indicators: list[str] = list(EVENT_MAPPING.get(event_id, []))

    for rule in CONDITIONAL_MAPPING.get(event_id, []):
        field_value = (record.get(rule["field"]) or "").lower()
        if rule["contains"].lower() in field_value:
            indicators.extend(rule["emit"])

    return indicators


def _dedup_consecutive(seq: list[str]) -> list[str]:
    result: list[str] = []
    for item in seq:
        if not result or item != result[-1]:
            result.append(item)
    return result


# ──────────────────────────────────────────────────────────────────────────────
# HELPER PARSERS
# ──────────────────────────────────────────────────────────────────────────────

def parse_process(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "pid": record.get("process_id"),
        "parent_pid": record.get("parent_process_id"),
        "image": record.get("image"),
        "parent_image": record.get("parent_image"),
        "command_line": record.get("command_line"),
        "user": record.get("user") or record.get("raw_fields", {}).get("SubjectUserName"),
    }

def parse_registry(record: dict[str, Any]) -> dict[str, Any] | None:
    if record.get("event_id") in [12, 13, 14]:
        return {
            "path": record.get("target_object"),
            "value": record.get("details"),
        }
    return None

def parse_network(record: dict[str, Any]) -> dict[str, Any] | None:
    if record.get("event_id") == 3:
        return {
            "destination_ip": record.get("destination_ip"),
            "destination_port": record.get("destination_port"),
            "source_ip": record.get("source_ip"),
            "source_port": record.get("source_port"),
            "protocol": record.get("protocol"),
        }
    elif record.get("event_id") == 22:
        return {
            "domain": record.get("query_name"),
            "query_type": record.get("details") or record.get("raw_fields", {}).get("QueryType"),
            "resolved_ip": record.get("raw_fields", {}).get("QueryResults"),
        }
    return None

def parse_file(record: dict[str, Any]) -> dict[str, Any] | None:
    if record.get("event_id") in [11, 23]:
        path = record.get("target_filename")
        if not path:
            return None
        return {
            "path": path,
            "extension": Path(path).suffix if path else None,
        }
    return None

# ──────────────────────────────────────────────────────────────────────────────
# CORE EXTRACTOR
# ──────────────────────────────────────────────────────────────────────────────

def extract_behaviors(jsonl_path: Path) -> dict[str, Any]:
    sample_name      = jsonl_path.stem
    raw_sequence:         list[str]              = []
    behavior_counts:      dict[str, int]         = {}
    raw_behavior_objects: list[dict[str, Any]]   = []
    total = mapped = skipped = 0
    eventid_counts: dict[str, int] = {}
    unmapped_eids:  set[int]       = set()

    log = logging.getLogger(__name__)

    with jsonl_path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                record: dict[str, Any] = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue

            event_id = record.get("event_id")
            if event_id is not None:
                key = str(event_id)
                eventid_counts[key] = eventid_counts.get(key, 0) + 1

            indicators = map_record_to_indicators(record)
            if not indicators:
                if event_id is not None:
                    unmapped_eids.add(event_id)
                skipped += 1
                continue

            mapped += 1
            for ind in indicators:
                raw_sequence.append(ind)
                behavior_counts[ind] = behavior_counts.get(ind, 0) + 1
                
                rich_obj = {
                    "timestamp": record.get("timestamp"),
                    "event_id": event_id,
                    "behavior": ind,
                    "process": parse_process(record),
                    "original_fields": record.get("raw_fields", {}),
                    "metadata": {},
                }
                
                registry_info = parse_registry(record)
                if registry_info:
                    rich_obj["registry"] = registry_info
                    
                network_info = parse_network(record)
                if network_info:
                    rich_obj["network"] = network_info
                    
                file_info = parse_file(record)
                if file_info:
                    rich_obj["file"] = file_info
                    
                raw_behavior_objects.append(rich_obj)

    behavior_sequence = _dedup_consecutive(raw_sequence)

    log.info("  %-25s | total=%-5d mapped=%-5d skipped=%-5d unique=%d seq=%d",
             sample_name, total, mapped, skipped,
             len(behavior_counts), len(behavior_sequence))

    if unmapped_eids:
        log.warning("  Unmapped EventIDs: %s", sorted(unmapped_eids))

    return {
        "sample_name":       sample_name,
        "behavior_sequence": behavior_sequence,
        "behavior_objects":  raw_behavior_objects,
        "behavior_counts":   behavior_counts,
        "total_events":      total,
        "mapped_events":     mapped,
        "skipped_events":    skipped,
        "eventid_counts":    eventid_counts,
        "unmapped_eventids": sorted(unmapped_eids),
    }


# ──────────────────────────────────────────────────────────────────────────────
# BATCH RUNNER
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_INPUT_DIR  = Path("output") / "normalised"
DEFAULT_OUTPUT_DIR = Path("output") / "extracted_behaviors"


def process_all(input_dir: Path, output_dir: Path) -> None:
    log = logging.getLogger(__name__)
    jsonl_files = sorted(input_dir.glob("*.jsonl"))
    if not jsonl_files:
        log.warning("No .jsonl files in %s", input_dir)
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    success = failed = 0

    for jsonl_path in jsonl_files:
        try:
            profile  = extract_behaviors(jsonl_path)
            out_path = output_dir / f"{profile['sample_name']}.json"
            with out_path.open("w", encoding="utf-8") as fh:
                json.dump(profile, fh, indent=4)
            success += 1
        except Exception as exc:
            log.error("FAILED %s: %s", jsonl_path.name, exc)
            failed += 1

    log.info("Extraction complete — success=%d  failed=%d", success, failed)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Extract ATT&CK behaviour indicators from normalised JSONL logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--input", "-i", type=Path, default=None,
                   help=f"JSONL file or directory (default: {DEFAULT_INPUT_DIR})")
    p.add_argument("--output", "-o", type=Path, default=DEFAULT_OUTPUT_DIR)
    p.add_argument("--log", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(level=getattr(logging, args.log),
                        format="%(asctime)s  %(levelname)-8s  %(message)s",
                        datefmt="%H:%M:%S", stream=sys.stdout)
    input_path = args.input or DEFAULT_INPUT_DIR

    if input_path.is_dir():
        process_all(input_path, args.output)
    elif input_path.is_file():
        args.output.mkdir(parents=True, exist_ok=True)
        profile  = extract_behaviors(input_path)
        out_path = args.output / f"{profile['sample_name']}.json"
        with out_path.open("w", encoding="utf-8") as fh:
            json.dump(profile, fh, indent=4)
    else:
        logging.getLogger(__name__).error("Input not found: %s", input_path)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
