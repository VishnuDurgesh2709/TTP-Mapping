"""
log_normalizer.py
─────────────────
Pipeline Stage 1 — Log Normalizer

Accepts raw Sysmon CSV exports (or directories of them) and normalises
every row into a canonical schema understood by every downstream stage:

  {
    "timestamp":   str | None,
    "event_id":    int | None,   # inferred when column is blank
    "image":       str,
    "command_line": str,
    "fields":      {canonical_field: value, ...}
  }

The normalised stream is written to output/normalised/<stem>.jsonl
(one JSON object per line) so every downstream stage can iterate it
without loading the full file into memory.

Usage
-----
    python log_normalizer.py                          # all CSVs in sysmon_logs/
    python log_normalizer.py --input sysmon_logs/X.csv
    python log_normalizer.py --input sysmon_logs/ --output output/normalised/
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────────────
# COLUMN ALIASES  (copied / extended from sysmon_behavior_extractor)
# ──────────────────────────────────────────────────────────────────────────────

COLUMN_ALIASES: dict[str, list[str]] = {
    "EventID":         ["EventID", "EventId", "eventid", "Event ID", "Event_ID",
                        "EventCode", "System.EventID", "System.EventId",
                        "event.code", "event_id"],
    "Timestamp":       ["Timestamp", "timestamp", "TimeCreated", "time_created",
                        "UtcTime", "utc_time", "SystemTime", "system_time",
                        "EventTime", "event_time", "@timestamp"],
    "EventType":       ["EventType", "event_type", "Event Type"],
    "TargetImage":     ["TargetImage", "target_image", "Target Image",
                        "TargetProcess", "target_process"],
    "TargetObject":    ["TargetObject", "target_object", "Target Object",
                        "RegistryKey", "registry_key"],
    "Image":           ["Image", "image", "ProcessImage", "process_image"],
    "CommandLine":     ["CommandLine", "commandline", "command_line",
                        "Command Line", "cmdline"],
    "ParentImage":     ["ParentImage", "parent_image", "Parent Image",
                        "ParentProcess", "parent_process"],
    "ParentCommandLine": ["ParentCommandLine", "parent_commandline",
                          "ParentCmdLine", "parent_cmd_line"],
    "GrantedAccess":   ["GrantedAccess", "granted_access", "Granted Access",
                        "AccessMask", "access_mask"],
    "QueryName":       ["QueryName", "query_name", "Query Name",
                        "DnsQueryName", "dns_query"],
    "TargetFilename":  ["TargetFilename", "target_filename", "TargetFileName",
                        "filename", "FilePath"],
    "DestinationPort": ["DestinationPort", "destination_port", "DestPort",
                        "dest_port", "dst_port"],
    "DestinationIp":   ["DestinationIp", "DestinationIP", "destination_ip",
                        "dest_ip", "dst_ip"],
    "SourcePort":      ["SourcePort", "source_port", "SrcPort", "src_port"],
    "SourceIp":        ["SourceIp", "SourceIP", "source_ip", "src_ip"],
    "Protocol":        ["Protocol", "protocol", "NetworkProtocol"],
    "Initiated":       ["Initiated", "initiated", "NetworkInitiated"],
    "SourceImage":     ["SourceImage", "source_image", "Source Image",
                        "CallerImage", "caller_image"],
    "PipeName":        ["PipeName", "pipe_name", "Pipe Name"],
    "Details":         ["Details", "details", "RegistryDetails"],
    "IntegrityLevel":  ["IntegrityLevel", "integrity_level", "Integrity Level"],
    "User":            ["User", "user", "UserName", "username"],
    "Computer":        ["Computer", "computer", "ComputerName", "hostname"],
    "ProcessId":       ["ProcessId", "ProcessID", "process_id", "pid", "PID"],
    "ParentProcessId": ["ParentProcessId", "ParentProcessID", "parent_process_id",
                        "ppid", "PPID"],
    "Hashes":          ["Hashes", "hashes", "Hash"],
    "Signature":       ["Signature", "signature"],
    "SignatureStatus": ["SignatureStatus", "signature_status"],
    "ImageLoaded":     ["ImageLoaded", "image_loaded"],
    "OriginalFileName":["OriginalFileName", "OriginalFilename", "original_filename"],
}

# ──────────────────────────────────────────────────────────────────────────────
# EVENTID INFERENCE RULES  (identical to sysmon_behavior_extractor)
# ──────────────────────────────────────────────────────────────────────────────

EVENTID_INFERENCE_RULES: list[dict[str, Any]] = [
    {"requires_nonempty": ["QueryName"],                        "requires_absent": [],                      "eventid": 22},
    {"requires_nonempty": ["TargetImage", "GrantedAccess"],     "requires_absent": [],                      "eventid": 10},
    {"requires_nonempty": ["SourceImage", "TargetImage"],       "requires_absent": ["GrantedAccess"],       "eventid": 8},
    {"requires_nonempty": ["DestinationIp"],                    "requires_absent": [],                      "eventid": 3},
    {"requires_nonempty": ["TargetObject", "Details"],          "requires_absent": [],                      "eventid": 13},
    {"requires_nonempty": ["TargetObject"],                     "requires_absent": ["Details"],              "eventid": 12},
    {"requires_nonempty": ["TargetFilename"],                   "requires_absent": [],                      "eventid": 11},
    {"requires_nonempty": ["PipeName"],                         "requires_absent": [],                      "eventid": 17},
    {"requires_nonempty": ["OriginalFileName"],                 "requires_absent": ["TargetImage", "DestinationIp"], "eventid": 7},
    {"requires_nonempty": ["CommandLine", "ParentImage"],       "requires_absent": [],                      "eventid": 1},
    {"requires_nonempty": ["CommandLine"],                      "requires_absent": [],                      "eventid": 1},
]

# ──────────────────────────────────────────────────────────────────────────────
# COLUMN NORMALISATION
# ──────────────────────────────────────────────────────────────────────────────

def _build_alias_lookup() -> dict[str, str]:
    lookup: dict[str, str] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            lookup[alias.lower().strip()] = canonical
    return lookup

_ALIAS_LOOKUP: dict[str, str] = _build_alias_lookup()


def normalize_columns(raw_fieldnames: list[str]) -> dict[str, str]:
    return {col: _ALIAS_LOOKUP.get(col.lower().strip(), col) for col in raw_fieldnames}


def normalize_row(row: dict[str, str], col_map: dict[str, str]) -> dict[str, str]:
    return {col_map[k]: v for k, v in row.items()}


# ──────────────────────────────────────────────────────────────────────────────
# EVENTID INFERENCE
# ──────────────────────────────────────────────────────────────────────────────

def infer_event_id(row: dict[str, str]) -> int | None:
    for rule in EVENTID_INFERENCE_RULES:
        if not all(row.get(f, "").strip() for f in rule["requires_nonempty"]):
            continue
        if any(row.get(f, "").strip() for f in rule.get("requires_absent", [])):
            continue
        return rule["eventid"]
    return None


# ──────────────────────────────────────────────────────────────────────────────
# NORMALISED RECORD BUILDER
# ──────────────────────────────────────────────────────────────────────────────

def build_normalised_record(row: dict[str, str], event_id: int) -> dict[str, Any]:
    """
    Convert a canonical-keyed row dict into the pipeline's normalised schema.
    """
    return {
        "timestamp":    row.get("Timestamp", "").strip() or None,
        "event_id":     event_id,
        "computer":     row.get("Computer", "").strip() or None,
        "user":         row.get("User", "").strip() or None,
        "image":        row.get("Image", "").strip(),
        "parent_image": row.get("ParentImage", "").strip() or None,
        "command_line": row.get("CommandLine", "").strip() or None,
        "parent_command_line": row.get("ParentCommandLine", "").strip() or None,
        "target_image": row.get("TargetImage", "").strip() or None,
        "target_object": row.get("TargetObject", "").strip() or None,
        "target_filename": row.get("TargetFilename", "").strip() or None,
        "granted_access": row.get("GrantedAccess", "").strip() or None,
        "destination_ip":   row.get("DestinationIp", "").strip() or None,
        "destination_port": row.get("DestinationPort", "").strip() or None,
        "source_ip":   row.get("SourceIp", "").strip() or None,
        "source_port": row.get("SourcePort", "").strip() or None,
        "protocol":    row.get("Protocol", "").strip() or None,
        "query_name":  row.get("QueryName", "").strip() or None,
        "pipe_name":   row.get("PipeName", "").strip() or None,
        "details":     row.get("Details", "").strip() or None,
        "hashes":      row.get("Hashes", "").strip() or None,
        "integrity_level": row.get("IntegrityLevel", "").strip() or None,
        "process_id":  row.get("ProcessId", "").strip() or None,
        "parent_process_id": row.get("ParentProcessId", "").strip() or None,
        # Raw fields passthrough for downstream stages
        "raw_fields":  {k: v for k, v in row.items() if v.strip()},
    }


# ──────────────────────────────────────────────────────────────────────────────
# CORE NORMALISER
# ──────────────────────────────────────────────────────────────────────────────

def normalise_csv(csv_path: Path, output_dir: Path) -> dict[str, Any]:
    """
    Normalise a single Sysmon CSV and write one JSONL record per mapped row.

    Returns a summary dict.
    """
    log = logging.getLogger(__name__)
    stem = csv_path.stem
    out_path = output_dir / f"{stem}.jsonl"

    total = mapped = skipped = 0
    eventid_counts: dict[int, int] = {}

    with csv_path.open(newline="", encoding="utf-8-sig") as fh, \
         out_path.open("w", encoding="utf-8") as out_fh:

        reader = csv.DictReader(fh)
        raw_fieldnames = reader.fieldnames or []
        col_map = normalize_columns(list(raw_fieldnames))

        for raw_row in reader:
            total += 1
            row = normalize_row(raw_row, col_map)

            # 1. Try explicit EventID column
            raw_eid = row.get("EventID", "").strip()
            event_id: int | None = None
            if raw_eid:
                try:
                    event_id = int(raw_eid)
                except ValueError:
                    pass

            # 2. Inference fallback
            if event_id is None:
                event_id = infer_event_id(row)

            if event_id is None:
                skipped += 1
                continue

            eventid_counts[event_id] = eventid_counts.get(event_id, 0) + 1
            record = build_normalised_record(row, event_id)
            out_fh.write(json.dumps(record) + "\n")
            mapped += 1

    log.info("  %-25s | total=%-5d mapped=%-5d skipped=%d",
             stem, total, mapped, skipped)

    return {
        "source":         csv_path.name,
        "output":         str(out_path),
        "total_rows":     total,
        "mapped_rows":    mapped,
        "skipped_rows":   skipped,
        "eventid_counts": {str(k): v for k, v in sorted(eventid_counts.items())},
    }


def normalise_all(input_dir: Path, output_dir: Path) -> list[dict[str, Any]]:
    log = logging.getLogger(__name__)
    csv_files = sorted(input_dir.glob("*.csv"))
    if not csv_files:
        log.warning("No CSV files found in %s", input_dir)
        return []

    output_dir.mkdir(parents=True, exist_ok=True)
    summaries = []
    for csv_path in csv_files:
        try:
            summaries.append(normalise_csv(csv_path, output_dir))
        except Exception as exc:
            log.error("FAILED %s: %s", csv_path.name, exc)

    summary_path = output_dir / "_normalisation_summary.json"
    with summary_path.open("w", encoding="utf-8") as fh:
        json.dump(summaries, fh, indent=2)
    log.info("Wrote normalisation summary → %s", summary_path)
    return summaries


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_INPUT_DIR  = Path("sysmon_logs")
DEFAULT_OUTPUT_DIR = Path("output") / "normalised"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Normalise Sysmon CSV logs into JSONL for the ATT&CK pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--input",  "-i", type=Path, default=None,
                   help=f"CSV file or directory (default: {DEFAULT_INPUT_DIR})")
    p.add_argument("--output", "-o", type=Path, default=DEFAULT_OUTPUT_DIR,
                   help=f"Output directory (default: {DEFAULT_OUTPUT_DIR})")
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
        normalise_all(input_path, args.output)
    elif input_path.is_file() and input_path.suffix.lower() == ".csv":
        args.output.mkdir(parents=True, exist_ok=True)
        normalise_csv(input_path, args.output)
    else:
        logging.getLogger(__name__).error(
            "Input '%s' is not a CSV or directory", input_path)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
