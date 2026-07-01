import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

# ──────────────────────────────────────────────────────────────────────────────
# PROCESS TREE ANALYZER
# ──────────────────────────────────────────────────────────────────────────────

def analyze_process_tree(behavior_profile: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Analyzes process lineage to map behaviors directly to ATT&CK techniques
    based on parent-child relationships.
    """
    behavior_objects = behavior_profile.get("behavior_objects", [])
    
    signatures = [
        {
            "rule_id": "tree:powershell_execution",
            "rule_name": "PowerShell Execution",
            "ttp": "T1059.001",
            "tactic": "Execution",
            "severity": "high",
            "description": "PowerShell spawned a child process or was spawned",
            "child": "powershell.exe",
        },
        {
            "rule_id": "tree:wscript_spawns_powershell",
            "rule_name": "WScript Spawns PowerShell",
            "ttp": "T1059.001",
            "tactic": "Execution",
            "severity": "high",
            "description": "WScript spawned PowerShell",
            "parent": "wscript.exe",
            "child": "powershell.exe",
        },
        {
            "rule_id": "tree:msbuild_proxy_execution",
            "rule_name": "MSBuild Proxy Execution",
            "ttp": "T1127",
            "tactic": "Defense Evasion",
            "severity": "high",
            "description": "MSBuild executed, potentially for proxy execution",
            "child": "msbuild.exe",
        },
        {
            "rule_id": "tree:certutil_execution",
            "rule_name": "Certutil Execution",
            "ttp": "T1105",
            "tactic": "Command and Control",
            "severity": "high",
            "description": "Certutil executed, potentially for payload download",
            "child": "certutil.exe",
        },
        {
            "rule_id": "tree:schtasks_execution",
            "rule_name": "Scheduled Tasks Execution",
            "ttp": "T1053",
            "tactic": "Execution",
            "severity": "medium",
            "description": "Scheduled Tasks utility executed",
            "child": "schtasks.exe",
        }
    ]

    hits = []
    
    for obj in behavior_objects:
        # Check if process info exists
        proc_info = obj.get("process", {})
        if not proc_info:
            continue
            
        parent = (proc_info.get("parent_image") or "").lower()
        child = (proc_info.get("image") or "").lower()
        
        # Only analyze if we have a child image
        if not child:
            continue
            
        for sig in signatures:
            match_parent = sig.get("parent")
            match_child = sig.get("child")
            
            is_match = True
            if match_parent and match_parent not in parent:
                is_match = False
            if match_child and match_child not in child:
                is_match = False
                
            if is_match and (match_parent or match_child):
                hits.append({
                    "rule_id": sig["rule_id"],
                    "rule_name": sig["rule_name"],
                    "engine": "process_tree",
                    "ttp": sig["ttp"],
                    "tactic": sig["tactic"],
                    "confidence": 0.8,
                    "matched_indicators": [f"{parent}->{child}" if parent else child],
                    "matched_fields": {"parent_image": parent, "image": child},
                    "severity": sig["severity"],
                    "description": sig["description"]
                })
                
    return hits

# ──────────────────────────────────────────────────────────────────────────────
# BATCH RUNNER
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_INPUT_DIR  = Path("output") / "extracted_behaviors"
DEFAULT_OUTPUT_DIR = Path("output") / "process_tree"

def process_all(input_dir: Path, output_dir: Path) -> None:
    log = logging.getLogger(__name__)
    json_files = sorted(input_dir.glob("*.json"))
    if not json_files:
        log.warning("No JSON files in %s", input_dir)
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    success = failed = 0

    for json_path in json_files:
        try:
            with json_path.open(encoding="utf-8") as fh:
                profile = json.load(fh)

            hits = analyze_process_tree(profile)
            
            result = {
                "sample_name": profile.get("sample_name", "unknown"),
                "total_hits": len(hits),
                "hits": hits
            }
            
            out_path = output_dir / json_path.name
            with out_path.open("w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=4)

            log.info("  %-25s | tree_hits=%-3d", json_path.stem, len(hits))
            success += 1

        except Exception as exc:
            log.error("FAILED %s: %s", json_path.name, exc)
            failed += 1

    log.info("Process tree analysis complete — success=%d  failed=%d", success, failed)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run Process Tree Analysis on extracted behaviors",
    )
    p.add_argument("--input",  "-i", type=Path, default=None,
                   help=f"JSON file or directory (default: {DEFAULT_INPUT_DIR})")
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
        with input_path.open(encoding="utf-8") as fh:
            profile = json.load(fh)
        
        hits = analyze_process_tree(profile)
        result = {
            "sample_name": profile.get("sample_name", "unknown"),
            "total_hits": len(hits),
            "hits": hits
        }
            
        out_path = args.output / input_path.name
        with out_path.open("w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=4)
        print(json.dumps(result, indent=2))
    else:
        logging.getLogger(__name__).error("Input not found: %s", input_path)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
