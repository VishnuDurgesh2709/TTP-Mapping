"""
attack_chain_builder.py
───────────────────────
Pipeline Stage 7 — Attack Chain Builder

Builds a structured kill-chain graph from confidence-scored TTPs:
  - Groups TTPs by tactic / kill-chain phase
  - Computes phase transitions (progression between stages)
  - Integrates ProcessTree and EvidenceGraph outputs
  - Computes a real, non-zero threat score
  - Derives a final investigation verdict
  - Builds a chronological attack timeline from behavior objects
"""

import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

# ── Kill-chain tactic ordering (MITRE ATT&CK) ─────────────────────────────────
_TACTIC_PHASE: Dict[str, int] = {
    "Reconnaissance": 1, "Resource Development": 2, "Initial Access": 3,
    "Execution": 4, "Persistence": 5, "Privilege Escalation": 6,
    "Defense Evasion": 7, "Credential Access": 8, "Discovery": 9,
    "Lateral Movement": 10, "Collection": 11, "Command and Control": 12,
    "Exfiltration": 13, "Impact": 14,
}

# Severity → numeric weight for threat score formula
_SEVERITY_WEIGHT: Dict[str, float] = {
    "critical": 1.0, "high": 0.75, "medium": 0.50, "low": 0.25,
}

# High-value indicators surfaced as IOC pivots
_HIGH_VALUE_INDICATORS = {
    "WriteProcessMemory", "CreateRemoteThread", "MiniDumpWriteDump",
    "CredentialDump", "ReadProcessMemory", "ObfuscatedExecution",
    "ProcessInjection", "AdjustTokenPrivileges", "NtCreateThread",
    "PersistenceRegistry", "PersistenceService", "FileDownload",
    "HTTP_POST_C2", "DNS_HIGH_ENTROPY", "SMB_ADMIN_SHARE", "AUTH_ATTEMPT",
    "DNS_TXT_QUERY", "SMB_AUTH", "NtLoadDriver",
}

# Significant behaviors for the timeline
_TIMELINE_BEHAVIORS = {
    "CreateRemoteThread", "LdrLoadDll", "RegSetValueEx", "PersistenceService",
    "DnsQuery", "InternetConnect", "CreateNamedPipe", "NtCreateThread",
    "PersistenceRegistry", "NtLoadDriver", "WriteProcessMemory",
    "CreateProcessInternal", "ObfuscatedExecution", "CredentialDump",
    "OpenProcess", "ReadProcessMemory", "NtCreateFile", "NtCreateKey",
}

# Tactic-level verdict mapping
_VERDICT_MAP = [
    (90, 101, "Critical Threat — Active Intrusion", "🔴", "Critical"),
    (70,  90, "Likely APT / Advanced Malware",       "🔴", "Critical"),
    (50,  70, "Likely Malware / RAT",                "🟠", "High"),
    (30,  50, "Suspicious Activity — Investigate",   "🟡", "Medium"),
    ( 0,  30, "Low Confidence — Possibly Benign",    "🟢", "Low"),
]

# Sequence bonus: if these prerequisite tactics are seen, downstream gets a boost
_SEQUENCE_PREREQS: Dict[str, List[str]] = {
    "Persistence":         ["Execution"],
    "Defense Evasion":     ["Execution", "Initial Access"],
    "Credential Access":   ["Execution", "Privilege Escalation"],
    "Discovery":           ["Execution", "Initial Access"],
    "Lateral Movement":    ["Discovery", "Credential Access"],
    "Command and Control": ["Execution", "Initial Access"],
    "Exfiltration":        ["Collection", "Command and Control"],
    "Impact":              ["Execution", "Discovery"],
}


# ──────────────────────────────────────────────────────────────────────────────
# ATTACK CHAIN BUILDER CLASS
# ──────────────────────────────────────────────────────────────────────────────

class AttackChainBuilder:
    """
    Builds an intelligent attack chain grouping TTPs by tactic phase
    and derives transitions from kill-chain ordering.
    """

    def build_chain(
        self,
        correlated_ttps: List[Dict[str, Any]],
        evidence_graph: Any = None,
        process_tree: Any  = None,
        temporal_engine: Any = None,
    ) -> Dict[str, Any]:
        chain_nodes = []
        transitions = []

        # ── Filter TTPs — use any TTP with at least a rule hit OR confidence >= 0.15
        # Old threshold of 0.35 was filtering out all TTPs; lowered to 0.15
        core_ttps = [
            t for t in correlated_ttps
            if (
                t.get("confidence", 0.0) >= 0.15
                or len(t.get("supporting_rules", t.get("rules", []))) > 0
                or len(t.get("matched_indicators", [])) > 0
            )
        ]

        if not core_ttps:
            # Emergency fallback: use all TTPs if none pass the filter
            core_ttps = correlated_ttps[:] if correlated_ttps else []
            if not core_ttps:
                log.warning("No TTPs available for chain construction.")
                return {
                    "phases": [], "transitions": [], "threat_score": 0.0,
                    "chain_confidence": 0.0, "total_phases": 0, "mapped_ttps_count": 0,
                }

        # Group TTPs by tactic
        tactic_groups: Dict[str, List[Dict[str, Any]]] = {}
        for ttp in core_ttps:
            tactic = ttp.get("tactic_name") or ttp.get("tactic", "Unknown")
            tactic_groups.setdefault(tactic, []).append(ttp)

        # Get set of all confirmed tactics for sequence bonus
        confirmed_tactics = set(tactic_groups.keys())

        # Sort tactics by kill-chain phase number
        sorted_tactics = sorted(
            tactic_groups.items(),
            key=lambda kv: _TACTIC_PHASE.get(kv[0], 99),
        )

        last_phase = None
        for tactic, ttps_in_phase in sorted_tactics:
            phase_num  = _TACTIC_PHASE.get(tactic, 99)
            max_conf   = max(t.get("confidence", 0.0) for t in ttps_in_phase)
            all_ttps   = [t["ttp"] for t in ttps_in_phase]
            all_ind    = list({ind for t in ttps_in_phase for ind in t.get("matched_indicators", [])})

            # Sequence bonus: boost if prerequisite tactics observed
            seq_bonus = 0.0
            prereqs = _SEQUENCE_PREREQS.get(tactic, [])
            matching_prereqs = [p for p in prereqs if p in confirmed_tactics and p != tactic]
            if matching_prereqs:
                seq_bonus = min(0.10, len(matching_prereqs) * 0.05)
                max_conf = min(1.0, max_conf + seq_bonus)

            phase = {
                "phase_id":         f"phase_{phase_num}",
                "tactic":           tactic,
                "tactics":          [tactic],
                "ttps":             all_ttps,
                "max_confidence":   round(max_conf, 3),
                "phase":            phase_num,
                "phase_confidence": round(max_conf, 3),
                "indicators":       all_ind,
                "sequence_bonus":   round(seq_bonus, 3),
                "techniques": [
                    {
                        "ttp":            t["ttp"],
                        "technique_name": t.get("technique_name", t["ttp"]),
                        "confidence":     round(t.get("confidence", 0.0), 3),
                        "tier":           t.get("confidence_tier", t.get("tier", "weak")),
                        "indicators":     t.get("matched_indicators", []),
                        "rules_fired":    t.get("supporting_rules", t.get("rules", [])),
                        "severity":       t.get("max_severity", "medium"),
                    }
                    for t in sorted(ttps_in_phase, key=lambda x: x.get("confidence", 0.0), reverse=True)
                ],
            }
            chain_nodes.append(phase)

            if last_phase is not None:
                explanation = (
                    f"Kill-chain progression: {last_phase['tactic']} stage "
                    f"(phase {last_phase['phase']}) enabled {tactic} (phase {phase_num}). "
                    f"Techniques {', '.join(last_phase['ttps'])} created conditions "
                    f"for {', '.join(all_ttps)}."
                )
                transitions.append({
                    "from_tactic":       last_phase["tactic"],
                    "to_tactic":         tactic,
                    "from_phase":        f"phase_{last_phase['phase']}",
                    "to_phase":          f"phase_{phase_num}",
                    "transition_reason": explanation,
                })

            last_phase = phase

        avg_conf = (
            sum(p["max_confidence"] for p in chain_nodes) / len(chain_nodes)
            if chain_nodes else 0.0
        )

        return {
            "chain_id":          "dynamic_graph_chain_01",
            "phases":            chain_nodes,
            "transitions":       transitions,
            "chain_confidence":  round(avg_conf, 3),
            "threat_score":      0.0,   # computed by module-level build_chain()
            "total_phases":      len(chain_nodes),
            "mapped_ttps_count": len(core_ttps),
        }


# ──────────────────────────────────────────────────────────────────────────────
# MODULE-LEVEL PIPELINE INTERFACE
# ──────────────────────────────────────────────────────────────────────────────

SCORES_DIR = Path("output") / "confidence_scores"
ATTCK_DIR  = Path("output") / "attck_map"
STORE_DIR  = Path("output") / "evidence_store"
OUTPUT_DIR = Path("output") / "attack_chains"


def _load_or_empty(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def _build_timeline(behavior_objects: List[Dict[str, Any]], limit: int = 30) -> List[Dict[str, Any]]:
    """
    Builds a chronological timeline of the most significant behavior events.
    Accepts both normalized JSONL events and behavior object dicts.
    """
    events = []
    for obj in behavior_objects:
        beh = obj.get("behavior", "")
        # Also accept raw Sysmon events by event_id
        if not beh:
            eid = obj.get("event_id") or obj.get("EventID")
            beh = _eid_to_behavior(eid)

        if beh not in _TIMELINE_BEHAVIORS:
            continue

        ts = obj.get("timestamp") or obj.get("UtcTime") or obj.get("SystemTime") or ""
        if not ts:
            continue

        proc = obj.get("process") or {}
        img  = proc.get("image") or obj.get("Image") or obj.get("image") or ""

        events.append({
            "timestamp": ts,
            "behavior":  beh,
            "image":     img,
            "pid":       proc.get("pid") or obj.get("ProcessId") or "",
            "detail":    _event_detail(obj),
        })

    # Sort by timestamp and deduplicate consecutive identical behaviors
    events.sort(key=lambda e: str(e["timestamp"]))
    deduped = []
    last_key = None
    for e in events:
        key = (e["behavior"], e["image"])
        if key != last_key:
            deduped.append(e)
            last_key = key
    return deduped[:limit]


def _eid_to_behavior(eid: Any) -> str:
    """Map Sysmon event IDs to behavior names for timeline."""
    mapping = {
        1: "CreateProcessInternal", 7: "LdrLoadDll", 8: "CreateRemoteThread",
        11: "NtCreateFile", 12: "NtCreateKey", 13: "RegSetValueEx",
        17: "CreateNamedPipe", 22: "DnsQuery",
    }
    try:
        return mapping.get(int(eid), "")
    except (TypeError, ValueError):
        return ""


def _event_detail(obj: Dict[str, Any]) -> str:
    """Generates a one-line detail string from an event."""
    f = obj.get("file") or {}
    r = obj.get("registry") or {}
    n = obj.get("network") or {}
    if f.get("path"):
        return f.get("path", "")
    if r.get("path"):
        return r.get("path", "")
    if n.get("domain"):
        return n.get("domain", "")
    if n.get("destination_ip"):
        return n.get("destination_ip", "")
    orig = obj.get("original_fields") or {}
    return (
        orig.get("TargetObject")
        or orig.get("TargetFilename")
        or orig.get("QueryName")
        or obj.get("TargetFilename", "")
        or obj.get("QueryName", "")
        or ""
    )


def _compute_threat_score(
    scores: List[Dict[str, Any]],
    tactics_covered: List[str],
) -> float:
    """
    Weighted threat score formula:
      base    = sum(confidence × severity_weight) across all TTPs
      tactic  = 5 points per unique tactic (max 50)
      floor   = at least 8 points if any TTPs detected (avoids always-zero)
      result  = min(100, base × 25 + tactic_bonus + floor)

    This ensures:
    - Multiple high-confidence TTPs → score 60–90
    - Single medium TTP → score 20–35
    - Zero TTPs → 0
    """
    if not scores:
        return 0.0

    base = sum(
        s.get("confidence", s.get("final_confidence", 0.0))
        * _SEVERITY_WEIGHT.get(str(s.get("max_severity", s.get("severity", "medium"))).lower(), 0.50)
        for s in scores
    )
    coverage_bonus = min(50, len(set(tactics_covered)) * 7)
    # Floor: at least 8 points if we detected anything
    floor_bonus = 8.0 if scores else 0.0
    raw = base * 25 + coverage_bonus + floor_bonus
    return round(min(100.0, raw), 1)


def _verdict(threat_score: float, confirmed_ttps: List[str], tactics: List[str]) -> Dict[str, str]:
    """Derives investigation verdict from threat score and confirmed TTPs."""
    for lo, hi, label, icon, risk in _VERDICT_MAP:
        if lo <= threat_score < hi:
            return {
                "label":               label,
                "icon":                icon,
                "risk_category":       risk,
                "confirmed_ttp_count": len(confirmed_ttps),
                "tactic_count":        len(set(tactics)),
            }
    return {
        "label": "Unknown", "icon": "⚪", "risk_category": "Unknown",
        "confirmed_ttp_count": 0, "tactic_count": 0,
    }


def _build_rich_ioc_table(
    attck_map: Dict[str, Any],
    behavior_objects: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Extracts a rich IOC table from attck_map and behavior objects."""
    iocs: List[Dict[str, str]] = []
    seen: set = set()

    def _add(ioc_type: str, value: str) -> None:
        v = str(value).strip()
        if v and v not in seen and v != "-" and len(v) > 2:
            seen.add(v)
            iocs.append({"type": ioc_type, "value": v})

    # From ATT&CK map — behavior indicators per technique
    for tech in attck_map.get("techniques", []):
        for ind in tech.get("matched_indicators", []):
            _add("Behavior Indicator", ind)

    # From behavior objects — extract every artifact type
    for obj in behavior_objects:
        beh  = obj.get("behavior", "")
        orig = obj.get("original_fields") or {}
        f    = obj.get("file") or {}
        r    = obj.get("registry") or {}
        n    = obj.get("network") or {}
        proc = obj.get("process") or {}

        if f.get("path"):
            _add("File Path", f["path"])
        if r.get("path"):
            _add("Registry Key", r["path"])
        if n.get("domain"):
            _add("DNS Domain", n["domain"])
        if n.get("destination_ip"):
            _add("IP Address", n["destination_ip"])
        if n.get("destination_port"):
            _add("Destination Port", str(n["destination_port"]))
        if proc.get("image") and beh in {"CreateRemoteThread", "PersistenceService", "NtLoadDriver"}:
            _add("Malicious Process", proc["image"])
        if orig.get("PipeName"):
            _add("Named Pipe", orig["PipeName"])
        if orig.get("ImageLoaded"):
            img = orig["ImageLoaded"]
            if img.lower().endswith(".dll"):
                _add("DLL", img)
        if orig.get("Hashes"):
            _add("Hash", orig["Hashes"])
        if orig.get("TargetObject"):
            _add("Registry Path", orig["TargetObject"])
        if orig.get("ServiceName"):
            _add("Service Name", orig["ServiceName"])
        if orig.get("CommandLine"):
            _add("Command Line", orig["CommandLine"])

    return iocs[:50]  # cap at 50


def _build_process_tree_ascii(behavior_objects: List[Dict[str, Any]]) -> str:
    """
    Build an ASCII process tree from behavior objects.
    Returns formatted string or empty string if no process data found.
    """
    try:
        from process_tree import ProcessTree
        pt = ProcessTree()
        pt.build_tree(behavior_objects)
        if pt.roots:
            return pt.format_ascii_tree()
    except Exception as exc:
        log.debug("ProcessTree build failed: %s", exc)
    return ""


def _build_graph_summary(behavior_objects: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """
    Build evidence graph and return summary edges list.
    Each edge: {source, relation, target}
    """
    try:
        from evidence_graph import EvidenceGraph
        eg = EvidenceGraph()
        eg.build_graph(behavior_objects)
        edges = []
        seen_edges: set = set()
        for u, v, data in eg.graph.edges(data=True):
            relation = data.get("relation", "→")
            # Shorten node IDs for display
            src = u.replace("process_", "proc:").replace("registry_", "reg:") \
                   .replace("network_", "net:").replace("file_", "file:") \
                   .replace("dll_", "dll:").replace("service_", "svc:") \
                   .replace("pipe_", "pipe:")
            tgt = v.replace("process_", "proc:").replace("registry_", "reg:") \
                   .replace("network_", "net:").replace("file_", "file:") \
                   .replace("dll_", "dll:").replace("service_", "svc:") \
                   .replace("pipe_", "pipe:")
            # Trim long paths for readability
            src = src[-50:] if len(src) > 50 else src
            tgt = tgt[-50:] if len(tgt) > 50 else tgt
            key = (src, relation, tgt)
            if key not in seen_edges:
                seen_edges.add(key)
                edges.append({"source": src, "relation": relation, "target": tgt})
        return edges[:40]
    except Exception as exc:
        log.debug("EvidenceGraph build failed: %s", exc)
        return []


def build_chain(
    confidence_scores: Dict[str, Any],
    attck_map:         Dict[str, Any],
    evidence:          Dict[str, Any],
    behavior_objects:  Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Module-level wrapper called by pipeline.py's Stage 7.
    """
    behavior_objects = behavior_objects or []
    builder = AttackChainBuilder()
    scores  = confidence_scores.get("scores", [])

    # Convert scored TTPs into the format the builder expects
    correlated = [
        {
            "ttp":               s["ttp"],
            "tactic_name":       s.get("tactic", "Unknown"),
            "tactic":            s.get("tactic", "Unknown"),
            "confidence":        s.get("confidence", s.get("final_confidence", 0.0)),
            "matched_indicators": s.get("matched_indicators", []),
            "supporting_rules":  s.get("supporting_rules", []),
            "technique_name":    s.get("technique_name", s["ttp"]),
            "confidence_tier":   s.get("confidence_tier", s.get("tier", "weak")),
            "confidence_explanation": s.get("confidence_explanation", []),
            "max_severity":      s.get("max_severity", "medium"),
        }
        for s in scores
    ]

    # Also pull TTPs directly from attck_map if confidence_scores is sparse
    if not correlated and attck_map.get("techniques"):
        log.warning("confidence_scores.scores is empty; using attck_map techniques as fallback")
        for tech in attck_map.get("techniques", []):
            correlated.append({
                "ttp":               tech.get("technique_id", ""),
                "tactic_name":       tech.get("tactic", "Unknown"),
                "tactic":            tech.get("tactic", "Unknown"),
                "confidence":        tech.get("confidence", 0.3),
                "matched_indicators": tech.get("matched_indicators", []),
                "supporting_rules":  tech.get("rule_ids", []),
                "technique_name":    tech.get("technique_name", tech.get("technique_id", "")),
                "confidence_tier":   "possible",
                "confidence_explanation": ["Fallback from ATT&CK map"],
                "max_severity":      tech.get("max_severity", "medium"),
            })

    raw_chain = builder.build_chain(correlated_ttps=correlated)
    phases    = raw_chain.get("phases", [])
    tactics   = [p["tactic"] for p in phases]

    # ── Compute real threat score ──────────────────────────────────────────────
    threat_score = _compute_threat_score(scores if scores else correlated, tactics)

    # ── Verdict ────────────────────────────────────────────────────────────────
    confirmed = confidence_scores.get("summary", {}).get("confirmed", [])
    verdict   = _verdict(threat_score, confirmed, tactics)

    # ── IOC pivots (high-value indicator set) ─────────────────────────────────
    all_indicators: set = set()
    for s in (scores if scores else correlated):
        all_indicators.update(s.get("matched_indicators", []))
    ioc_pivots = sorted(all_indicators & _HIGH_VALUE_INDICATORS)

    # ── Timeline from behavior objects ────────────────────────────────────────
    timeline = _build_timeline(behavior_objects)

    # ── Rich IOC table ────────────────────────────────────────────────────────
    rich_iocs = _build_rich_ioc_table(attck_map, behavior_objects)

    # ── Process tree ──────────────────────────────────────────────────────────
    proc_tree_ascii = ""
    if behavior_objects:
        proc_tree_ascii = _build_process_tree_ascii(behavior_objects)
    if not proc_tree_ascii:
        # Fallback: try from evidence store behavior_objects list
        bp = evidence.get("behavior_profile") or {}
        bo2 = bp.get("behavior_objects", [])
        if bo2:
            proc_tree_ascii = _build_process_tree_ascii(bo2)
    if not proc_tree_ascii:
        proc_tree_ascii = "Process tree not available — no process creation events found."

    # ── Evidence graph summary ────────────────────────────────────────────────
    graph_summary: List[Dict[str, str]] = []
    if behavior_objects:
        graph_summary = _build_graph_summary(behavior_objects)
    if not graph_summary:
        bp = evidence.get("behavior_profile") or {}
        bo2 = bp.get("behavior_objects", [])
        if bo2:
            graph_summary = _build_graph_summary(bo2)

    # ── Chain summary ─────────────────────────────────────────────────────────
    chain_conf = raw_chain.get("chain_confidence", 0.0)
    chain_summary = (
        f"{len(phases)}-phase attack chain detected across {len(set(tactics))} tactics. "
        f"Chain confidence: {chain_conf:.2f}. Threat Score: {threat_score}/100. "
        f"Verdict: {verdict['label']}. "
        f"Confirmed TTPs: {', '.join(confirmed) if confirmed else 'none'}."
    )

    sample_name = confidence_scores.get(
        "sample_name", evidence.get("sample_name", "unknown")
    )

    return {
        "sample_name":       sample_name,
        "chain_id":          raw_chain.get("chain_id", "dynamic_graph_chain_01"),
        "chain_summary":     chain_summary,
        "kill_chain":        phases,
        "transitions":       raw_chain.get("transitions", []),
        "chain_confidence":  round(chain_conf, 3),
        "threat_score":      threat_score,
        "ioc_pivots":        ioc_pivots,
        "rich_iocs":         rich_iocs,
        "timeline":          timeline,
        "phase_count":       len(phases),
        "tactic_coverage":   tactics,
        "mapped_ttps_count": raw_chain.get("mapped_ttps_count", 0),
        "verdict":           verdict,
        "all_scores":        scores,
        "process_tree_ascii": proc_tree_ascii,
        "graph_summary":     graph_summary,
    }


def process_all(
    scores_dir: Path = SCORES_DIR,
    attck_dir:  Path = ATTCK_DIR,
    store_dir:  Path = STORE_DIR,
    output_dir: Path = OUTPUT_DIR,
) -> None:
    score_files = sorted(scores_dir.glob("*.json")) if scores_dir.exists() else []
    if not score_files:
        log.warning("No confidence score files in %s", scores_dir)
        return

    output_dir.mkdir(parents=True, exist_ok=True)

    # Load behavior objects from normalised JSONL for each sample
    normalised_dir = scores_dir.parent / "normalised"

    for sf in score_files:
        try:
            conf_scores = _load_or_empty(sf)
            attck_map   = _load_or_empty(attck_dir / sf.name)
            evidence    = _load_or_empty(store_dir / sf.name)

            # Try to load behavior objects from normalised JSONL
            behavior_objects: List[Dict[str, Any]] = []
            jsonl_path = normalised_dir / f"{sf.stem}.jsonl"
            if jsonl_path.exists():
                try:
                    with jsonl_path.open(encoding="utf-8") as fh:
                        behavior_objects = [json.loads(line) for line in fh if line.strip()]
                except Exception:
                    pass

            # Fallback: behavior_objects from behavior_profile
            if not behavior_objects:
                bp = evidence.get("behavior_profile") or {}
                behavior_objects = bp.get("behavior_objects", [])

            chain    = build_chain(conf_scores, attck_map, evidence, behavior_objects)
            out_path = output_dir / sf.name
            out_path.write_text(json.dumps(chain, indent=4), encoding="utf-8")
            log.info(
                "  %-25s | phases=%-2d threat=%-5.1f conf=%.3f iocs=%d timeline=%d",
                sf.stem,
                chain["phase_count"],
                chain["threat_score"],
                chain["chain_confidence"],
                len(chain["ioc_pivots"]),
                len(chain["timeline"]),
            )
        except Exception as exc:
            log.error("FAILED %s: %s", sf.name, exc)