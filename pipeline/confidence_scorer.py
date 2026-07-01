"""
confidence_scorer.py
────────────────────
Pipeline Stage 6 — Confidence Scorer

Assigns a calibrated, differentiated confidence score to each ATT&CK
technique based on eight evidence dimensions:

  1. Rule count (multiple rules = stronger signal)
  2. Analytic quality (CAR > Sigma > custom)
  3. Indicator quality (specific per-TTP evidence only)
  4. Cross-domain fusion (host + network indicators together)
  5. Evidence graph connectivity (optional)
  6. Temporal correlation (optional)
  7. IOC severity multiplier
  8. Sequence context (prerequisite tactics confirmed)

Penalties applied for:
  - Single orphan rule with no corroboration (-0.10)
  - No specific indicators (-0.20)
  - No domain classification (-0.08)
  - Low severity indicator (-0.05)
  - Missing prerequisite tactics (-0.08)

Confidence scores should range broadly (0.05–0.95) rather than
clustering around 0.50.
"""

import logging
import math
from typing import Any, Dict, List

log = logging.getLogger(__name__)

# Indicator-to-domain mapping
_NETWORK_INDICATORS = {
    "DnsQuery", "InternetConnect", "HTTP_POST_C2", "DNS_HIGH_ENTROPY",
    "DNS_BURST", "SMB", "SMB_ADMIN_SHARE", "AUTH_ATTEMPT", "DNS_TXT_QUERY",
    "SMB_AUTH", "NetworkConnect", "FileDownload",
}
_HOST_INDICATORS = {
    "NtCreateFile", "NtCreateKey", "RegSetValueEx", "LdrLoadDll",
    "CreateRemoteThread", "CreateNamedPipe", "NtCreateThread", "OpenProcess",
    "VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory", "MiniDumpWriteDump",
    "PersistenceService", "PersistenceRegistry", "AdjustTokenPrivileges",
    "NtLoadDriver", "CreateProcessInternal", "ObfuscatedExecution",
    "CredentialDump", "ShellExecution", "ScriptExecution", "ScheduledTask",
}

# Tactic prerequisite sequence (same as attack_chain_builder)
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

# Severity weights for the final multiplier
_SEVERITY_MULTIPLIER = {
    "critical": 1.35, "high": 1.15, "medium": 1.00, "low": 0.80,
}

# IOC weights for indicator quality scoring
_IOC_WEIGHTS = {
    "ProcessInjection": 10,
    "CreateRemoteThread": 8,
    "MSBuild": 7,
    "Certutil": 6,
    "FileDownload": 6,
    "PowerShell": 5,
    "ScriptExecution": 5,
    "WriteProcessMemory": 5,
    "OpenProcess": 3,
    "RegSetValueEx": 2,
    "NtCreateFile": 1,
    "DnsQuery": 1,
}


class ConfidenceScorer:
    """
    Calibrates and dynamically scores confidence for ATT&CK techniques.
    Produces wide-spread scores (0.05–0.95) rather than clustering at 0.5.
    """

    def __init__(self):
        self.analytic_quality_map = {
            "car":    0.85,
            "sigma":  0.75,
            "custom": 0.60,
        }
        # All confirmed tactics seen so far (updated by score_all)
        self._confirmed_tactics: set = set()

    def score_ttp(
        self,
        ttp_data: Dict[str, Any],
        evidence_graph: Any = None,
        temporal_engine: Any = None,
    ) -> Dict[str, Any]:
        """
        Calculates a dynamic confidence score based on 8 key dimensions.
        Attaches a detailed explanation to the final score.
        """
        score = 0.0
        explanations = []

        # ── 1. Rule Count ──────────────────────────────────────────────────────
        rules      = ttp_data.get("rules", [])
        rule_count = len(set(rules)) if rules else ttp_data.get("rule_count", 0)

        if rule_count >= 4:
            rc_score = 0.25
            explanations.append(f"Rule Count ({rule_count} distinct rules — strong corroboration): +{rc_score:.2f}")
        elif rule_count == 3:
            rc_score = 0.18
            explanations.append(f"Rule Count ({rule_count} rules): +{rc_score:.2f}")
        elif rule_count == 2:
            rc_score = 0.12
            explanations.append(f"Rule Count ({rule_count} rules — moderate): +{rc_score:.2f}")
        elif rule_count == 1:
            rc_score = 0.04
            score -= 0.10   # single orphan rule penalty
            explanations.append(f"Rule Count (1 rule): +{rc_score:.2f}")
            explanations.append("Penalty — single uncorroborated rule: -0.10")
        else:
            rc_score = 0.0
            score -= 0.15
            explanations.append("Penalty — no rule fires: -0.15")
        score += rc_score

        # ── 2. Analytic Quality ────────────────────────────────────────────────
        engines = ttp_data.get("engines", [])
        if not engines and rules:
            engines = ["car"] * len(rules)
        if engines:
            avg_quality = (
                sum(self.analytic_quality_map.get(str(e).lower(), 0.5) for e in engines)
                / len(engines)
            )
            aq_score = avg_quality * 0.18
            score += aq_score
            explanations.append(
                f"Analytic Quality (avg engine trust {avg_quality:.2f}): +{aq_score:.2f}"
            )
        else:
            score += 0.08
            explanations.append("Analytic Quality (default baseline): +0.08")

        # ── 3. Indicator Quality — technique-specific indicators ONLY ──────────
        matched  = ttp_data.get("matched_indicators", [])
        
        max_weight = 0
        for ind in matched:
            weight = _IOC_WEIGHTS.get(ind, 1)  # Default weight is 1
            if weight > max_weight:
                max_weight = weight

        if max_weight >= 10:
            i_score = 0.25
            explanations.append(f"Indicator Quality (critical IOC detected, max weight {max_weight}): +{i_score:.2f}")
        elif max_weight >= 7:
            i_score = 0.20
            explanations.append(f"Indicator Quality (high significance IOC, max weight {max_weight}): +{i_score:.2f}")
        elif max_weight >= 5:
            i_score = 0.15
            explanations.append(f"Indicator Quality (moderate significance IOC, max weight {max_weight}): +{i_score:.2f}")
        elif max_weight >= 2 or len(matched) >= 3:
            i_score = 0.10
            explanations.append(f"Indicator Quality (solid evidence): +{i_score:.2f}")
        elif max_weight == 1 and len(matched) > 0:
            i_score = 0.04
            explanations.append("Indicator Quality (low significance evidence): +0.04")
        else:
            i_score = 0.0
            score  -= 0.20
            explanations.append("Penalty — no specific indicators matched: -0.20")
        score += i_score

        # ── 4 & 5. Cross-Domain Fusion (Host + Network evidence) ───────────────
        matched_set = set(matched)
        has_network = bool(matched_set & _NETWORK_INDICATORS)
        has_host    = bool(matched_set & _HOST_INDICATORS)

        if has_host and has_network:
            score += 0.18
            explanations.append("Cross-Domain Fusion (Host + Network verified): +0.18")
        elif has_host:
            score += 0.08
            explanations.append("Domain Evidence (host-centric): +0.08")
        elif has_network:
            score += 0.08
            explanations.append("Domain Evidence (network-centric): +0.08")
        else:
            score -= 0.08
            explanations.append("Penalty — indicators unclassified (no host or network tag): -0.08")

        # ── 6. Evidence Graph Connectivity ─────────────────────────────────────
        if evidence_graph and "process_id" in ttp_data:
            node_query = evidence_graph.query_node(f"process_{ttp_data['process_id']}")
            if node_query:
                total_edges = (
                    len(node_query.get("incoming_connections", []))
                    + len(node_query.get("outgoing_connections", []))
                )
                if total_edges >= 4:
                    score += 0.20
                    explanations.append(
                        f"Graph Connectivity (highly interconnected [{total_edges} edges]): +0.20"
                    )
                elif total_edges > 0:
                    score += 0.06
                    explanations.append("Graph Connectivity (standard interactions): +0.06")

        # ── 7. Temporal Correlation ─────────────────────────────────────────────
        if temporal_engine and "matched_events" in ttp_data:
            events = ttp_data["matched_events"]
            if len(events) >= 2:
                windows = temporal_engine.SlidingWindow(events, 30.0)
                if windows:
                    score += 0.10
                    explanations.append("Temporal Correlation (clustered burst within 30s window): +0.10")

        # ── 8. IOC Severity Multiplier ─────────────────────────────────────────
        severity = str(
            ttp_data.get("max_severity", ttp_data.get("severity", "medium"))
        ).lower()

        mult = _SEVERITY_MULTIPLIER.get(severity, 1.0)
        if mult != 1.0:
            pre_mult = score
            score = score * mult
            diff = score - pre_mult
            sign = "+" if diff >= 0 else ""
            explanations.append(
                f"Severity Multiplier ({severity} × {mult}): {sign}{diff:.2f}"
            )

        # ── 9. Sequence Context (prerequisite tactics) ─────────────────────────
        tactic = ttp_data.get("tactic", ttp_data.get("tactic_name", ""))
        prereqs = _SEQUENCE_PREREQS.get(tactic, [])
        confirmed_prereqs = [p for p in prereqs if p in self._confirmed_tactics]
        missing_prereqs   = [p for p in prereqs if p not in self._confirmed_tactics]

        if confirmed_prereqs:
            seq_bonus = min(0.12, len(confirmed_prereqs) * 0.06)
            score += seq_bonus
            explanations.append(
                f"Sequence Context (prereqs confirmed: {confirmed_prereqs}): +{seq_bonus:.2f}"
            )
        elif missing_prereqs and len(prereqs) > 0:
            score -= 0.02
            explanations.append(
                f"Penalty — prerequisite tactics not observed ({missing_prereqs}): -0.02"
            )

        # ── Bounds ─────────────────────────────────────────────────────────────
        final_score = round(min(1.0, max(0.02, score)), 3)

        tier = "weak"
        if final_score >= 0.75:
            tier = "confirmed"
        elif final_score >= 0.55:
            tier = "probable"
        elif final_score >= 0.35:
            tier = "possible"

        ttp_data["confidence"]             = final_score
        ttp_data["confidence_tier"]        = tier
        ttp_data["confidence_explanation"] = explanations
        return ttp_data

    def score_all(
        self,
        ttps: List[Dict[str, Any]],
        evidence_graph: Any = None,
        temporal_engine: Any = None,
    ) -> List[Dict[str, Any]]:
        """
        Score all TTPs. Runs two passes:
        Pass 1: collect all confirmed tactics (those with any rule fire).
        Pass 2: score with full sequence context.
        """
        # Pass 1: detect which tactics have evidence
        for ttp in ttps:
            rules = ttp.get("rules", [])
            inds  = ttp.get("matched_indicators", [])
            if rules or inds:
                tactic = ttp.get("tactic", ttp.get("tactic_name", ""))
                if tactic:
                    self._confirmed_tactics.add(tactic)

        # Pass 2: full scoring
        for ttp in ttps:
            self.score_ttp(ttp, evidence_graph, temporal_engine)

        return sorted(ttps, key=lambda x: x.get("confidence", 0.0), reverse=True)


# ──────────────────────────────────────────────────────────────────────────────
# MODULE-LEVEL PIPELINE INTERFACE
# ──────────────────────────────────────────────────────────────────────────────

import json
import sys
from pathlib import Path

ATTCK_MAP_DIR = Path("output") / "attck_map"
STORE_DIR     = Path("output") / "evidence_store"
OUTPUT_DIR    = Path("output") / "confidence_scores"


def _load_or_empty(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def _attck_map_to_ttp_list(
    attck_map: Dict[str, Any],
    evidence: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Converts ATT&CK map techniques into the TTP-dict list that ConfidenceScorer expects.
    CRITICAL: each TTP only receives its own matched indicators — NOT the global pool.
    """
    ttps: List[Dict[str, Any]] = []
    for tech in attck_map.get("techniques", []):
        ttp_id   = tech.get("technique_id", "")
        engines  = tech.get("source_engines", [])
        rule_ids = tech.get("rule_ids", [])

        # De-duplicate rule IDs (fix #12)
        deduped_rule_ids = list(dict.fromkeys([r for r in rule_ids if r]))

        # Use ONLY indicators that the attck_mapper matched to THIS TTP (fix #6 & #7)
        technique_specific_indicators = tech.get("matched_indicators", [])

        ttps.append({
            "ttp":                ttp_id,
            "technique_name":     tech.get("technique_name", ttp_id),
            "tactic":             tech.get("tactic", "Unknown"),
            "tactic_name":        tech.get("tactic", "Unknown"),
            "engines":            engines,
            "rules":              deduped_rule_ids,
            "rule_count":         len(set(deduped_rule_ids)),
            "matched_indicators": technique_specific_indicators,
            "max_severity":       tech.get("max_severity", "medium"),
            "severity":           tech.get("max_severity", "medium"),
            "processes":          [],
        })
    return ttps


def score_sample(
    attck_map: Dict[str, Any],
    evidence:  Dict[str, Any],
) -> Dict[str, Any]:
    """Scores a single sample and returns the canonical confidence-scores dict."""
    scorer   = ConfidenceScorer()
    ttp_list = _attck_map_to_ttp_list(attck_map, evidence)
    scored   = scorer.score_all(ttp_list)

    normalised: List[Dict[str, Any]] = []
    for t in scored:
        normalised.append({
            "ttp":                    t["ttp"],
            "technique_name":         t.get("technique_name", t["ttp"]),
            "tactic":                 t.get("tactic", "Unknown"),
            "final_confidence":       t.get("confidence", 0.0),
            "confidence":             t.get("confidence", 0.0),
            "tier":                   t.get("confidence_tier", "weak"),
            "confidence_tier":        t.get("confidence_tier", "weak"),
            "confidence_explanation": t.get("confidence_explanation", []),
            "analytic_confidence":    t.get("confidence", 0.0),
            "rule_count":             t.get("rule_count", 0),
            "supporting_rules":       t.get("rules", []),
            "matched_indicators":     t.get("matched_indicators", []),
            "max_severity":           t.get("max_severity", "medium"),
        })

    # Tier summary
    summary: Dict[str, List[str]] = {
        "confirmed": [], "probable": [], "possible": [], "weak": [],
    }
    for s in normalised:
        bucket = s["tier"] if s["tier"] in summary else "weak"
        summary[bucket].append(s["ttp"])

    return {
        "sample_name": attck_map.get("sample_name", evidence.get("sample_name", "unknown")),
        "scores":      normalised,
        "summary":     summary,
    }


def process_all(
    attck_dir:  Path = ATTCK_MAP_DIR,
    store_dir:  Path = STORE_DIR,
    output_dir: Path = OUTPUT_DIR,
) -> None:
    map_files = sorted(
        f for f in attck_dir.glob("*.json")
        if not f.name.endswith("_navigator.json")
    ) if attck_dir.exists() else []

    if not map_files:
        log.warning("No ATT&CK map files in %s", attck_dir)
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    for map_path in map_files:
        try:
            attck_map = _load_or_empty(map_path)
            evidence  = _load_or_empty(store_dir / map_path.name)
            result    = score_sample(attck_map, evidence)
            out_path  = output_dir / map_path.name
            out_path.write_text(json.dumps(result, indent=4), encoding="utf-8")
            summary = result["summary"]
            scores  = result["scores"]
            confs   = [s["confidence"] for s in scores]
            log.info(
                "  %-25s | confirmed=%-2d probable=%-2d possible=%-2d weak=%d | "
                "conf range [%.2f–%.2f]",
                map_path.stem,
                len(summary["confirmed"]), len(summary["probable"]),
                len(summary["possible"]),  len(summary["weak"]),
                min(confs, default=0), max(confs, default=0),
            )
        except Exception as exc:
            log.error("FAILED %s: %s", map_path.name, exc)