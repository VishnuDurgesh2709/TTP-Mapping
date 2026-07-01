import logging
from typing import Any, Dict, List, Set

log = logging.getLogger(__name__)

class CorrelationRule:
    """
    Defines a fusion rule that requires a certain threshold of accumulated weight
    from various cross-source indicators to confirm an ATT&CK technique.
    """
    def __init__(self, ttp: str, name: str, required_weight: float, indicators: Dict[str, float]):
        self.ttp = ttp
        self.name = name
        self.required_weight = required_weight
        # Maps an indicator name (Behavior, CAR ID, Sigma ID, or Graph context) to its weight
        self.indicators = indicators

# Predefined fusion policies for demonstrating complex correlations
FUSION_RULES = [
    CorrelationRule(
        ttp="T1055",
        name="Process Injection",
        required_weight=2.0,
        indicators={
            "OpenProcess": 0.5,
            "VirtualAllocEx": 0.5,
            "WriteProcessMemory": 0.7,
            "CreateRemoteThread": 0.8,
            "NtCreateThreadEx": 0.8,
            "sigma:process_injection_suspend": 1.0,
            "CAR-2013-10-002": 1.5,
        }
    ),
    CorrelationRule(
        ttp="T1003.001",
        name="LSASS Memory Access",
        required_weight=1.5,
        indicators={
            "OpenProcess": 0.3,
            "ReadProcessMemory": 0.5,
            "MiniDumpWriteDump": 1.0,
            "sigma:lsass_access": 1.2,
            "CAR-2019-08-001": 1.5,
            "CAR-2020-05-003": 1.5,
        }
    ),
    CorrelationRule(
        ttp="T1071.004",
        name="DNS Tunneling / DGA",
        required_weight=1.5,
        indicators={
            "DnsQuery": 0.2,
            "DNS_HIGH_ENTROPY": 0.8,
            "DNS_BURST": 0.5,
            "HTTP_POST_C2": 1.0,
            "CAR-2019-11-001": 1.5,
        }
    ),
    CorrelationRule(
        ttp="T1547.001",
        name="Registry Run Keys / Startup Folder",
        required_weight=1.5,
        indicators={
            "RegSetValueEx": 0.4,
            "NtCreateKey": 0.2,
            "PersistenceRegistry": 0.8,
            "sigma:registry_run_key": 1.0,
            "graph:registry_modification": 0.5,
            "graph:suspicious_parent": 0.5,
        }
    ),
    CorrelationRule(
        ttp="T1021.002",
        name="SMB/Windows Admin Shares",
        required_weight=1.5,
        indicators={
            "SMB": 0.5,
            "InternetConnect": 0.2,
            "sigma:smb_lateral": 1.0,
            "CAR-2013-05-009": 1.5,
            "graph:made_network_connection": 0.5,
        }
    )
]

class CorrelationEngine:
    def __init__(self):
        self.fusion_rules = FUSION_RULES

    def correlate(
        self,
        car_hits: List[Dict[str, Any]],
        sigma_hits: List[Dict[str, Any]],
        behavior_objects: List[Dict[str, Any]],
        evidence_graph: Any = None, # Optional EvidenceGraph instance
        process_tree: Any = None    # Optional ProcessTree instance
    ) -> List[Dict[str, Any]]:
        """
        Implements evidence fusion by aggregating indicators, engine hits, 
        and graph context across processes, then applying weighted threshold rules.
        """
        # 1. Aggregate cross-source evidence by Process Context
        # Using a unified dictionary mapping PID -> set of all collected evidence
        process_evidence: Dict[str, Set[str]] = {}
        
        # Helper to ensure PID exists
        def _ensure_pid(pid: str):
            if pid not in process_evidence:
                process_evidence[pid] = set()

        # Parse Behavior Objects (API calls, raw events)
        for obj in behavior_objects:
            pid = str(obj.get("process", {}).get("pid", "unknown"))
            if pid == "unknown": continue
            _ensure_pid(pid)
            process_evidence[pid].add(obj.get("behavior", "Unknown"))

        # Parse CAR Hits
        for hit in car_hits:
            rule_id = hit.get("rule_id", "")
            for event in hit.get("matched_events", []):
                pid = str(event.get("process", {}).get("pid", "unknown"))
                if pid == "unknown": continue
                _ensure_pid(pid)
                process_evidence[pid].add(rule_id)

        # Parse Sigma Hits
        for hit in sigma_hits:
            rule_id = hit.get("rule_id", "")
            for event in hit.get("matched_events", []):
                pid = str(event.get("process", {}).get("pid", "unknown"))
                if pid == "unknown": continue
                _ensure_pid(pid)
                process_evidence[pid].add(rule_id)

        # 2. Enrich Evidence with Process Tree and Evidence Graph Context
        for pid in list(process_evidence.keys()):
            if process_tree:
                parent = process_tree.get_parent(pid)
                if parent:
                    p_image = str(parent.get("image", "")).lower()
                    if "powershell" in p_image or "cmd" in p_image or "wmic" in p_image:
                        process_evidence[pid].add("graph:suspicious_parent")
                    
            if evidence_graph:
                node_query = evidence_graph.query_node(f"process_{pid}")
                if node_query:
                    # Check edges for cross-source context
                    for edge in node_query.get("outgoing_connections", []):
                        relation = edge.get("relation")
                        if relation == "connected":
                            process_evidence[pid].add("graph:made_network_connection")
                        elif relation == "modified" and "registry_" in edge.get("target", ""):
                            process_evidence[pid].add("graph:registry_modification")

        # 3. Weighted Evidence Fusion Evaluation
        correlated_ttps = []
        for pid, evidence_set in process_evidence.items():
            for rule in self.fusion_rules:
                current_weight = 0.0
                matched_indicators = []
                
                # Check for evidence matches against the rule
                for ind, weight in rule.indicators.items():
                    if ind in evidence_set:
                        current_weight += weight
                        matched_indicators.append(ind)
                        
                # Validation: Reject single weak indicators
                # A single indicator is ONLY allowed if its weight strongly passes the threshold by itself
                # Otherwise, require at least 2 separate pieces of evidence (fusion)
                if current_weight >= rule.required_weight:
                    if len(matched_indicators) >= 2 or current_weight >= 2.0:
                        
                        # Calculate a normalized confidence score (max 1.0)
                        confidence = round(min(1.0, current_weight / (rule.required_weight * 1.25)), 2)
                        
                        correlated_ttps.append({
                            "ttp": rule.ttp,
                            "tactic_name": rule.name,
                            "process_id": pid,
                            "confidence": confidence,
                            "weight_achieved": round(current_weight, 2),
                            "required_weight": rule.required_weight,
                            "evidence_fusion": sorted(matched_indicators)
                        })

        # 4. Deduplication
        # If the same TTP is achieved across multiple processes, we can group them
        # to return a cleaner threat picture.
        deduped = {}
        for c in correlated_ttps:
            key = c["ttp"]
            if key not in deduped:
                deduped[key] = {
                    "ttp": c["ttp"],
                    "tactic_name": c["tactic_name"],
                    "confidence": c["confidence"],
                    "processes": [c["process_id"]],
                    "evidence_fusion": set(c["evidence_fusion"])
                }
            else:
                deduped[key]["processes"].append(c["process_id"])
                deduped[key]["evidence_fusion"].update(c["evidence_fusion"])
                # Elevate confidence if multiple processes trigger the same TTP
                deduped[key]["confidence"] = min(1.0, deduped[key]["confidence"] + 0.1)

        # Final cleanup for output
        final_results = []
        for v in deduped.values():
            v["evidence_fusion"] = sorted(list(v["evidence_fusion"]))
            v["processes"] = list(set(v["processes"]))
            v["confidence"] = round(v["confidence"], 2)
            final_results.append(v)
            
        final_results.sort(key=lambda x: x["confidence"], reverse=True)
        return final_results
