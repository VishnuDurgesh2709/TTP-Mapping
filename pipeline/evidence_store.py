"""
evidence_store.py
─────────────────
Pipeline Stage 4 — Evidence Store

Merges outputs from all upstream stages into a single, queryable
evidence record per sample:

  {
    "sample_name":        str,
    "source_type":        "sysmon" | "pcap" | "hybrid",
    "created_at":         ISO timestamp,
    "behavior_profile":   {...},     # from behavior_extractor
    "network_profile":    {...},     # from pcap_behavior_extractor (optional)
    "analytics_hits":     [...],     # from detection_analytics
    "ttp_summary":        [...],
    "ttps_observed":      [str, ...],
    "indicators":         {str: int},  # unified indicator → count map
    "attack_stages":      {stage: [behaviors]},
    "confidence_scores":  {ttp: float},
    "evidence_hash":      str,       # SHA-256 of merged evidence
    "processing_notes":   [str],
  }

Optionally runs the TTPConfidenceMatcher and
TTPNetworkConfidenceMatcher to append confidence scores.

Usage
-----
    python evidence_store.py                         # build all samples
    python evidence_store.py --sample MagicRAT      # single sample
    python evidence_store.py --with-matcher          # include TTP scoring
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────────────
# PATHS
# ──────────────────────────────────────────────────────────────────────────────

BEHAVIORS_DIR  = Path("output") / "extracted_behaviors"
ANALYTICS_DIR  = Path("output") / "analytics"
NETWORK_DIR    = Path("output") / "network_behaviors"   # optional
STORE_DIR      = Path("output") / "evidence_store"
TTP_MATCHER    = Path("ttp_matcher.json")
PCAP_PROFILES  = Path("pcap_behavior_profiles.json")

BEHAVIOR_STAGES = {
    "DNS_QUERY":         ("Recon",),
    "DNS_BURST":         ("CommandAndControl",),
    "DNS_HIGH_ENTROPY":  ("CommandAndControl",),
    "DNS_TXT_QUERY":     ("CommandAndControl", "Exfiltration"),
    "HTTP_GET":          ("CommandAndControl",),
    "HTTP_GET_PAYLOAD":  ("InitialAccess",),
    "HTTP_POST_C2":      ("CommandAndControl",),
    "HTTP_POST_AUTH":    ("CredentialAccess",),
    "HTTP_POST_UPLOAD":  ("Exfiltration",),
    "HTTP_API":          ("CommandAndControl",),
    "TLS_HANDSHAKE":     ("CommandAndControl",),
    "SMB":               ("LateralMovement",),
    "SMB_ADMIN_SHARE":   ("LateralMovement",),
    "SMB_AUTH":          ("LateralMovement",),
    "SMB_ENUMERATION":   ("Recon", "LateralMovement"),
    "AUTH_ATTEMPT":      ("CredentialAccess", "LateralMovement"),
    "RDP":               ("InitialAccess", "LateralMovement"),
    "SSH":               ("InitialAccess", "LateralMovement"),
    "SMTP":              ("InitialAccess",),
    "FILE_DOWNLOAD":     ("InitialAccess",),
    "FTP":               ("Exfiltration",),
    # Host-based
    "OpenProcess":         ("PrivilegeEscalation", "CredentialAccess"),
    "ReadProcessMemory":   ("CredentialAccess",),
    "WriteProcessMemory":  ("DefenseEvasion", "PrivilegeEscalation"),
    "CreateRemoteThread":  ("DefenseEvasion",),
    "CreateProcessInternal": ("Execution",),
    "LdrLoadDll":          ("DefenseEvasion",),
    "RegSetValueEx":       ("Persistence",),
    "PersistenceRegistry": ("Persistence",),
    "PersistenceService":  ("Persistence",),
    "CreateService":       ("Persistence",),
    "DnsQuery":            ("CommandAndControl",),
    "InternetConnect":     ("CommandAndControl",),
    "SystemDiscovery":     ("Discovery",),
    "ProcessDiscovery":    ("Discovery",),
    "AccountDiscovery":    ("Discovery",),
    "DomainDiscovery":     ("Discovery",),
    "SMB":                 ("LateralMovement",),
    "ScheduledTask":       ("Persistence",),
    "ObfuscatedExecution": ("DefenseEvasion", "Execution"),
    "ShellExecution":      ("Execution",),
    "ScriptExecution":     ("Execution",),
    "FileDownload":        ("CommandAndControl", "InitialAccess"),
    "CredentialDump":      ("CredentialAccess",),
    "MiniDumpWriteDump":   ("CredentialAccess",),
    "RDP":                 ("LateralMovement",),
    "SSH":                 ("LateralMovement",),
    "NtCreateFile":        ("Execution", "DefenseEvasion"),
    "CreateNamedPipe":     ("Execution",),
    "ProcessInjection":    ("DefenseEvasion", "PrivilegeEscalation"),
    "NtCreateKey":         ("Persistence",),
}


def _stages_for_indicators(indicators: dict[str, int]) -> dict[str, list[str]]:
    from collections import defaultdict
    stages: dict[str, set[str]] = defaultdict(set)
    for ind in indicators:
        for stage in BEHAVIOR_STAGES.get(ind, ()):
            stages[stage].add(ind)
    return {stage: sorted(inds) for stage, inds in sorted(stages.items())}


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


# ──────────────────────────────────────────────────────────────────────────────
# EVIDENCE BUILDER
# ──────────────────────────────────────────────────────────────────────────────

def build_evidence_record(
    sample_name: str,
    behavior_profile: dict[str, Any] | None,
    analytics_result: dict[str, Any] | None,
    network_profile: dict[str, Any] | None = None,
    confidence_scores: dict[str, float] | None = None,
) -> dict[str, Any]:
    """
    Merge all pipeline stage outputs into one evidence record.
    """
    notes: list[str] = []

    # ── Determine source type ─────────────────────────────────────────────────
    has_host    = behavior_profile is not None
    has_network = network_profile is not None
    if has_host and has_network:
        source_type = "hybrid"
    elif has_network:
        source_type = "pcap"
    else:
        source_type = "sysmon"

    if not has_host:
        notes.append("No host behaviour profile available")
    if not has_network:
        notes.append("No network behaviour profile available")

    # ── Unify indicator counts ────────────────────────────────────────────────
    unified_indicators: dict[str, int] = {}

    if has_host:
        for ind, cnt in behavior_profile.get("behavior_counts", {}).items():
            unified_indicators[ind] = unified_indicators.get(ind, 0) + cnt

    if has_network:
        for ind, cnt in (network_profile.get("behavior_counts") or
                         network_profile.get("raw_event_counts") or {}).items():
            unified_indicators[ind] = unified_indicators.get(ind, 0) + int(cnt)

    # ── ATT&CK stage map ─────────────────────────────────────────────────────
    attack_stages = _stages_for_indicators(unified_indicators)

    # ── Analytics hits ────────────────────────────────────────────────────────
    hits       = (analytics_result or {}).get("hits", [])
    ttp_summary = (analytics_result or {}).get("ttp_summary", [])
    ttps_observed = sorted({
        h["ttp"] for h in hits if h.get("ttp")
    })

    # ── Confidence scores from TTP matchers ──────────────────────────────────
    conf_scores = confidence_scores or {}
    if not conf_scores and analytics_result:
        for ts in ttp_summary:
            conf_scores[ts["ttp"]] = round(ts["max_confidence"], 3)

    # ── Assemble record ───────────────────────────────────────────────────────
    record: dict[str, Any] = {
        "sample_name":      sample_name,
        "source_type":      source_type,
        "created_at":       datetime.now(timezone.utc).isoformat(),
        "behavior_profile": behavior_profile,
        "network_profile":  network_profile,
        "analytics_hits":   hits,
        "ttp_summary":      ttp_summary,
        "ttps_observed":    ttps_observed,
        "indicators":       unified_indicators,
        "attack_stages":    attack_stages,
        "confidence_scores": conf_scores,
        "processing_notes": notes,
    }

    # Stable content hash for deduplication / integrity checking
    record["evidence_hash"] = _sha256(json.dumps(
        {k: v for k, v in record.items() if k != "evidence_hash"},
        sort_keys=True, default=str,
    ))

    return record


# ──────────────────────────────────────────────────────────────────────────────
# OPTIONAL: run TTP matchers and merge confidence scores
# ──────────────────────────────────────────────────────────────────────────────

def _run_host_matcher(
    behavior_profile: dict[str, Any],
    matcher_path: Path,
    log: logging.Logger,
) -> dict[str, float]:
    try:
        # Lazy import so the store is usable without the matcher
        sys.path.insert(0, str(Path(__file__).parent))
        from ttp_confidence_matcher import TTPConfidenceMatcher
        matcher = TTPConfidenceMatcher(str(matcher_path))
        api_calls = list(behavior_profile.get("behavior_counts", {}).keys())
        results   = matcher.calculate_confidence(api_calls)
        return {r["ttp"]: r["confidence"] for r in results}
    except Exception as exc:
        log.warning("Host matcher failed: %s", exc)
        return {}


def _run_network_matcher(
    network_profile: dict[str, Any],
    profiles_path: Path,
    log: logging.Logger,
) -> dict[str, float]:
    try:
        from ttp_network_confidence_matcher import TTPNetworkConfidenceMatcher
        matcher = TTPNetworkConfidenceMatcher(str(profiles_path))
        results = matcher.calculate_confidence(network_profile, top_k=10)
        return {r["ttp"]: r["confidence"] for r in results}
    except Exception as exc:
        log.warning("Network matcher failed: %s", exc)
        return {}


# ──────────────────────────────────────────────────────────────────────────────
# BATCH RUNNER
# ──────────────────────────────────────────────────────────────────────────────

def discover_samples(
    behaviors_dir: Path,
    analytics_dir: Path,
    network_dir: Path | None,
) -> list[str]:
    stems: set[str] = set()
    if behaviors_dir.exists():
        stems.update(p.stem for p in behaviors_dir.glob("*.json"))
    if analytics_dir.exists():
        stems.update(p.stem for p in analytics_dir.glob("*.json"))
    return sorted(stems)


def process_sample(
    sample_name: str,
    behaviors_dir: Path,
    analytics_dir: Path,
    network_dir: Path | None,
    store_dir: Path,
    with_matcher: bool,
    log: logging.Logger,
) -> dict[str, Any]:

    def _load(path: Path) -> dict[str, Any] | None:
        if path.exists():
            try:
                with path.open(encoding="utf-8") as fh:
                    return json.load(fh)
            except Exception as exc:
                log.warning("Could not load %s: %s", path, exc)
        return None

    behavior_profile = _load(behaviors_dir  / f"{sample_name}.json")
    analytics_result = _load(analytics_dir  / f"{sample_name}.json")
    network_profile  = None
    if network_dir:
        network_profile = _load(network_dir / f"{sample_name}.json")

    # Also check pcap_behavior_profiles.json for a matching key
    if network_profile is None and PCAP_PROFILES.exists():
        try:
            with PCAP_PROFILES.open(encoding="utf-8") as fh:
                pcap_data = json.load(fh)
            if sample_name in pcap_data:
                network_profile = pcap_data[sample_name]
        except Exception:
            pass

    confidence_scores: dict[str, float] = {}
    if with_matcher:
        if behavior_profile and TTP_MATCHER.exists():
            host_scores = _run_host_matcher(behavior_profile, TTP_MATCHER, log)
            confidence_scores.update(host_scores)
        if network_profile and PCAP_PROFILES.exists():
            net_scores = _run_network_matcher(network_profile, PCAP_PROFILES, log)
            for ttp, score in net_scores.items():
                confidence_scores[ttp] = max(confidence_scores.get(ttp, 0.0), score)

    record = build_evidence_record(
        sample_name=sample_name,
        behavior_profile=behavior_profile,
        analytics_result=analytics_result,
        network_profile=network_profile,
        confidence_scores=confidence_scores,
    )

    store_dir.mkdir(parents=True, exist_ok=True)
    out_path = store_dir / f"{sample_name}.json"
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=4)

    log.info(
        "  %-25s | source=%-7s hits=%-3d ttps=%s",
        sample_name,
        record["source_type"],
        len(record["analytics_hits"]),
        ",".join(record["ttps_observed"]) or "none",
    )
    return record


def process_all(
    behaviors_dir: Path,
    analytics_dir: Path,
    network_dir: Path | None,
    store_dir: Path,
    with_matcher: bool,
    log: logging.Logger,
) -> None:
    samples = discover_samples(behaviors_dir, analytics_dir, network_dir)
    if not samples:
        log.warning("No samples found")
        return

    log.info("Building evidence store for %d sample(s)", len(samples))
    for sample_name in samples:
        try:
            process_sample(sample_name, behaviors_dir, analytics_dir,
                           network_dir, store_dir, with_matcher, log)
        except Exception as exc:
            log.error("FAILED %s: %s", sample_name, exc)

    # Write index
    index_path = store_dir / "_index.json"
    with index_path.open("w", encoding="utf-8") as fh:
        json.dump({
            "samples":    samples,
            "count":      len(samples),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }, fh, indent=2)
    log.info("Evidence store index → %s", index_path)


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Merge pipeline stage outputs into the Evidence Store",
    )
    p.add_argument("--behaviors",  type=Path, default=BEHAVIORS_DIR)
    p.add_argument("--analytics",  type=Path, default=ANALYTICS_DIR)
    p.add_argument("--network",    type=Path, default=None,
                   help="Optional directory of network behavior JSON files")
    p.add_argument("--output",     type=Path, default=STORE_DIR)
    p.add_argument("--sample",     type=str,  default=None,
                   help="Process only this sample name")
    p.add_argument("--with-matcher", action="store_true",
                   help="Run TTPConfidenceMatcher and merge scores")
    p.add_argument("--log", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(level=getattr(logging, args.log),
                        format="%(asctime)s  %(levelname)-8s  %(message)s",
                        datefmt="%H:%M:%S", stream=sys.stdout)
    log = logging.getLogger(__name__)

    if args.sample:
        args.output.mkdir(parents=True, exist_ok=True)
        process_sample(
            args.sample, args.behaviors, args.analytics,
            args.network, args.output, args.with_matcher, log,
        )
    else:
        process_all(
            args.behaviors, args.analytics, args.network,
            args.output, args.with_matcher, log,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
