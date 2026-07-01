"""
pipeline.py
────────────
ATT&CK Detection Pipeline — Orchestrator

Runs all pipeline stages in order:

  Stage 1  log_normalizer.py       Sysmon CSV → normalised JSONL
  Stage 2  behavior_extractor.py   JSONL → behaviour indicators JSON
  Stage 3  detection_analytics.py  indicators → CAR/Sigma/Custom rule hits
  Stage 4  evidence_store.py       merge all stage outputs per sample
  Stage 5  attck_mapper.py         evidence → ATT&CK technique map + Navigator layer
  Stage 6  confidence_scorer.py    technique map → calibrated confidence scores
  Stage 7  attack_chain_builder.py confidence → kill-chain graph
  Stage 8  report_generator.py     everything → JSON / Markdown / HTML report

Usage
-----
    # Full run (all stages, all samples)
    python pipeline.py

    # Single sample, all stages
    python pipeline.py --sample MagicRAT

    # Start from a specific stage
    python pipeline.py --from-stage 3

    # Skip normalisation (logs already normalised)
    python pipeline.py --skip-stage 1

    # Report format
    python pipeline.py --report-format html

    # With TTP matcher scoring
    python pipeline.py --with-matcher
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path
from typing import Any

# ── Stage imports ─────────────────────────────────────────────────────────────
from log_normalizer      import normalise_all, normalise_csv
from behavior_extractor  import process_all as extract_all, extract_behaviors
from detection_analytics import process_all as analytics_all, run_analytics
from evidence_store      import process_all as store_all, process_sample as store_sample
from attck_mapper        import process_all as map_all
from confidence_scorer   import process_all as score_all
from attack_chain_builder import process_all as chain_all
from report_generator    import ReportGenerator
from process_tree        import ProcessTree
from evidence_graph      import EvidenceGraph
import process_tree_analyzer

import json

# ──────────────────────────────────────────────────────────────────────────────
# DEFAULT PATHS
# ──────────────────────────────────────────────────────────────────────────────

SYSMON_LOG_DIR  = Path(__file__).resolve().parent.parent / "sysmon_logs"
OUTPUT_DIR      = Path(__file__).resolve().parent.parent / "output"

NORMALISED_DIR  = OUTPUT_DIR / "normalised"
BEHAVIORS_DIR   = OUTPUT_DIR / "extracted_behaviors"
ANALYTICS_DIR   = OUTPUT_DIR / "analytics"
STORE_DIR       = OUTPUT_DIR / "evidence_store"
ATTCK_DIR       = OUTPUT_DIR / "attck_map"
SCORES_DIR      = OUTPUT_DIR / "confidence_scores"
CHAINS_DIR      = OUTPUT_DIR / "attack_chains"
REPORTS_DIR     = OUTPUT_DIR / "reports"

STAGE_NAMES = {
    1: "Log Normalizer",
    2: "Behavior Extractor",
    3: "Detection Analytics (CAR/Sigma/Custom)",
    4: "Evidence Store",
    5: "ATT&CK Mapper",
    6: "Confidence Scorer",
    7: "Attack Chain Builder",
    8: "Report Generator",
}


# ──────────────────────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────────────────────

def _banner(stage: int, name: str) -> None:
    log = logging.getLogger("pipeline")
    log.info("")
    log.info("━" * 60)
    log.info("  Stage %d — %s", stage, name)
    log.info("━" * 60)


def _elapsed(start: float) -> str:
    s = time.time() - start
    return f"{s:.1f}s" if s < 60 else f"{s/60:.1f}m"


# ──────────────────────────────────────────────────────────────────────────────
# FULL PIPELINE RUN
# ──────────────────────────────────────────────────────────────────────────────

def run_pipeline(
    sysmon_dir:    Path,
    report_format: str,
    with_matcher:  bool,
    from_stage:    int,
    skip_stages:   set[int],
    sample:        str | None,
    log:           logging.Logger,
) -> None:

    t0 = time.time()
    log.info("Starting ATT&CK Detection Pipeline")
    if sample:
        log.info("Single-sample mode: %s", sample)

    def _should_run(stage_no: int) -> bool:
        return stage_no >= from_stage and stage_no not in skip_stages

    # ── Stage 1: Log Normalizer ───────────────────────────────────────────────
    if _should_run(1):
        _banner(1, STAGE_NAMES[1])
        t = time.time()
        if sample:
            csv_path = sysmon_dir / f"{sample}.csv"
            if csv_path.exists():
                NORMALISED_DIR.mkdir(parents=True, exist_ok=True)
                normalise_csv(csv_path, NORMALISED_DIR)
            else:
                log.warning("No CSV for sample '%s' — skipping normalisation", sample)
        else:
            if sysmon_dir.exists():
                normalise_all(sysmon_dir, NORMALISED_DIR)
            else:
                log.warning("Sysmon log dir not found: %s — skipping", sysmon_dir)
        log.info("Stage 1 complete (%s)", _elapsed(t))

    # ── Stage 2: Behavior Extractor ────────────────────────────────────────────
    if _should_run(2):
        _banner(2, STAGE_NAMES[2])
        t = time.time()
        if sample:
            jsonl = NORMALISED_DIR / f"{sample}.jsonl"
            if jsonl.exists():
                BEHAVIORS_DIR.mkdir(parents=True, exist_ok=True)
                profile  = extract_behaviors(jsonl)
                out_path = BEHAVIORS_DIR / f"{sample}.json"
                with out_path.open("w", encoding="utf-8") as fh:
                    json.dump(profile, fh, indent=4)
            else:
                log.warning("No JSONL for sample '%s'", sample)
        else:
            extract_all(NORMALISED_DIR, BEHAVIORS_DIR)
        log.info("Stage 2 complete (%s)", _elapsed(t))

    # ── Stage 3: Detection Analytics ──────────────────────────────────────────
    if _should_run(3):
        _banner(3, STAGE_NAMES[3])
        t = time.time()
        if sample:
            beh_path = BEHAVIORS_DIR / f"{sample}.json"
            if beh_path.exists():
                ANALYTICS_DIR.mkdir(parents=True, exist_ok=True)
                with beh_path.open(encoding="utf-8") as fh:
                    profile = json.load(fh)
                result   = run_analytics(profile)
                out_path = ANALYTICS_DIR / f"{sample}.json"
                with out_path.open("w", encoding="utf-8") as fh:
                    json.dump(result, fh, indent=4)
                    
            else:
                log.warning("No behavior profile for sample '%s'", sample)
        else:
            analytics_all(BEHAVIORS_DIR, ANALYTICS_DIR)
            
        # Run Process Tree Analyzer and merge hits
        log.info("  Running Process Tree Analyzer...")
        PROCESS_TREE_DIR = OUTPUT_DIR / "process_tree"
        PROCESS_TREE_DIR.mkdir(parents=True, exist_ok=True)
        
        if sample:
            beh_path = BEHAVIORS_DIR / f"{sample}.json"
            if beh_path.exists():
                with beh_path.open(encoding="utf-8") as fh:
                    profile = json.load(fh)
                pt_hits = process_tree_analyzer.analyze_process_tree(profile)
                
                # Merge into analytics
                analytics_path = ANALYTICS_DIR / f"{sample}.json"
                if analytics_path.exists() and pt_hits:
                    with analytics_path.open(encoding="utf-8") as fh:
                        analytics_data = json.load(fh)
                    analytics_data["hits"].extend(pt_hits)
                    analytics_data["total_hits"] += len(pt_hits)
                    
                    # Update TTP summary
                    for h in pt_hits:
                        if h["ttp"] not in analytics_data["ttps_triggered"]:
                            analytics_data["ttps_triggered"].append(h["ttp"])
                    
                    with analytics_path.open("w", encoding="utf-8") as fh:
                        json.dump(analytics_data, fh, indent=4)
        else:
            for beh_path in BEHAVIORS_DIR.glob("*.json"):
                with beh_path.open(encoding="utf-8") as fh:
                    profile = json.load(fh)
                pt_hits = process_tree_analyzer.analyze_process_tree(profile)
                
                if pt_hits:
                    analytics_path = ANALYTICS_DIR / beh_path.name
                    if analytics_path.exists():
                        with analytics_path.open(encoding="utf-8") as fh:
                            analytics_data = json.load(fh)
                        analytics_data["hits"].extend(pt_hits)
                        analytics_data["total_hits"] += len(pt_hits)
                        
                        for h in pt_hits:
                            if h["ttp"] not in analytics_data["ttps_triggered"]:
                                analytics_data["ttps_triggered"].append(h["ttp"])
                                
                        with analytics_path.open("w", encoding="utf-8") as fh:
                            json.dump(analytics_data, fh, indent=4)
                            
        log.info("Stage 3 complete (%s)", _elapsed(t))

    # ── Stage 4: Evidence Store ────────────────────────────────────────────────
    if _should_run(4):
        _banner(4, STAGE_NAMES[4])
        t = time.time()
        if sample:
            store_sample(sample, BEHAVIORS_DIR, ANALYTICS_DIR, None,
                         STORE_DIR, with_matcher, log)
        else:
            store_all(BEHAVIORS_DIR, ANALYTICS_DIR, None,
                      STORE_DIR, with_matcher, log)
        log.info("Stage 4 complete (%s)", _elapsed(t))

    # ── Stage 5: ATT&CK Mapper ────────────────────────────────────────────────
    if _should_run(5):
        _banner(5, STAGE_NAMES[5])
        t = time.time()
        if sample:
            from attck_mapper import map_to_attck
            store_path = STORE_DIR / f"{sample}.json"
            if store_path.exists():
                ATTCK_DIR.mkdir(parents=True, exist_ok=True)
                with store_path.open(encoding="utf-8") as fh:
                    evidence = json.load(fh)
                attck_map = map_to_attck(evidence)
                map_p = ATTCK_DIR / f"{sample}.json"
                with map_p.open("w", encoding="utf-8") as fh:
                    json.dump({k: v for k, v in attck_map.items()
                               if k != "navigator_layer"}, fh, indent=4)
                nav_p = ATTCK_DIR / f"{sample}_navigator.json"
                with nav_p.open("w", encoding="utf-8") as fh:
                    json.dump(attck_map["navigator_layer"], fh, indent=2)
        else:
            map_all(STORE_DIR, ATTCK_DIR)
        log.info("Stage 5 complete (%s)", _elapsed(t))

    # ── Stage 6: Confidence Scorer ────────────────────────────────────────────
    if _should_run(6):
        _banner(6, STAGE_NAMES[6])
        t = time.time()
        from confidence_scorer import score_sample
        if sample:
            map_path   = ATTCK_DIR / f"{sample}.json"
            store_path = STORE_DIR / f"{sample}.json"
            if map_path.exists():
                SCORES_DIR.mkdir(parents=True, exist_ok=True)
                with map_path.open(encoding="utf-8") as fh:
                    attck_map = json.load(fh)
                evidence: dict[str, Any] = {}
                if store_path.exists():
                    with store_path.open(encoding="utf-8") as fh:
                        evidence = json.load(fh)
                result   = score_sample(attck_map, evidence)
                out_path = SCORES_DIR / f"{sample}.json"
                with out_path.open("w", encoding="utf-8") as fh:
                    json.dump(result, fh, indent=4)
        else:
            if ATTCK_DIR.exists():
                SCORES_DIR.mkdir(parents=True, exist_ok=True)

                for map_path in ATTCK_DIR.glob("*.json"):

                    # Skip Navigator layer
                    if map_path.stem.endswith("_navigator"):
                        continue

                    sample_name = map_path.stem
                    store_path = STORE_DIR / f"{sample_name}.json"

                    with map_path.open(encoding="utf-8") as fh:
                        attck_map = json.load(fh)

                    evidence = {}
                    if store_path.exists():
                        with store_path.open(encoding="utf-8") as fh:
                            evidence = json.load(fh)

                    result = score_sample(attck_map, evidence)

                    out_path = SCORES_DIR / f"{sample_name}.json"
                    with out_path.open("w", encoding="utf-8") as fh:
                        json.dump(result, fh, indent=4)
            else:
                log.warning(
                    "ATT&CK map directory not found: %s — skipping scoring",
                    ATTCK_DIR,
                )
        log.info("Stage 6 complete (%s)", _elapsed(t))

    # ── Stage 7: Attack Chain Builder ─────────────────────────────────────────
    if _should_run(7):
        _banner(7, STAGE_NAMES[7])
        t = time.time()
        if sample:
            from attack_chain_builder import build_chain

            def _load(d: Path) -> dict[str, Any]:
                p = d / f"{sample}.json"
                return json.loads(p.read_text()) if p.exists() else {}

            # ── Load behavior objects for timeline / graph / process-tree ────
            behavior_objects: list[dict[str, Any]] = []
            jsonl_path = NORMALISED_DIR / f"{sample}.jsonl"
            if jsonl_path.exists():
                try:
                    with jsonl_path.open(encoding="utf-8") as fh:
                        behavior_objects = [json.loads(line) for line in fh if line.strip()]
                    log.debug("Loaded %d behavior objects from %s", len(behavior_objects), jsonl_path)
                except Exception as exc:
                    log.warning("Could not load behavior JSONL: %s", exc)

            # ── Also try behavior profile list ────────────────────────────────
            beh_json = BEHAVIORS_DIR / f"{sample}.json"
            if not behavior_objects and beh_json.exists():
                try:
                    with beh_json.open(encoding="utf-8") as fh:
                        bdata = json.load(fh)
                    # behavior_profile has behavior_objects key in some extractors
                    behavior_objects = bdata.get("behavior_objects", [])
                except Exception:
                    pass

            chain = build_chain(
                _load(SCORES_DIR),
                _load(ATTCK_DIR),
                _load(STORE_DIR),
                behavior_objects=behavior_objects,
            )
            CHAINS_DIR.mkdir(parents=True, exist_ok=True)
            out_path = CHAINS_DIR / f"{sample}.json"
            with out_path.open("w", encoding="utf-8") as fh:
                json.dump(chain, fh, indent=4)
        else:
            chain_all(SCORES_DIR, ATTCK_DIR, STORE_DIR, CHAINS_DIR)
        log.info("Stage 7 complete (%s)", _elapsed(t))

    # ── Stage 8: Report Generator ─────────────────────────────────────────────
    if _should_run(8):
        _banner(8, STAGE_NAMES[8])
        t = time.time()

        def _load_json(d: Path, stem: str) -> dict:
            p = d / f"{stem}.json"
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

        samples_to_report = [sample] if sample else [
            p.stem for p in CHAINS_DIR.glob("*.json")
        ] if CHAINS_DIR.exists() else []

        for s in samples_to_report:
            try:
                chain  = _load_json(CHAINS_DIR, s)
                scores = _load_json(SCORES_DIR, s)
                attck  = _load_json(ATTCK_DIR,  s)

                # Build correlated_ttps list from scored techniques
                correlated_ttps = scores.get("scores", [])
                for ttp in correlated_ttps:
                    if "tactic_name" not in ttp:
                        ttp["tactic_name"] = ttp.get("tactic", "Unknown")
                    ttp.setdefault("evidence_fusion", ttp.get("matched_indicators", []))

                # Rule hits from ATT&CK map — deduplicated
                rule_hits = []
                seen_rule_ids: set[str] = set()
                for tech in attck.get("techniques", []):
                    engines = tech.get("source_engines", ["custom"])
                    for rid in tech.get("rule_ids", []):
                        if rid and rid not in seen_rule_ids:
                            seen_rule_ids.add(rid)
                            rule_hits.append({
                                "engine":    engines[0] if engines else "custom",
                                "rule_id":   rid,
                                "rule_name": tech.get("technique_name", rid),
                            })

                # Use rich IOC table from chain (populated by build_chain)
                iocs = chain.get("rich_iocs", [])
                if not iocs:
                    iocs = [{"type": "Indicator", "value": ioc}
                            for ioc in chain.get("ioc_pivots", [])]

                rg = ReportGenerator(output_dir=str(REPORTS_DIR))
                rg.generate(
                    sample_name          = s,
                    attack_chain         = chain,
                    correlated_ttps      = correlated_ttps,
                    rule_hits            = rule_hits,
                    process_tree_ascii   = chain.get("process_tree_ascii", "Not Available"),
                    evidence_graph_edges = chain.get("graph_summary", []),
                    iocs                 = iocs,
                )
            except Exception as exc:
                log.error("Report generation FAILED for %s: %s", s, exc)

        log.info("Stage 8 complete (%s)", _elapsed(t))

    # ── Done ──────────────────────────────────────────────────────────────────
    log.info("")
    log.info("━" * 60)
    log.info("  Pipeline complete in %s", _elapsed(t0))
    log.info("  Reports → %s", REPORTS_DIR)
    log.info("━" * 60)


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="ATT&CK Detection Pipeline Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--sysmon-dir",    type=Path, default=SYSMON_LOG_DIR,
                   help=f"Directory of Sysmon CSV files (default: {SYSMON_LOG_DIR})")
    p.add_argument("--sample",        type=str,  default=None,
                   help="Process only this sample name (stem without extension)")
    p.add_argument("--from-stage",    type=int,  default=1, choices=range(1, 9),
                   metavar="N",
                   help="Start from stage N (1-8, default: 1)")
    p.add_argument("--skip-stage",    type=int,  action="append", default=[],
                   dest="skip_stages", metavar="N",
                   help="Skip stage N (repeatable)")
    p.add_argument("--report-format", type=str,  default="all",
                   choices=["all", "json", "md", "html"],
                   help="Report format (default: all)")
    p.add_argument("--with-matcher",  action="store_true",
                   help="Run TTPConfidenceMatcher and merge scores into evidence store")
    p.add_argument("--log", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log),
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stdout,
    )
    log = logging.getLogger("pipeline")

    run_pipeline(
        sysmon_dir    = args.sysmon_dir,
        report_format = args.report_format,
        with_matcher  = args.with_matcher,
        from_stage    = args.from_stage,
        skip_stages   = set(args.skip_stages),
        sample        = args.sample,
        log           = log,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
