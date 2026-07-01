# ATT&CK Detection Pipeline

A modular, 8-stage threat detection pipeline that maps Sysmon logs (and optionally PCAP) to MITRE ATT&CK techniques using CAR analytics, Sigma rules, and custom heuristics.

```
Sysmon Logs
     ↓
Stage 1 — Log Normalizer          log_normalizer.py
     ↓  (output/normalised/*.jsonl)
Stage 2 — Behavior Extractor      behavior_extractor.py
     ↓  (output/extracted_behaviors/*.json)
Stage 3 — Detection Analytics     detection_analytics.py
     ├── MITRE CAR Rules  (20 analytics)
     ├── Sigma Rules      (14 rules)
     └── Custom Rules     (9 heuristics)
     ↓  (output/analytics/*.json)
Stage 4 — Evidence Store          evidence_store.py
     ↓  (output/evidence_store/*.json)
Stage 5 — ATT&CK Mapper           attck_mapper.py
     ↓  (output/attck_map/*.json + *_navigator.json)
Stage 6 — Confidence Scorer       confidence_scorer.py
     ↓  (output/confidence_scores/*.json)
Stage 7 — Attack Chain Builder    attack_chain_builder.py
     ↓  (output/attack_chains/*.json)
Stage 8 — Report Generator        report_generator.py
          (output/reports/*.json + *.md + *.html)
```

---

## Quick Start

```bash
# Full pipeline — all samples in sysmon_logs/
python pipeline.py

# Single sample
python pipeline.py --sample MagicRAT

# Start from Stage 3 (analytics already done)
python pipeline.py --from-stage 4

# Generate HTML reports only
python pipeline.py --report-format html

# Include TTP matcher scoring (requires ttp_matcher.json)
python pipeline.py --with-matcher
```

---

## File Index

| File | Stage | Description |
|------|-------|-------------|
| `pipeline.py` | Orchestrator | Runs all 8 stages end-to-end |
| `log_normalizer.py` | 1 | Sysmon CSV → canonical JSONL |
| `behavior_extractor.py` | 2 | JSONL → ATT&CK behaviour indicators |
| `detection_analytics.py` | 3 | CAR + Sigma + Custom rule engines |
| `evidence_store.py` | 4 | Merges all stage outputs per sample |
| `attck_mapper.py` | 5 | Evidence → ATT&CK map + Navigator layer |
| `confidence_scorer.py` | 6 | Calibrated TTP confidence scores |
| `attack_chain_builder.py` | 7 | Kill-chain graph with threat score |
| `report_generator.py` | 8 | JSON / Markdown / HTML reports |
| `build_ttp_matcher.py` | Pre-build | Builds `ttp_matcher.json` from CAPEv2 sigs |
| `ttp_confidence_matcher.py` | Scoring | Host-side TTP confidence matcher |
| `ttp_network_confidence_matcher.py` | Scoring | Network-side TTP confidence matcher |
| `pcap_behavior_extractor.py` | Network | PCAP → network behaviour profiles |

---

## Detection Rules

### MITRE CAR (Stage 3)
20 analytics mapped directly to published CAR IDs including:
- `CAR-2019-08-001` — Credential Dumping via LSASS
- `CAR-2013-10-002` — DLL Injection via LoadLibrary
- `CAR-2019-11-001` — DNS Tunnelling / DGA Activity
- `CAR-2021-05-012` — Create Remote Thread into LSASS
- `CAR-2021-01-009` — Shadow Copy Deletion
- `CAR-2021-05-008` — Certutil Download

### Sigma (Stage 3)
14 host-based Sigma rules covering:
- Process injection, LSASS access, encoded PowerShell
- Suspicious DNS, Named Pipes, LOLBAS execution

### Custom (Stage 3)
9 project-specific chain detections:
- Full injection chain (OpenProcess → Write → CreateRemoteThread)
- Multi-stage recon burst
- Obfuscated download + execute
- C2 beacon pattern (network-correlated)

---

## Output Schema

### Evidence Store (`output/evidence_store/<sample>.json`)
```json
{
  "sample_name":       "MagicRAT",
  "source_type":       "sysmon|pcap|hybrid",
  "analytics_hits":    [...],
  "ttps_observed":     ["T1055", "T1003", ...],
  "indicators":        {"WriteProcessMemory": 3, ...},
  "attack_stages":     {"CredentialAccess": [...], ...},
  "confidence_scores": {"T1055": 0.81, ...},
  "evidence_hash":     "sha256..."
}
```

### Attack Chain (`output/attack_chains/<sample>.json`)
```json
{
  "chain_summary":    "5-phase attack chain...",
  "kill_chain":       [{"phase": 3, "tactic": "Initial Access", ...}],
  "transitions":      [{"from_tactic": "...", "to_tactic": "...", ...}],
  "chain_confidence": 0.74,
  "threat_score":     82.5,
  "ioc_pivots":       ["WriteProcessMemory", "MiniDumpWriteDump"]
}
```

---

## ATT&CK Navigator
Each sample produces a ready-to-import Navigator layer at:
`output/attck_map/<sample>_navigator.json`

Import at https://mitre-attack.github.io/attack-navigator/
