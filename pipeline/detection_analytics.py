"""
detection_analytics.py
───────────────────────
Pipeline Stage 3 — Detection Analytics Engine

Runs three rule engines against extracted behaviour profiles:
  1. MITRE CAR  (Cyber Analytics Repository)
  2. Sigma      (generic SIEM-agnostic rules)
  3. Custom     (project-specific heuristics)

Each engine emits zero or more «hits», each containing:
  {
    "rule_id":      str,           # CAR-2020-09-001 / sigma:xxx / custom:xxx
    "rule_name":    str,
    "engine":       "car" | "sigma" | "custom",
    "ttp":          str | None,    # ATT&CK technique
    "tactic":       str | None,    # ATT&CK tactic
    "confidence":   float,         # 0.0 – 1.0
    "matched_indicators": [str],
    "matched_fields": {field: value},
    "severity":     "low" | "medium" | "high" | "critical",
    "description":  str,
  }

All hits across all engines are merged into an evidence store entry
and written to  output/analytics/<sample>.json.

Usage
-----
    python detection_analytics.py
    python detection_analytics.py --input output/extracted_behaviors/sample.json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

# ──────────────────────────────────────────────────────────────────────────────
# MITRE CAR RULES
# Reference: https://car.mitre.org/analytics/
# Each rule maps directly to a published CAR analytic.
# ──────────────────────────────────────────────────────────────────────────────

CAR_RULES: list[dict[str, Any]] = [
    # CAR-2019-04-002: Generic Regsvr32
    {
        "rule_id":   "CAR-2019-04-002",
        "rule_name": "Generic Regsvr32",
        "ttp":       "T1218.010",
        "tactic":    "Defense Evasion",
        "severity":  "medium",
        "description": "Detects regsvr32 used to execute scripts or DLLs",
        "require_any": ["LdrLoadDll"],
        "require_indicators": ["LdrLoadDll"],
        "require_commands":   ["regsvr32"],
    },
    # CAR-2019-08-001: Credential Dumping via Windows Task Manager
    {
        "rule_id":   "CAR-2019-08-001",
        "rule_name": "Credential Dumping via Windows Task Manager",
        "ttp":       "T1003.001",
        "tactic":    "Credential Access",
        "severity":  "high",
        "description": "Detects access to LSASS via process access with sensitive rights",
        "require_all": ["OpenProcess", "ReadProcessMemory"],
    },
    # CAR-2020-09-001: Scheduled Task - File Access
    {
        "rule_id":   "CAR-2020-09-001",
        "rule_name": "Scheduled Task Creation",
        "ttp":       "T1053.005",
        "tactic":    "Persistence",
        "severity":  "medium",
        "description": "Detects creation of scheduled tasks via schtasks",
        "require_indicators": ["ScheduledTask"],
    },
    # CAR-2019-07-002: Network Share Connection Removal
    {
        "rule_id":   "CAR-2013-05-009",
        "rule_name": "Windows Administrative Shares",
        "ttp":       "T1021.002",
        "tactic":    "Lateral Movement",
        "severity":  "high",
        "description": "Detects use of Windows Admin Shares for lateral movement",
        "require_indicators": ["SMB"],
    },
    # CAR-2020-11-004: Remote Services via RPCClient
    {
        "rule_id":   "CAR-2020-11-004",
        "rule_name": "Remote Service via SCM",
        "ttp":       "T1543.003",
        "tactic":    "Persistence",
        "severity":  "high",
        "description": "Detects remote service creation",
        "require_all": ["CreateService", "StartService"],
    },
    # CAR-2019-04-004: Execution with AT
    {
        "rule_id":   "CAR-2021-02-001",
        "rule_name": "Webshell-Indicative Process Tree",
        "ttp":       "T1505.003",
        "tactic":    "Persistence",
        "severity":  "critical",
        "description": "Detects process chains indicative of webshells",
        "require_indicators": ["ShellExecution", "ScriptExecution"],
        "require_all":        ["ShellExecution", "ScriptExecution"],
    },
    # CAR-2013-10-002: DLL Injection via LoadLibrary
    {
        "rule_id":   "CAR-2013-10-002",
        "rule_name": "DLL Injection via LoadLibrary",
        "ttp":       "T1055.001",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "Detects DLL injection using WriteProcessMemory + CreateRemoteThread",
        "require_all": ["WriteProcessMemory", "CreateRemoteThread"],
    },
    # CAR-2019-01-001: Unusual Child Process for spoolsv.exe
    {
        "rule_id":   "CAR-2019-03-003",
        "rule_name": "Remote Registry",
        "ttp":       "T1112",
        "tactic":    "Defense Evasion",
        "severity":  "medium",
        "description": "Detects suspicious registry modification for persistence",
        "require_all": ["RegSetValueEx", "PersistenceRegistry"],
    },
    # CAR-2021-01-009: Detecting Shadow Copy Deletion
    {
        "rule_id":   "CAR-2021-01-009",
        "rule_name": "Detecting Shadow Copy Deletion or Resize",
        "ttp":       "T1490",
        "tactic":    "Impact",
        "severity":  "critical",
        "description": "Detects vssadmin or wmic used to delete shadow copies",
        "require_commands": ["vssadmin", "wmic shadowcopy"],
    },
    # CAR-2020-08-001: NTFS Alternate Data Stream Execution
    {
        "rule_id":   "CAR-2020-08-001",
        "rule_name": "NTFS ADS Execution - System Utilities",
        "ttp":       "T1564.004",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "Detects execution from NTFS alternate data streams",
        "require_indicators": ["NtCreateFile"],
    },
    # CAR-2019-11-001: DNS queries to DGA domains (high entropy)
    {
        "rule_id":   "CAR-2019-11-001",
        "rule_name": "DNS Tunneling / DGA Activity",
        "ttp":       "T1071.004",
        "tactic":    "Command and Control",
        "severity":  "high",
        "description": "Detects suspicious DNS queries indicative of C2 or DGA",
        "require_indicators": ["DnsQuery"],
        "network_behaviors":  ["DNS_HIGH_ENTROPY", "DNS_BURST", "DNS_TXT_QUERY"],
    },
    # CAR-2020-05-003: Rare LolBAS Execution
    {
        "rule_id":   "CAR-2020-05-003",
        "rule_name": "MiniDump of LSASS",
        "ttp":       "T1003.001",
        "tactic":    "Credential Access",
        "severity":  "critical",
        "description": "Detects LSASS memory dump via MiniDumpWriteDump",
        "require_indicators": ["MiniDumpWriteDump"],
    },
    # CAR-2021-05-012: Create Remote Thread into LSASS
    {
        "rule_id":   "CAR-2021-05-012",
        "rule_name": "Create Remote Thread into LSASS",
        "ttp":       "T1003.001",
        "tactic":    "Credential Access",
        "severity":  "critical",
        "description": "Detects CreateRemoteThread targeting LSASS",
        "require_all": ["CreateRemoteThread", "OpenProcess"],
    },
    # CAR-2020-11-003: DLL Side-Loading
    {
        "rule_id":   "CAR-2020-11-003",
        "rule_name": "DLL Side-Loading",
        "ttp":       "T1574.002",
        "tactic":    "Persistence",
        "severity":  "medium",
        "description": "Detects unsigned DLLs loaded by signed binaries",
        "require_indicators": ["LdrLoadDll"],
    },
    # CAR-2020-09-004: Credentials in Registry
    {
        "rule_id":   "CAR-2020-09-004",
        "rule_name": "Credentials in Registry",
        "ttp":       "T1552.002",
        "tactic":    "Credential Access",
        "severity":  "medium",
        "description": "Detects credential material stored in registry",
        "require_indicators": ["RegSetValueEx"],
        "require_commands":   ["reg add", "reg query"],
    },
    # CAR-2019-04-003: Squiblydoo
    {
        "rule_id":   "CAR-2019-04-003",
        "rule_name": "Squiblydoo – regsvr32 bypass",
        "ttp":       "T1218.010",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "regsvr32 /s /n /u /i: living-off-the-land bypass",
        "require_commands": ["regsvr32"],
    },
    # CAR network: SMB Auth / credential use
    {
        "rule_id":   "CAR-2016-03-001",
        "rule_name": "Remote Desktop Login",
        "ttp":       "T1021.001",
        "tactic":    "Lateral Movement",
        "severity":  "medium",
        "description": "Detects RDP connections (port 3389)",
        "require_indicators": ["RDP"],
    },
    # CAR-2021-05-008: Certutil Download
    {
        "rule_id":   "CAR-2021-05-008",
        "rule_name": "Certutil Download or Deobfuscation",
        "ttp":       "T1105",
        "tactic":    "Command and Control",
        "severity":  "high",
        "description": "Certutil used to download files or decode base64",
        "require_indicators": ["FileDownload"],
        "require_commands":   ["certutil"],
    },
]


# ──────────────────────────────────────────────────────────────────────────────
# SIGMA RULES  (simplified host-based subset)
# ──────────────────────────────────────────────────────────────────────────────

SIGMA_RULES: list[dict[str, Any]] = [
    {
        "rule_id":   "sigma:process_injection_suspend",
        "rule_name": "Suspicious Remote Thread Creation",
        "ttp":       "T1055",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "Remote thread created in another process",
        "require_all": ["OpenProcess", "CreateRemoteThread"],
    },
    {
        "rule_id":   "sigma:lsass_access",
        "rule_name": "LSASS Memory Access",
        "ttp":       "T1003.001",
        "tactic":    "Credential Access",
        "severity":  "critical",
        "description": "Process opened LSASS with sensitive access rights",
        "require_indicators": ["OpenProcess", "ReadProcessMemory"],
    },
    {
        "rule_id":   "sigma:powershell_encoded",
        "rule_name": "PowerShell Encoded Command Execution",
        "ttp":       "T1059.001",
        "tactic":    "Execution",
        "severity":  "high",
        "description": "PowerShell executed with encoded command line",
        "require_indicators": ["ObfuscatedExecution"],
    },
    {
        "rule_id":   "sigma:process_discovery",
        "rule_name": "Process Discovery via Tasklist",
        "ttp":       "T1057",
        "tactic":    "Discovery",
        "severity":  "low",
        "description": "Tasklist or WMIC used to enumerate running processes",
        "require_indicators": ["ProcessDiscovery"],
    },
    {
        "rule_id":   "sigma:system_discovery",
        "rule_name": "System Information Discovery",
        "ttp":       "T1082",
        "tactic":    "Discovery",
        "severity":  "low",
        "description": "Systeminfo, hostname, or whoami executed for recon",
        "require_indicators": ["SystemDiscovery"],
    },
    {
        "rule_id":   "sigma:account_discovery",
        "rule_name": "Account Discovery via Net Commands",
        "ttp":       "T1087",
        "tactic":    "Discovery",
        "severity":  "low",
        "description": "Net user/group commands enumerate accounts",
        "require_indicators": ["AccountDiscovery"],
    },
    {
        "rule_id":   "sigma:registry_run_key",
        "rule_name": "Registry Run Key Modification",
        "ttp":       "T1547.001",
        "tactic":    "Persistence",
        "severity":  "medium",
        "description": "Run/RunOnce key modified for persistence",
        "require_indicators": ["PersistenceRegistry"],
    },
    {
        "rule_id":   "sigma:dns_query_susp",
        "rule_name": "Suspicious DNS Query",
        "ttp":       "T1071.004",
        "tactic":    "Command and Control",
        "severity":  "medium",
        "description": "DnsQuery called by a suspicious process with network behavior",
        "require_indicators": ["DnsQuery"],
        "require_any_network": True,
        "network_behaviors": ["DNS_HIGH_ENTROPY", "DNS_BURST"],
    },
    {
        "rule_id":   "sigma:mshta_exec",
        "rule_name": "MSHTA Execution",
        "ttp":       "T1218.005",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "mshta.exe used for script execution",
        "require_indicators": ["ScriptExecution"],
        "require_commands":   ["mshta"],
    },
    {
        "rule_id":   "sigma:named_pipe",
        "rule_name": "Suspicious Named Pipe Created",
        "ttp":       "T1559.001",
        "tactic":    "Execution",
        "severity":  "medium",
        "description": "Unusual named pipe created for IPC",
        "require_indicators": ["CreateNamedPipe"],
    },
    {
        "rule_id":   "sigma:file_download_lolbas",
        "rule_name": "File Download via Living-Off-The-Land Binary",
        "ttp":       "T1105",
        "tactic":    "Command and Control",
        "severity":  "high",
        "description": "bitsadmin or certutil used for file download",
        "require_indicators": ["FileDownload"],
    },
    {
        "rule_id":   "sigma:smb_lateral",
        "rule_name": "SMB Connection to Admin Share",
        "ttp":       "T1021.002",
        "tactic":    "Lateral Movement",
        "severity":  "high",
        "description": "Connection to port 445 indicating SMB lateral movement",
        "require_indicators": ["SMB"],
    },
    {
        "rule_id":   "sigma:credential_dump_tool",
        "rule_name": "Known Credential Dump Tool Keywords",
        "ttp":       "T1003",
        "tactic":    "Credential Access",
        "severity":  "critical",
        "description": "Mimikatz or sekurlsa keywords in command line",
        "require_indicators": ["CredentialDump"],
    },
    {
        "rule_id":   "sigma:rundll32_execution",
        "rule_name": "Suspicious Rundll32 Execution",
        "ttp":       "T1218.011",
        "tactic":    "Defense Evasion",
        "severity":  "medium",
        "description": "rundll32 used to load potentially malicious DLL",
        "require_all": ["LdrLoadDll", "CreateProcessInternal"],
        "require_commands":   ["rundll32"],
    },
]


# ──────────────────────────────────────────────────────────────────────────────
# CUSTOM RULES
# ──────────────────────────────────────────────────────────────────────────────

CUSTOM_RULES: list[dict[str, Any]] = [
    {
        "rule_id":   "custom:process_injection_chain",
        "rule_name": "Classic Process Injection Chain",
        "ttp":       "T1055",
        "tactic":    "Defense Evasion",
        "severity":  "critical",
        "description": "Full injection chain: OpenProcess → WriteProcessMemory → CreateRemoteThread",
        "require_all": ["OpenProcess", "WriteProcessMemory", "CreateRemoteThread"],
    },
    {
        "rule_id":   "custom:credential_dumping_chain",
        "rule_name": "LSASS Dump Chain",
        "ttp":       "T1003.001",
        "tactic":    "Credential Access",
        "severity":  "critical",
        "description": "Process access to LSASS followed by memory read",
        "require_all": ["OpenProcess", "ReadProcessMemory"],
    },
    {
        "rule_id":   "custom:persistence_combo",
        "rule_name": "Persistence via Registry + Service",
        "ttp":       "T1547",
        "tactic":    "Persistence",
        "severity":  "high",
        "description": "Simultaneous registry and service persistence detected",
        "require_all": ["PersistenceRegistry", "CreateService"],
    },
    {
        "rule_id":   "custom:lateral_movement_smb",
        "rule_name": "Lateral Movement via SMB + Auth",
        "ttp":       "T1021.002",
        "tactic":    "Lateral Movement",
        "severity":  "high",
        "description": "SMB connection combined with remote process creation",
        "require_all": ["SMB", "CreateProcessInternal"],
    },
    {
        "rule_id":   "custom:discovery_recon_burst",
        "rule_name": "Rapid Multi-Stage Reconnaissance",
        "ttp":       "T1082",
        "tactic":    "Discovery",
        "severity":  "medium",
        "description": "Multiple discovery techniques fired in sequence",
        "require_all": ["SystemDiscovery", "ProcessDiscovery", "AccountDiscovery"],
    },
    {
        "rule_id":   "custom:obfuscated_download_exec",
        "rule_name": "Obfuscated Download and Execute",
        "ttp":       "T1059.001",
        "tactic":    "Execution",
        "severity":  "high",
        "description": "Encoded PowerShell followed by file download behaviour",
        "require_all": ["ObfuscatedExecution", "FileDownload"],
    },
    {
        "rule_id":   "custom:lolbas_evasion",
        "rule_name": "LOLBAS Execution Chain",
        "ttp":       "T1218",
        "tactic":    "Defense Evasion",
        "severity":  "medium",
        "description": "Multiple living-off-the-land binaries used in same session",
        "require_all": ["LdrLoadDll", "ScriptExecution"],
    },
    {
        "rule_id":   "custom:network_c2_beacon",
        "rule_name": "C2 Beacon Pattern (Network)",
        "ttp":       "T1071",
        "tactic":    "Command and Control",
        "severity":  "high",
        "description": "Network behaviors consistent with C2 beaconing",
        "network_behaviors": ["HTTP_POST_C2", "DNS_HIGH_ENTROPY"],
        "require_any_network": True,
    },
    {
        "rule_id":   "custom:full_kill_chain",
        "rule_name": "Multi-Stage Attack Kill Chain",
        "ttp":       "T1059",
        "tactic":    "Execution",
        "severity":  "critical",
        "description": "Indicators spanning multiple kill-chain stages detected",
        "require_all": ["CreateProcessInternal", "OpenProcess", "InternetConnect"],
    },
    {
        "rule_id":   "custom:powershell_execution",
        "rule_name": "PowerShell Execution",
        "ttp":       "T1059.001",
        "tactic":    "Execution",
        "severity":  "high",
        "description": "PowerShell executed",
        "require_commands": ["powershell", "pwsh"],
    },
    {
        "rule_id":   "custom:msbuild_execution",
        "rule_name": "MSBuild Execution",
        "ttp":       "T1127",
        "tactic":    "Defense Evasion",
        "severity":  "high",
        "description": "MSBuild executed for proxy execution",
        "require_commands": ["msbuild"],
    },
    {
        "rule_id":   "custom:wscript_execution",
        "rule_name": "WScript/CScript Execution",
        "ttp":       "T1059.005",
        "tactic":    "Execution",
        "severity":  "medium",
        "description": "WScript or CScript executed",
        "require_commands": ["wscript", "cscript"],
    },
    {
        "rule_id":   "custom:certutil_download",
        "rule_name": "Certutil Download",
        "ttp":       "T1105",
        "tactic":    "Command and Control",
        "severity":  "high",
        "description": "Certutil used to download files",
        "require_commands": ["certutil", "urlcache"],
        "require_indicators": ["FileDownload"],
    },
    {
        "rule_id":   "custom:scheduled_task",
        "rule_name": "Scheduled Task Execution",
        "ttp":       "T1053",
        "tactic":    "Execution",
        "severity":  "medium",
        "description": "Scheduled Task executed",
        "require_commands": ["schtasks", "create"],
        "require_indicators": ["ScheduledTask"],
    },
    {
        "rule_id":   "custom:service_creation",
        "rule_name": "Service Creation",
        "ttp":       "T1543.003",
        "tactic":    "Persistence",
        "severity":  "high",
        "description": "Windows Service Created",
        "require_commands": ["sc create", "sc config"],
        "require_indicators": ["PersistenceService"],
    },
]


# ──────────────────────────────────────────────────────────────────────────────
# RULE ENGINE
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_SCORE = {"low": 0.25, "medium": 0.50, "high": 0.75, "critical": 1.0}


def _eval_rule(
    rule: dict[str, Any],
    indicator_set: set[str],
    commands: list[str],
    network_behaviors: set[str],
    engine: str,
) -> dict[str, Any] | None:
    """Evaluate a single rule and return a hit dict or None."""

    matched_indicators: list[str] = []
    matched_fields: dict[str, str] = {}

    # require_all: every listed indicator must be present
    if "require_all" in rule:
        required = rule["require_all"]
        hits = [ind for ind in required if ind in indicator_set]
        if len(hits) < len(required):
            return None
        matched_indicators.extend(hits)

    # require_any: at least one must be present
    if "require_any" in rule:
        hits = [ind for ind in rule["require_any"] if ind in indicator_set]
        if not hits:
            return None
        matched_indicators.extend(hits)

    # require_indicators: an alias for require_any (backwards-compat)
    if "require_indicators" in rule:
        hits = [ind for ind in rule["require_indicators"] if ind in indicator_set]
        if not hits:
            return None
        matched_indicators.extend(hits)

    # require_commands: at least one command substring must match
    if "require_commands" in rule:
        cmd_lower = " ".join(commands).lower()
        hits = [kw for kw in rule["require_commands"] if kw.lower() in cmd_lower]
        if not hits:
            return None
        for kw in hits:
            matched_fields["command_keyword"] = kw

    # network_behaviors: at least one must be present in observed network events
    if "require_any_network" in rule:
        network_required = rule.get("network_behaviors", [])
        hits = [nb for nb in network_required if nb in network_behaviors]
        if not hits:
            return None
        matched_indicators.extend(hits)
    elif "network_behaviors" in rule:
        # optional network correlation — boosts confidence but doesn't gate
        nb_hits = [nb for nb in rule["network_behaviors"] if nb in network_behaviors]
        matched_indicators.extend(nb_hits)

    # If nothing matched at all, skip
    if not matched_indicators and not matched_fields:
        return None

    severity = rule.get("severity", "medium")
    base_conf = SEVERITY_SCORE.get(severity, 0.5)

    # Boost confidence when both host and network indicators match
    if "network_behaviors" in rule:
        nb_coverage = len([nb for nb in rule.get("network_behaviors", [])
                           if nb in network_behaviors]) / max(len(rule.get("network_behaviors", [])), 1)
        base_conf = min(1.0, base_conf + nb_coverage * 0.15)

    return {
        "rule_id":              rule["rule_id"],
        "rule_name":            rule["rule_name"],
        "engine":               engine,
        "ttp":                  rule.get("ttp"),
        "tactic":               rule.get("tactic"),
        "confidence":           round(base_conf, 3),
        "matched_indicators":   sorted(set(matched_indicators)),
        "matched_fields":       matched_fields,
        "severity":             severity,
        "description":          rule.get("description", ""),
    }


def run_analytics(
    behavior_profile: dict[str, Any],
    network_behaviors: set[str] | None = None,
    command_lines: list[str] | None = None,
) -> dict[str, Any]:
    """
    Run all three rule engines against a behaviour profile.

    Parameters
    ----------
    behavior_profile:  output of behavior_extractor.extract_behaviors()
    network_behaviors: set of network behavior tokens (optional, from PCAP)
    command_lines:     list of raw command line strings for command matching
    """
    indicator_set   = set(behavior_profile.get("behavior_counts", {}).keys())
    indicator_set  |= set(behavior_profile.get("behavior_sequence", []))
    network_set     = network_behaviors or set()
    commands        = command_lines or []

    hits: list[dict[str, Any]] = []

    for rule in CAR_RULES:
        hit = _eval_rule(rule, indicator_set, commands, network_set, "car")
        if hit:
            hits.append(hit)

    for rule in SIGMA_RULES:
        hit = _eval_rule(rule, indicator_set, commands, network_set, "sigma")
        if hit:
            hits.append(hit)

    for rule in CUSTOM_RULES:
        hit = _eval_rule(rule, indicator_set, commands, network_set, "custom")
        if hit:
            hits.append(hit)

    # Deduplicate by rule_id (a rule_id may appear in multiple engine passes)
    seen_ids: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for hit in sorted(hits, key=lambda h: h["confidence"], reverse=True):
        if hit["rule_id"] not in seen_ids:
            seen_ids.add(hit["rule_id"])
            deduped.append(hit)

    # Aggregate per-TTP stats
    ttp_summary: dict[str, dict[str, Any]] = {}
    for hit in deduped:
        ttp = hit["ttp"]
        if ttp not in ttp_summary:
            ttp_summary[ttp] = {
                "ttp":        ttp,
                "tactic":     hit["tactic"],
                "rule_count": 0,
                "max_confidence": 0.0,
                "max_severity":   hit["severity"],
                "rules":      [],
            }
        ts = ttp_summary[ttp]
        ts["rule_count"] += 1
        ts["max_confidence"] = max(ts["max_confidence"], hit["confidence"])
        ts["rules"].append(hit["rule_id"])
        if SEVERITY_SCORE.get(hit["severity"], 0) > SEVERITY_SCORE.get(ts["max_severity"], 0):
            ts["max_severity"] = hit["severity"]

    return {
        "sample_name":    behavior_profile.get("sample_name", "unknown"),
        "total_hits":     len(deduped),
        "hits":           deduped,
        "ttp_summary":    list(ttp_summary.values()),
        "ttps_triggered": sorted(ttp_summary.keys()),
        "engines": {
            "car":    sum(1 for h in deduped if h["engine"] == "car"),
            "sigma":  sum(1 for h in deduped if h["engine"] == "sigma"),
            "custom": sum(1 for h in deduped if h["engine"] == "custom"),
        },
    }


# ──────────────────────────────────────────────────────────────────────────────
# BATCH RUNNER
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_INPUT_DIR  = Path("output") / "extracted_behaviors"
DEFAULT_OUTPUT_DIR = Path("output") / "analytics"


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

            result   = run_analytics(profile)
            out_path = output_dir / json_path.name
            with out_path.open("w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=4)

            log.info("  %-25s | hits=%-3d car=%-2d sigma=%-2d custom=%-2d ttps=%s",
                     json_path.stem,
                     result["total_hits"],
                     result["engines"]["car"],
                     result["engines"]["sigma"],
                     result["engines"]["custom"],
                     ",".join(result["ttps_triggered"]) or "none")
            success += 1

        except Exception as exc:
            log.error("FAILED %s: %s", json_path.name, exc)
            failed += 1

    log.info("Analytics complete — success=%d  failed=%d", success, failed)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run CAR / Sigma / Custom detection rules on extracted behaviors",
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
        result   = run_analytics(profile)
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
