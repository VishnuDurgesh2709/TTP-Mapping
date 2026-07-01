import json
import datetime
import logging
from pathlib import Path
from typing import Any, Dict, List

log = logging.getLogger(__name__)

# ATT&CK tactic ordering
_TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]

_TIER_ICONS = {
    "confirmed": "🔴 confirmed",
    "probable":  "🟠 probable",
    "possible":  "🟡 possible",
    "weak":      "⚪ weak",
}

_SEVERITY_ICONS = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
}

class ReportGenerator:
    def __init__(self, output_dir: str = "output/reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ──────────────────────────────────────────────────────────────────────────
    # MARKDOWN GENERATION
    # ──────────────────────────────────────────────────────────────────────────

    def _generate_markdown(self, data: Dict[str, Any]) -> str:
        sample_name   = data.get("sample_name", "Unknown")
        threat_score  = data.get("threat_score", 0.0)
        chain_conf    = data.get("chain_confidence", 0.0)
        verdict       = data.get("verdict", {})
        phases        = data.get("kill_chain") or data.get("phases", [])
        transitions   = data.get("transitions", [])
        timeline      = data.get("timeline", [])
        ttps          = data.get("all_scores", data.get("correlated_ttps", []))
        rule_hits     = data.get("rule_hits", [])
        iocs          = data.get("rich_iocs", data.get("iocs", []))
        tactic_cov    = data.get("tactic_coverage", [])
        graph_edges   = data.get("graph_summary", [])
        proc_tree_txt = data.get("process_tree_ascii", "No Process Tree Available")

        # Risk badge
        risk_icon = verdict.get("icon", "⚪")
        risk_cat  = verdict.get("risk_category", "Unknown")

        md = []

        # ── Header ────────────────────────────────────────────────────────────
        md += [
            f"# Threat Investigation Report: `{sample_name}`",
            "",
            f"| Field | Value |",
            f"|---|---|",
            f"| **Generated** | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} |",
            f"| **Threat Score** | **{threat_score} / 100** |",
            f"| **Chain Confidence** | {chain_conf} |",
            f"| **Risk Category** | {risk_icon} **{risk_cat}** |",
            f"| **Verdict** | {verdict.get('label', 'Unknown')} |",
            f"| **Tactics Detected** | {len(set(tactic_cov))} |",
            f"| **Kill Chain Phases** | {len(phases)} |",
            "",
            "---",
        ]

        # ── 1. Executive Summary ───────────────────────────────────────────────
        md += [
            "## 1. Executive Summary",
            "",
            data.get("chain_summary", "No summary available."),
            "",
        ]

        # ── 2. Investigation Verdict ──────────────────────────────────────────
        md += [
            "## 2. Investigation Verdict",
            "",
            f"| Property | Value |",
            f"|---|---|",
            f"| **Verdict** | {verdict.get('icon','')} {verdict.get('label','Unknown')} |",
            f"| **Risk Category** | {verdict.get('risk_category','Unknown')} |",
            f"| **Threat Score** | **{threat_score} / 100** |",
            f"| **Confirmed TTPs** | {verdict.get('confirmed_ttp_count', 0)} |",
            f"| **Tactic Coverage** | {verdict.get('tactic_count', 0)} phase(s) |",
            f"| **Chain Confidence** | {chain_conf:.3f} |",
            "",
        ]

        # ── 3. Kill Chain Visualization ────────────────────────────────────────
        md += ["## 3. Kill Chain Visualization", ""]
        if phases:
            md += ["```text"]
            for i, ph in enumerate(phases):
                tactic = ph.get("tactic", ph.get("tactics", ["Unknown"])[0])
                ttps_str = ", ".join(ph.get("ttps", []))
                conf = ph.get("max_confidence", 0.0)
                md.append(f"  [{i+1}] {tactic:<25} (conf={conf:.2f})  →  {ttps_str}")
                if i < len(phases) - 1:
                    reason = ""
                    if i < len(transitions):
                        reason = transitions[i].get("transition_reason", "")[:80]
                    md.append(f"       ↓  {reason}")
            md += ["```", ""]
        else:
            md += ["> No kill chain phases detected.", ""]

        # ── 4. Process Tree ────────────────────────────────────────────────────
        md += [
            "## 4. Process Tree Execution",
            "",
        ]
        if proc_tree_txt and proc_tree_txt != "Not Available" and "not available" not in proc_tree_txt.lower()[:30]:
            md += [
                "```text",
                proc_tree_txt,
                "```",
                "",
            ]
        else:
            md += ["> Process tree could not be reconstructed — no process creation events (EventID 1) found in logs.", ""]

        # ── 5. Attack Timeline ─────────────────────────────────────────────────
        md += ["## 5. Attack Timeline", ""]
        if timeline:
            md += [
                "| Timestamp | Behavior | Process | Detail |",
                "|---|---|---|---|",
            ]
            for ev in timeline:
                ts     = ev.get("timestamp", "")[:19]
                beh    = ev.get("behavior", "")
                img    = (ev.get("image") or "").split("\\")[-1]
                detail = (ev.get("detail") or "")[:60]
                md.append(f"| `{ts}` | **{beh}** | `{img}` | `{detail}` |")
            md.append("")
        else:
            md += ["> Timeline not available — behavior objects required.", ""]

        # ── 6. Evidence Graph Summary ──────────────────────────────────────────
        md += ["## 6. Evidence Graph Summary", ""]
        if graph_edges:
            md += ["| Source Node | Relation | Target Node |", "|---|---|---|"]
            for e in graph_edges:
                src = str(e.get('source', '')).replace('|', '\\|')
                rel = str(e.get('relation', '→'))
                tgt = str(e.get('target', '')).replace('|', '\\|')
                md.append(f"| `{src}` | **{rel}** | `{tgt}` |")
            md.append("")
            md.append(f"> Total graph edges: {len(graph_edges)}")
            md.append("")
        else:
            md += ["> Evidence graph is empty — behavior objects were not available at chain-build time.", ""]

        # ── 7. Kill Chain Phases — Detailed ───────────────────────────────────
        md += ["## 7. Kill Chain Phases — Detailed", ""]
        for i, ph in enumerate(phases):
            tactic = ph.get("tactic", ph.get("tactics", ["Unknown"])[0])
            md += [f"### Phase {i+1}: {tactic}", ""]
            md += [
                "| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |",
                "|---|---|---|---|---|---|---|",
            ]
            for tech in ph.get("techniques", []):
                ttp   = tech.get("ttp", "")
                name  = tech.get("technique_name", ttp)
                conf  = tech.get("confidence", 0.0)
                tier  = _TIER_ICONS.get(tech.get("tier", "weak"), "⚪ weak")
                sev   = _SEVERITY_ICONS.get(tech.get("severity", "medium"), "🟡") + " " + tech.get("severity", "medium")
                rules = ", ".join(tech.get("rules_fired", []))
                inds  = ", ".join(tech.get("indicators", []))
                md.append(f"| **{ttp}** | {name} | {conf:.3f} | {tier} | {sev} | `{rules}` | `{inds}` |")

            if i < len(transitions):
                reason = transitions[i].get("transition_reason", "")
                md += ["", f"> **→ Transition:** {reason}", ""]
            else:
                md.append("")

        # ── 8. Evidence Correlation & Confidence Explanation ───────────────────
        md += ["## 8. Evidence Correlation & Confidence Explanation", ""]
        for ttp in ttps:
            tier  = _TIER_ICONS.get(ttp.get("confidence_tier", ttp.get("tier", "weak")), "⚪ weak")
            conf  = ttp.get("confidence", ttp.get("final_confidence", 0.0))
            tac   = ttp.get("tactic", "Unknown")
            name  = ttp.get("technique_name", ttp.get("ttp", ""))
            md += [
                f"### {ttp.get('ttp')} — {name} ({tac})",
                f"**Confidence:** `{conf:.3f}` | **Tier:** {tier}",
                "",
                "**Evidence Fusion:** " + (
                    ", ".join(f"`{e}`" for e in ttp.get("matched_indicators", []))
                    or "_No specific indicators_"
                ),
                "",
                "**Confidence Breakdown:**",
            ]
            for expl in ttp.get("confidence_explanation", []):
                md.append(f"- {expl}")
            md.append("")

        # ── 9. Rule Trace ──────────────────────────────────────────────────────
        md += ["## 9. Rule Trace", ""]
        if rule_hits:
            md += ["| Engine | Rule ID | Technique |", "|---|---|---|"]
            seen = set()
            for h in rule_hits:
                rid = h.get("rule_id", "")
                if rid not in seen:
                    md.append(f"| `{str(h.get('engine','')).upper()}` | `{rid}` | {h.get('rule_name', '')} |")
                    seen.add(rid)
            md.append("")
        else:
            md += ["> Rule trace unavailable.", ""]

        # ── 10. ATT&CK Tactics Summary ─────────────────────────────────────────
        md += ["## 10. ATT&CK Tactics Summary", ""]
        tactic_set = sorted(set(tactic_cov), key=lambda t: _TACTIC_ORDER.index(t) if t in _TACTIC_ORDER else 99)
        if tactic_set:
            md += ["| # | Tactic | Kill-Chain Phase |", "|---|---|---|"]
            for t in tactic_set:
                phase_num = _TACTIC_ORDER.index(t) + 1 if t in _TACTIC_ORDER else "?"
                md.append(f"| {phase_num} | **{t}** | Phase {phase_num} |")
            md.append("")
        else:
            md += ["> No tactic coverage available.", ""]

        # ── 11. IOC Table ─────────────────────────────────────────────────────
        md += ["## 11. Indicators of Compromise (IOC Table)", ""]
        if iocs:
            md += ["| Type | Value |", "|---|---|"]
            for ioc in iocs:
                md.append(f"| **{ioc.get('type')}** | `{ioc.get('value')}` |")
            md.append("")
        else:
            md += ["> No IOCs extracted.", ""]

        # ── Appendix ──────────────────────────────────────────────────────────
        md += [
            "---",
            "## Appendix",
            "",
            f"- **Sample:** `{sample_name}`",
            f"- **Threat Score:** {threat_score} / 100",
            f"- **Verdict:** {verdict.get('icon','')} {verdict.get('label','')}",
            "",
        ]

        return "\n".join(md)

    # ──────────────────────────────────────────────────────────────────────────
    # HTML GENERATION
    # ──────────────────────────────────────────────────────────────────────────

    def _generate_html(self, md_content: str, title: str, threat_score: float = 0) -> str:
        # Threat score color
        if threat_score >= 70:
            score_color = "#e53e3e"
        elif threat_score >= 50:
            score_color = "#dd6b20"
        elif threat_score >= 30:
            score_color = "#d69e2e"
        else:
            score_color = "#38a169"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
        .sidebar {{ position: fixed; top: 0; left: 0; width: 220px; height: 100vh; background: #161b22; border-right: 1px solid #30363d; padding: 24px 16px; overflow-y: auto; z-index: 100; }}
        .sidebar h3 {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #8b949e; margin-bottom: 12px; }}
        .sidebar a {{ display: block; padding: 6px 10px; color: #8b949e; text-decoration: none; font-size: 13px; border-radius: 6px; margin-bottom: 2px; transition: background 0.2s; }}
        .sidebar a:hover {{ background: #21262d; color: #c9d1d9; }}
        .main {{ margin-left: 220px; padding: 40px 48px; max-width: 1100px; }}
        h1 {{ font-size: 28px; font-weight: 700; color: #f0f6fc; margin-bottom: 16px; border-bottom: 2px solid #30363d; padding-bottom: 12px; }}
        h2 {{ font-size: 20px; font-weight: 600; color: #e6edf3; margin: 40px 0 16px; border-left: 4px solid #388bfd; padding-left: 12px; }}
        h3 {{ font-size: 16px; font-weight: 600; color: #cdd9e5; margin: 24px 0 10px; }}
        .score-badge {{ display: inline-block; background: {score_color}; color: white; font-size: 24px; font-weight: 700; padding: 8px 24px; border-radius: 8px; margin-bottom: 20px; }}
        table {{ width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 14px; }}
        th, td {{ padding: 10px 14px; border: 1px solid #30363d; text-align: left; }}
        th {{ background: #21262d; color: #8b949e; font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }}
        tr:nth-child(even) {{ background: #161b22; }}
        tr:hover {{ background: #21262d; }}
        code {{ background: #21262d; color: #79c0ff; padding: 2px 6px; border-radius: 4px; font-family: 'Cascadia Code', 'Consolas', monospace; font-size: 0.88em; }}
        pre {{ background: #161b22; border: 1px solid #30363d; color: #e6edf3; padding: 20px; border-radius: 8px; overflow-x: auto; font-family: 'Cascadia Code', 'Consolas', monospace; font-size: 13px; line-height: 1.5; margin: 16px 0; }}
        blockquote {{ border-left: 4px solid #388bfd; background: #161b22; padding: 12px 20px; border-radius: 0 6px 6px 0; margin: 16px 0; color: #79c0ff; font-style: italic; }}
        li {{ margin: 4px 0 4px 20px; }}
        ul {{ margin: 8px 0; }}
        p {{ margin: 8px 0; }}
        hr {{ border: 0; border-top: 1px solid #30363d; margin: 32px 0; }}
        strong {{ color: #e6edf3; }}
        .tier-confirmed {{ color: #f85149; font-weight: 700; }}
        .tier-probable  {{ color: #d29922; font-weight: 700; }}
        .tier-possible  {{ color: #3fb950; }}
        .tier-weak      {{ color: #8b949e; }}
    </style>
</head>
<body>
<nav class="sidebar">
    <h3>Sections</h3>
    <a href="#summary">1. Executive Summary</a>
    <a href="#verdict">2. Verdict</a>
    <a href="#killchain-viz">3. Kill Chain</a>
    <a href="#process-tree">4. Process Tree</a>
    <a href="#timeline">5. Timeline</a>
    <a href="#graph">6. Evidence Graph</a>
    <a href="#phases">7. Phases</a>
    <a href="#correlation">8. Correlation</a>
    <a href="#rules">9. Rule Trace</a>
    <a href="#tactics">10. Tactics</a>
    <a href="#iocs">11. IOCs</a>
</nav>
<div class="main">
"""
        in_table = False
        in_pre   = False
        lines    = md_content.split("\n")

        def _fmt(text: str) -> str:
            """Apply inline markdown formatting."""
            import re
            text = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', text)
            text = re.sub(r'`([^`]+)`', r'<code>\1</code>', text)
            return text

        SECTION_ANCHORS = {
            "1. Executive Summary":    "summary",
            "2. Investigation Verdict": "verdict",
            "3. Kill Chain":           "killchain-viz",
            "4. Process Tree":         "process-tree",
            "5. Attack Timeline":      "timeline",
            "6. Evidence Graph":       "graph",
            "7. Kill Chain Phases":    "phases",
            "8. Evidence Correlation": "correlation",
            "9. Rule Trace":           "rules",
            "10. ATT&CK Tactics":      "tactics",
            "11. Indicators":          "iocs",
        }

        for line in lines:
            if line.startswith("```"):
                if not in_pre:
                    html += "<pre>\n"
                    in_pre = True
                else:
                    html += "</pre>\n"
                    in_pre = False
                continue
            if in_pre:
                html += line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + "\n"
                continue

            if line.startswith("# "):
                html += f"<h1>{_fmt(line[2:])}</h1>\n"
                continue
            if line.startswith("## "):
                text  = line[3:]
                anchor = next((v for k, v in SECTION_ANCHORS.items() if k in text), "")
                anchor_attr = f' id="{anchor}"' if anchor else ""
                html += f'<h2{anchor_attr}>{_fmt(text)}</h2>\n'
                continue
            if line.startswith("### "):
                html += f"<h3>{_fmt(line[4:])}</h3>\n"
                continue

            if line.startswith("> "):
                content = _fmt(line[2:])
                html += f"<blockquote>{content}</blockquote>\n"
                continue

            if line.startswith("- "):
                html += f"<li>{_fmt(line[2:])}</li>\n"
                continue

            if line.startswith("|") and "---" not in line:
                if not in_table:
                    html += "<table>\n"
                    in_table = True
                cells = [c.strip() for c in line.split("|") if c.strip()]
                is_header = any(
                    h in line for h in ["Field", "TTP", "Engine", "Source", "Timestamp", "Type", "#"]
                )
                tag = "th" if is_header else "td"
                html += "<tr>" + "".join(f"<{tag}>{_fmt(c)}</{tag}>" for c in cells) + "</tr>\n"
                continue

            if "---|" in line:
                continue

            if in_table and not line.startswith("|"):
                html += "</table>\n"
                in_table = False

            if line.startswith("---"):
                html += "<hr>\n"
                continue

            if line.strip():
                html += f"<p>{_fmt(line)}</p>\n"

        if in_table:
            html += "</table>\n"

        html += "</div>\n</body>\n</html>"
        return html

    # ──────────────────────────────────────────────────────────────────────────
    # PUBLIC API
    # ──────────────────────────────────────────────────────────────────────────

    def generate(
        self,
        sample_name:          str,
        attack_chain:         Dict[str, Any],
        correlated_ttps:      List[Dict[str, Any]],
        rule_hits:            List[Dict[str, Any]],
        process_tree_ascii:   str,
        evidence_graph_edges: List[Dict[str, str]],
        iocs:                 List[Dict[str, str]],
    ) -> None:
        report_data = {
            "sample_name":       sample_name,
            "threat_score":      attack_chain.get("threat_score", 0.0),
            "chain_confidence":  attack_chain.get("chain_confidence", 0.0),
            "chain_summary":     attack_chain.get("chain_summary", ""),
            "kill_chain":        attack_chain.get("kill_chain", attack_chain.get("phases", [])),
            "transitions":       attack_chain.get("transitions", []),
            "process_tree_ascii":process_tree_ascii,
            "graph_summary":     evidence_graph_edges,
            "all_scores":        attack_chain.get("all_scores", correlated_ttps),
            "correlated_ttps":   correlated_ttps,
            "rule_hits":         rule_hits,
            "rich_iocs":         attack_chain.get("rich_iocs", iocs),
            "iocs":              iocs,
            "tactic_coverage":   attack_chain.get("tactic_coverage", []),
            "timeline":          attack_chain.get("timeline", []),
            "verdict":           attack_chain.get("verdict", {}),
        }

        # JSON
        json_path = self.output_dir / f"{sample_name}_report.json"
        with json_path.open("w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4)

        # Markdown
        md_content = self._generate_markdown(report_data)
        md_path = self.output_dir / f"{sample_name}_report.md"
        with md_path.open("w", encoding="utf-8") as f:
            f.write(md_content)

        # HTML
        html_content = self._generate_html(
            md_content,
            f"EDR Investigation — {sample_name}",
            threat_score=report_data["threat_score"],
        )
        html_path = self.output_dir / f"{sample_name}_report.html"
        with html_path.open("w", encoding="utf-8") as f:
            f.write(html_content)

        log.info(
            "Reports generated for %s | threat=%.1f | phases=%d | iocs=%d",
            sample_name,
            report_data["threat_score"],
            len(report_data["kill_chain"]),
            len(report_data["rich_iocs"]),
        )
