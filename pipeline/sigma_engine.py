import os
import re
import yaml
import logging
from typing import Any, Dict, List, Optional
from pathlib import Path

# Try importing pySigma. If not available, we can still fallback, 
# but the requirement states to use it, so we utilize it for validation.
try:
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    PYSIGMA_AVAILABLE = True
except ImportError:
    PYSIGMA_AVAILABLE = False

log = logging.getLogger(__name__)

class SigmaEvaluator:
    """
    Evaluates a Sigma rule against a native Python dictionary (Behavior Object).
    Supports: selection, condition, contains, startswith, endswith, regex.
    """
    def __init__(self, rule_yaml: Dict[str, Any]):
        self.raw = rule_yaml
        self.detection = rule_yaml.get("detection", {})
        self.condition = self.detection.get("condition", "")

    def _get_field(self, event: Dict[str, Any], field: str) -> Any:
        """Resolves Sigma field names to our Behavior Object structure."""
        field = field.lower()
        if field == "eventid":
            return event.get("event_id")
            
        # Check original sysmon fields (normalized)
        orig_fields = {k.lower(): v for k, v in event.get("original_fields", {}).items()}
        if field in orig_fields:
            return orig_fields[field]
            
        # Check rich process info
        process = event.get("process", {})
        if field == "image":
            return process.get("image")
        if field == "parentimage":
            return process.get("parent_image")
        if field == "commandline":
            return process.get("command_line")
            
        # Check direct paths
        parts = field.split('.')
        current = event
        for p in parts:
            if isinstance(current, dict):
                current = current.get(p)
            else:
                return None
        return current

    def _eval_value(self, event_val: Any, rule_val: Any) -> bool:
        """Evaluates a raw value, applying Sigma wildcard rules."""
        if isinstance(rule_val, list):
            return any(self._eval_value(event_val, v) for v in rule_val)
            
        event_str = str(event_val).lower() if event_val is not None else ""
        rule_str = str(rule_val).lower()
        
        # Sigma wildcards
        if rule_str.startswith("*") and rule_str.endswith("*"):
            return rule_str.strip("*") in event_str
        elif rule_str.startswith("*"):
            return event_str.endswith(rule_str.lstrip("*"))
        elif rule_str.endswith("*"):
            return event_str.startswith(rule_str.rstrip("*"))
        else:
            return event_str == rule_str

    def _eval_selection(self, selection: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """Evaluates a selection block. Keys within a dict are ANDed. Lists are ORed."""
        if isinstance(selection, list):
            return any(self._eval_selection(item, event) for item in selection)
            
        if not isinstance(selection, dict):
            return False

        for field, rule_val in selection.items():
            parts = field.split('|')
            base_field = parts[0]
            modifiers = parts[1:]
            
            event_val = self._get_field(event, base_field)
            if event_val is None:
                return False
                
            event_str = str(event_val)
            matched = False
            
            # Apply modifiers: contains, startswith, endswith, regex
            if 'contains' in modifiers:
                if isinstance(rule_val, list):
                    matched = any(str(r).lower() in event_str.lower() for r in rule_val)
                else:
                    matched = str(rule_val).lower() in event_str.lower()
            elif 'startswith' in modifiers:
                matched = event_str.lower().startswith(str(rule_val).lower())
            elif 'endswith' in modifiers:
                matched = event_str.lower().endswith(str(rule_val).lower())
            elif 're' in modifiers or 'regex' in modifiers:
                try:
                    matched = bool(re.search(str(rule_val), event_str, re.IGNORECASE))
                except re.error:
                    matched = False
            else:
                matched = self._eval_value(event_val, rule_val)
                
            if not matched:
                return False
                
        return True

    def _eval_condition_expr(self, condition_expr: str, event: Dict[str, Any]) -> bool:
        """Parses the Sigma condition string."""
        expr = condition_expr.lower()
        
        # Helper logic for common Sigma aggregate conditions
        if "all of" in expr:
            target = expr.replace("all of ", "").strip("*").strip()
            for key, sel in self.detection.items():
                if key != "condition" and key.startswith(target):
                    if not self._eval_selection(sel, event):
                        return False
            return True
            
        if "any of" in expr or "1 of them" in expr:
            target = expr.replace("any of ", "").strip("*").strip()
            for key, sel in self.detection.items():
                if key != "condition" and key.startswith(target):
                    if self._eval_selection(sel, event):
                        return True
            return False

        # Build boolean expression for standard condition mapping (e.g., selection1 and not selection2)
        for key, sel in self.detection.items():
            if key != "condition":
                truth = str(self._eval_selection(sel, event))
                expr = re.sub(rf'\b{key}\b', truth, expr)
                
        try:
            return eval(expr, {"__builtins__": {}}, {})
        except Exception:
            # Fallback: if parsing fails, assume a hit if ANY defined selection block matched
            for key, sel in self.detection.items():
                if key != "condition" and self._eval_selection(sel, event):
                    return True
            return False

    def evaluate(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        matches = []
        for event in events:
            if self._eval_condition_expr(self.condition, event):
                matches.append(event)
        return matches


class SigmaEngine:
    def __init__(self, rules_dir: Optional[str] = None):
        """
        Initializes the Sigma Engine.
        Defaults to loading rules from ../sigma/rules/
        """
        if rules_dir is None:
            self.rules_dir = str(Path(__file__).parent.parent / 'sigma' / 'rules')
        else:
            self.rules_dir = rules_dir
            
        self.rules: List[Dict[str, Any]] = []

    def load_rules(self) -> None:
        """Loads and validates Sigma rules using pySigma."""
        if not os.path.exists(self.rules_dir):
            log.warning(f"Sigma rules directory not found: {self.rules_dir}")
            return
            
        if not PYSIGMA_AVAILABLE:
            log.warning("pySigma is not available on system. Validation step bypassed, loading YAMLs manually.")
            
        for root, _, files in os.walk(self.rules_dir):
            for file in files:
                if file.endswith(('.yml', '.yaml')):
                    filepath = os.path.join(root, file)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            raw_data = yaml.safe_load(f)
                            
                        # Leverage pySigma for syntax validation
                        if PYSIGMA_AVAILABLE:
                            _ = SigmaCollection.from_dicts([raw_data])
                            
                        if raw_data and "detection" in raw_data:
                            raw_data["filepath"] = filepath
                            self.rules.append(raw_data)
                            
                    except Exception as e:
                        log.error(f"Failed to load Sigma rule {filepath}: {e}")
                        
        log.info(f"Loaded {len(self.rules)} Sigma rules from {self.rules_dir}")

    def execute(self, behavior_objects: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Executes all loaded Sigma rules against the Behavior Objects."""
        all_hits = []
        for rule_yaml in self.rules:
            evaluator = SigmaEvaluator(rule_yaml)
            matches = evaluator.evaluate(behavior_objects)
            
            if matches:
                # Map ATT&CK tags
                tags = rule_yaml.get("tags", [])
                ttp = next((t for t in tags if t.startswith("attack.t")), None)
                if ttp:
                    ttp = ttp.replace("attack.", "").upper()
                    
                all_hits.append({
                    "rule_id": rule_yaml.get("id", "Unknown"),
                    "rule_name": rule_yaml.get("title", "Unknown"),
                    "engine": "sigma",
                    "description": rule_yaml.get("description", ""),
                    "ttp": ttp,
                    "coverage": tags,
                    "matched_events": matches,
                    "severity": rule_yaml.get("level", "medium").lower(),
                    "confidence": 0.8
                })
                
        return all_hits
