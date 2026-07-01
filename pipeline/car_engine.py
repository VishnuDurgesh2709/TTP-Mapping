import os
import re
import yaml
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta
from pathlib import Path

log = logging.getLogger(__name__)

class CarRule:
    def __init__(self, filepath: str, data: Dict[str, Any]):
        self.filepath = filepath
        self.id = data.get("id", "Unknown")
        self.title = data.get("title", "Unknown")
        self.description = data.get("description", "")
        self.coverage = data.get("coverage", [])
        self.logic = data.get("logic", {})
        
        # Some CAR yaml files may embed logic under implementations
        if not self.logic and "implementations" in data:
            for impl in data["implementations"]:
                if "logic" in impl:
                    self.logic = impl["logic"]
                    break

    def _get_field(self, event: Dict[str, Any], field_path: str) -> Any:
        """Traverses a dotted field path (e.g., 'process.image') within an event."""
        parts = field_path.split('.')
        current = event
        for p in parts:
            if isinstance(current, dict):
                current = current.get(p)
            else:
                return None
        return current

    def _eval_condition(self, condition: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """Evaluates a single condition against an event."""
        field_path = condition.get("field")
        if not field_path:
            return False
            
        actual_val = self._get_field(event, field_path)
        if actual_val is None:
            return False
            
        # FIELD MATCH
        if "match" in condition:
            return str(actual_val).lower() == str(condition["match"]).lower()
            
        # REGEX
        if "regex" in condition:
            try:
                return bool(re.search(condition["regex"], str(actual_val), re.IGNORECASE))
            except re.error:
                return False
                
        # Contains
        if "contains" in condition:
            return str(condition["contains"]).lower() in str(actual_val).lower()
            
        return False

    def _parse_timestamp(self, ts_str: str) -> Optional[datetime]:
        """Attempts to parse a standard Sysmon timestamp."""
        try:
            # Example: 2026-05-27 10:44:25.061
            return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
        except Exception:
            return None

    def evaluate(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Evaluates the rule against all behavior objects.
        Supports ALL, ANY, NOT, COUNT, TIME WINDOW, FIELD MATCH, REGEX.
        Returns a list of matching events.
        """
        if not self.logic:
            return []
            
        candidate_matches = []
        for event in events:
            matched = False
            
            # ANY: at least one condition must match
            if "ANY" in self.logic:
                if any(self._eval_condition(c, event) for c in self.logic["ANY"]):
                    matched = True
                    
            # ALL: every condition must match
            elif "ALL" in self.logic:
                if all(self._eval_condition(c, event) for c in self.logic["ALL"]):
                    matched = True
            
            if matched:
                candidate_matches.append(event)

        # NOT: reject any matches that trigger the NOT conditions
        if "NOT" in self.logic:
            not_conds = self.logic["NOT"]
            candidate_matches = [
                m for m in candidate_matches
                if not any(self._eval_condition(c, m) for c in not_conds)
            ]

        # COUNT
        count_req = self.logic.get("COUNT", 1)
        if len(candidate_matches) < count_req:
            return []

        # TIME WINDOW
        window_seconds = self.logic.get("TIME WINDOW") or self.logic.get("TIME_WINDOW")
        if window_seconds and len(candidate_matches) >= count_req:
            # Extract datetimes and sort
            valid_events = []
            for m in candidate_matches:
                ts = self._parse_timestamp(str(m.get("timestamp", "")))
                if ts:
                    valid_events.append((ts, m))
                    
            valid_events.sort(key=lambda x: x[0])
            
            # Sliding window check
            for i in range(len(valid_events) - count_req + 1):
                window_start = valid_events[i][0]
                window_end = valid_events[i + count_req - 1][0]
                
                if (window_end - window_start).total_seconds() <= window_seconds:
                    return [ev[1] for ev in valid_events[i:i + count_req]]
                    
            return [] # Found candidates but not within the time window
            
        return candidate_matches


class CarEngine:
    def __init__(self, rules_dir: Optional[str] = None):
        """
        Initializes the CAR Engine.
        Defaults rules_dir to ../car/data_model/ relative to this script.
        """
        if rules_dir is None:
            self.rules_dir = str(Path(__file__).parent.parent / 'car' / 'data_model')
        else:
            self.rules_dir = rules_dir
            
        self.rules: List[CarRule] = []

    def load_rules(self) -> None:
        """Dynamically loads every YAML file inside the rules directory."""
        if not os.path.exists(self.rules_dir):
            log.warning(f"CAR rules directory not found: {self.rules_dir}")
            return
            
        for root, _, files in os.walk(self.rules_dir):
            for file in files:
                if file.endswith(('.yaml', '.yml')):
                    filepath = os.path.join(root, file)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            data = yaml.safe_load(f)
                            if data and isinstance(data, dict):
                                self.rules.append(CarRule(filepath, data))
                    except Exception as e:
                        log.error(f"Failed to load CAR rule {filepath}: {e}")
                        
        log.info(f"Loaded {len(self.rules)} CAR rules from {self.rules_dir}")

    def execute(self, behavior_objects: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Executes loaded CAR rules against a list of extracted Behavior Objects.
        Returns a list of evidence hit dictionaries.
        """
        all_hits = []
        for rule in self.rules:
            matches = rule.evaluate(behavior_objects)
            if matches:
                all_hits.append({
                    "rule_id": rule.id,
                    "rule_name": rule.title,
                    "engine": "car",
                    "description": rule.description,
                    "coverage": rule.coverage,
                    "matched_events": matches,
                    "confidence": 0.8  # Base confidence before downstream calibration
                })
        return all_hits
