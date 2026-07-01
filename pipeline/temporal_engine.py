import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

class TemporalEngine:
    """
    Evaluates temporal relationships between behavior events based on timestamps.
    """
    def __init__(self, time_format: str = "%Y-%m-%d %H:%M:%S.%f"):
        self.time_format = time_format

    def _parse_time(self, ts_str: str) -> Optional[datetime]:
        """Attempts to parse standard sysmon timestamp formats."""
        if not ts_str:
            return None
        try:
            return datetime.strptime(str(ts_str), self.time_format)
        except ValueError:
            try:
                # Fallback for timestamps missing milliseconds
                return datetime.strptime(str(ts_str).split('.')[0], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                return None

    def _get_ts(self, event: Dict[str, Any]) -> Optional[datetime]:
        return self._parse_time(event.get("timestamp"))

    def OccurredWithin(self, event_a: Dict[str, Any], event_b: Dict[str, Any], seconds: float) -> bool:
        """Returns True if event_b occurred within 'seconds' of event_a (absolute difference)."""
        ts_a = self._get_ts(event_a)
        ts_b = self._get_ts(event_b)
        if not ts_a or not ts_b:
            return False
        delta = abs((ts_b - ts_a).total_seconds())
        return delta <= seconds

    def OccurredAfter(self, event_base: Dict[str, Any], event_target: Dict[str, Any]) -> bool:
        """Returns True if event_target occurred strictly after event_base."""
        ts_base = self._get_ts(event_base)
        ts_target = self._get_ts(event_target)
        if not ts_base or not ts_target:
            return False
        return ts_target > ts_base

    def OccurredBefore(self, event_base: Dict[str, Any], event_target: Dict[str, Any]) -> bool:
        """Returns True if event_target occurred strictly before event_base."""
        ts_base = self._get_ts(event_base)
        ts_target = self._get_ts(event_target)
        if not ts_base or not ts_target:
            return False
        return ts_target < ts_base

    def Repeated(
        self, 
        events: List[Dict[str, Any]], 
        condition: Callable[[Dict[str, Any]], bool], 
        count: int, 
        within_seconds: float
    ) -> List[List[Dict[str, Any]]]:
        """
        Finds clusters where an event meeting `condition` repeats at least `count` times 
        within `within_seconds`.
        """
        matches = [e for e in events if condition(e)]
        matches.sort(key=lambda x: self._get_ts(x) or datetime.min)
        
        clusters = []
        for i in range(len(matches) - count + 1):
            start_event = matches[i]
            end_event = matches[i + count - 1]
            if self.OccurredWithin(start_event, end_event, within_seconds):
                clusters.append(matches[i : i + count])
        return clusters

    def Sequence(
        self, 
        events: List[Dict[str, Any]], 
        behavior_sequence: List[str], 
        step_delays: Optional[List[float]] = None,
        global_max_delay: float = 60.0
    ) -> List[List[Dict[str, Any]]]:
        """
        Finds a strict ordered sequence of behaviors.
        If `step_delays` is provided (e.g. [2.0, 1.0, 5.0]), it enforces exact max delays 
        between each step. Otherwise, `global_max_delay` applies to all sequential steps.
        
        Example: CreateProcess -> 2s -> CreateRemoteThread -> 1s -> DnsQuery -> 5s -> RegMod
        """
        if not behavior_sequence or not events:
            return []
            
        sorted_events = sorted(events, key=lambda x: self._get_ts(x) or datetime.min)
        matched_sequences = []
        
        for i, start_event in enumerate(sorted_events):
            if start_event.get("behavior") == behavior_sequence[0]:
                current_seq = [start_event]
                expected_idx = 1
                last_event = start_event
                
                for next_event in sorted_events[i+1:]:
                    if expected_idx >= len(behavior_sequence):
                        break
                        
                    # Determine allowed delay for this specific jump
                    if step_delays and len(step_delays) >= expected_idx:
                        allowed_delay = step_delays[expected_idx - 1]
                    else:
                        allowed_delay = global_max_delay
                        
                    # Optimization: if we've passed the time window entirely, abort this chain
                    if self.OccurredAfter(last_event, next_event) and not self.OccurredWithin(last_event, next_event, allowed_delay):
                        break
                        
                    if next_event.get("behavior") == behavior_sequence[expected_idx]:
                        if self.OccurredAfter(last_event, next_event):
                            current_seq.append(next_event)
                            last_event = next_event
                            expected_idx += 1
                            
                if expected_idx == len(behavior_sequence):
                    matched_sequences.append(current_seq)
                    
        return matched_sequences

    def SlidingWindow(
        self, 
        events: List[Dict[str, Any]], 
        window_seconds: float
    ) -> List[List[Dict[str, Any]]]:
        """
        Groups chronologically sorted events into sliding time windows of `window_seconds`.
        Useful for aggregating bursts of events.
        """
        sorted_events = sorted(events, key=lambda x: self._get_ts(x) or datetime.min)
        windows = []
        
        for i, start_event in enumerate(sorted_events):
            start_ts = self._get_ts(start_event)
            if not start_ts:
                continue
                
            current_window = [start_event]
            for next_event in sorted_events[i+1:]:
                next_ts = self._get_ts(next_event)
                if not next_ts:
                    continue
                    
                if (next_ts - start_ts).total_seconds() <= window_seconds:
                    current_window.append(next_event)
                else:
                    break
            
            # Yield windows that collected multiple events together
            if len(current_window) > 1:
                windows.append(current_window)
                
        return windows
