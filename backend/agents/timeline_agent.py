from datetime import datetime
from typing import List
from ..models import IncidentCase, TimelineEvent

class TimelineAgent:
    """
    Timeline Agent (Chronological Synthesis):
    Maps all extracted events into a unified linear timeline, 
    standardizing time zones and establishing temporal order.
    """
    def __init__(self):
        self.name = "Timeline Agent"
        self.role = "Chronological Synthesis"
        self.description = "Maps all extracted events into a unified linear timeline, standardizing time zones and establishing temporal order."

    def _parse_sortable_date(self, timestamp_str: str) -> datetime:
        clean = timestamp_str.replace("Z", "+00:00").replace(" UTC", "+00:00")
        try:
            return datetime.fromisoformat(clean)
        except Exception:
            try:
                return datetime.strptime(clean[:19], "%Y-%m-%dT%H:%M:%S")
            except Exception:
                return datetime.min

    def run(self, case: IncidentCase) -> IncidentCase:
        """Sorts timeline events chronologically and updates confidence metrics."""
        sorted_events = sorted(
            case.timelineEvents,
            key=lambda e: self._parse_sortable_date(e.timestamp)
        )
        case.timelineEvents = sorted_events
        
        # Calculate confidence score
        if sorted_events:
            avg_conf = sum(e.confidenceScore for e in sorted_events) / len(sorted_events)
            case.confidenceScore = int(avg_conf * 100)
        else:
            case.confidenceScore = 80
            
        case.metrics.reconstructedEvents = len(sorted_events)
        return case
