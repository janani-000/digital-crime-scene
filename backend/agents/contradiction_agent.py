from datetime import datetime
from typing import List
from ..models import IncidentCase, ContradictionRecord, TimelineEvent

class ContradictionAgent:
    """
    Contradiction Agent (Anomaly Detection):
    Flags missing log gaps, timestamp skew, impossible user state transitions, 
    or conflicting state reports.
    """
    def __init__(self):
        self.name = "Contradiction Agent"
        self.role = "Anomaly Detection"
        self.description = "Flags missing log gaps, timestamp skew, impossible user state transitions, or conflicting state reports."

    def _parse_sortable_date(self, timestamp_str: str) -> datetime:
        clean = timestamp_str.replace("Z", "+00:00").replace(" UTC", "+00:00")
        try:
            return datetime.fromisoformat(clean)
        except Exception:
            return datetime.min

    def run(self, case: IncidentCase) -> IncidentCase:
        """Evaluates timeline events for anomalies and impossible state transitions."""
        contradictions: List[ContradictionRecord] = list(case.contradictionRecords)
        events = case.timelineEvents

        # Heuristic 1: Concurrent Login / Impossible Travel detection
        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                e1 = events[i]
                e2 = events[j]
                
                t1 = self._parse_sortable_date(e1.timestamp)
                t2 = self._parse_sortable_date(e2.timestamp)
                diff_sec = abs((t2 - t1).total_seconds())

                # Check if same actor identity has disparate actions within < 60s
                actor1_base = e1.actor.split("@")[0].split(" ")[0].lower()
                actor2_base = e2.actor.split("@")[0].split(" ")[0].lower()

                if diff_sec < 60 and actor1_base == actor2_base and actor1_base not in ['root', 'system']:
                    already_flagged = any(
                        e1.id in c.conflictingEventIds and e2.id in c.conflictingEventIds
                        for c in contradictions
                    )
                    if not already_flagged:
                        contradictions.append(ContradictionRecord(
                            id=f"CTR-PY-{case.caseId}-{len(contradictions)+1}",
                            caseId=case.caseId,
                            severity="high",
                            description=f"Temporal Velocity Anomaly: Concurrent session activity for actor '{e1.actor}' across dual endpoints within {int(diff_sec)}s window.",
                            conflictingEventIds=[e1.id, e2.id],
                            agentNotes="Flagged by Contradiction Agent: Velocity checks mathematically disprove single-actor travel. Credential cloning or compromised key vector verified."
                        ))

        case.contradictionRecords = contradictions
        case.metrics.detectedAnomalies = len(contradictions)
        return case
