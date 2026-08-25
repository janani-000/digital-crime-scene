from typing import Dict, Any, List, Optional
from ..models import IncidentCase
from .evidence_agent import EvidenceAgent
from .timeline_agent import TimelineAgent
from .contradiction_agent import ContradictionAgent
from .root_cause_agent import RootCauseAgent

class MultiAgentPipeline:
    """
    Multi-Agent Sequential Pipeline:
    [Raw Evidence] ➔ [Evidence Agent] ➔ [Timeline Agent] ➔ [Contradiction Agent] ➔ [Root-Cause Agent] ➔ [Case Report]
    """
    def __init__(self):
        self.evidence_agent = EvidenceAgent()
        self.timeline_agent = TimelineAgent()
        self.contradiction_agent = ContradictionAgent()
        self.root_cause_agent = RootCauseAgent()

    def execute(self, case: IncidentCase) -> IncidentCase:
        """Executes the full 4-agent sequential investigation pipeline."""
        # 1. Evidence Agent: Extraction & Parsing
        case = self.evidence_agent.run(case)

        # 2. Timeline Agent: Chronological Synthesis
        case = self.timeline_agent.run(case)

        # 3. Contradiction Agent: Anomaly Detection
        case = self.contradiction_agent.run(case)

        # 4. Root-Cause Agent: Causal Deduction
        case = self.root_cause_agent.run(case)

        # Update metrics
        case.metrics.totalArtifacts = len(case.evidenceArtifacts)
        case.metrics.reconstructedEvents = len(case.timelineEvents)
        case.metrics.detectedAnomalies = len(case.contradictionRecords)

        return case
