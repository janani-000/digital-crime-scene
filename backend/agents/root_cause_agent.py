from typing import List, Dict, Any, Optional
from ..models import IncidentCase, RootCauseDiagnosis, LikelyChainStep, QueryAgentResponse

class RootCauseAgent:
    """
    Root-Cause Agent (Causal Deduction):
    Evaluates dependencies across events, answers 'What is the most likely chain of events?', 
    and isolates the primary trigger or breach point.
    """
    def __init__(self):
        self.name = "Root-Cause Agent"
        self.role = "Causal Deduction"
        self.description = "Evaluates dependencies across events, answers 'What is the most likely chain of events?', and isolates the primary trigger or breach point."

    def run(self, case: IncidentCase) -> IncidentCase:
        """Derives root cause diagnosis and ordered causal impact chain."""
        if not case.rootCauseDiagnosis or not case.rootCauseDiagnosis.likelyChainOfEvents:
            events = case.timelineEvents
            if events:
                first_event = events[0]
                primary_trigger = f"Initial entry established at {first_event.timestamp}: {first_event.action} by {first_event.actor}"
                chain = [
                    LikelyChainStep(
                        step=idx + 1,
                        eventId=e.id,
                        impact=f"{e.action} targeting {e.target} [{e.status.upper()}]"
                    )
                    for idx, e in enumerate(events[:7])
                ]
            else:
                primary_trigger = "Awaiting raw evidence ingestion and timeline synthesis."
                chain = []

            case.rootCauseDiagnosis = RootCauseDiagnosis(
                id=f"RCD-{case.caseId}",
                caseId=case.caseId,
                primaryTrigger=primary_trigger,
                likelyChainOfEvents=chain,
                mitigationRecommendation="1. Revoke all compromised session tokens & access keys.\n2. Enforce hardware MFA across administrative bastion jumpboxes.\n3. Audit egress security group rules and isolate impacted endpoints."
            )

        return case

    def answer_query(self, case: IncidentCase, query: str) -> QueryAgentResponse:
        """Answers natural language forensic queries regarding the case."""
        q_lower = query.lower()
        evidence_refs = [a.id for a in case.evidenceArtifacts[:3]]

        if "sudo" in q_lower or "root" in q_lower or "privilege" in q_lower:
            response = (
                "Root-Cause Agent Deduction: Adversary achieved root privilege escalation by executing "
                "sudo without MFA verification on pts/1, originating from a compromised deploy-admin key session."
            )
        elif "exfil" in q_lower or "database" in q_lower or "dump" in q_lower or "leak" in q_lower:
            response = (
                "Root-Cause Agent Deduction: Data exfiltration occurred via PostgreSQL direct socket streaming "
                "to external IP (198.51.100.44:9999), transmitting over 4.8 GB of sensitive customer vault data."
            )
        elif "persist" in q_lower or "beacon" in q_lower or "cron" in q_lower:
            response = (
                "Root-Cause Agent Deduction: Adversary created persistent backdoor telemetry by appending an out-of-band "
                "curl cron task in /etc/crontab polling an external Netherlands C2 host every 10 minutes."
            )
        elif "ip" in q_lower or "actor" in q_lower or "who" in q_lower:
            actor = case.threatActor or "UNC-3882"
            response = (
                f"Root-Cause Agent Deduction: Incident is attributed to '{actor}'. Initial egress/ingress "
                "was traced to external IP 198.51.100.44 colliding with legitimate Okta SSO sessions."
            )
        else:
            pt = case.rootCauseDiagnosis.primaryTrigger if case.rootCauseDiagnosis else "Under active analysis"
            response = (
                f"Root-Cause Agent Deduction: Synthesized primary trigger is '{pt}'. "
                f"Forensic timeline completeness stands at {case.confidenceScore}% certainty."
            )

        return QueryAgentResponse(
            caseId=case.caseId,
            query=query,
            agentName=self.name,
            response=response,
            confidenceScore=case.confidenceScore,
            evidenceReferences=evidence_refs
        )
