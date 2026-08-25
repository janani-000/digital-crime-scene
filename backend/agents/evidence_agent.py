import re
from datetime import datetime
from typing import List, Dict, Any, Set
from ..models import EvidenceArtifact, ParsedEntities, IncidentCase

class EvidenceAgent:
    """
    Evidence Agent (Extraction & Parsing):
    Ingests raw files, extracts text/OCR from screenshots, parses logs, 
    standardizes timestamps, and tags key entities (IPs, users, files, errors).
    """
    def __init__(self):
        self.name = "Evidence Agent"
        self.role = "Extraction & Parsing"
        self.description = "Ingests raw files, extracts text/OCR from screenshots, parses logs, standardizes timestamps, and tags key entities (IPs, users, files, errors)."
        
        # Precompiled Regex Patterns
        self.ip_pattern = re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
        self.timestamp_pattern = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}| UTC)?')
        self.user_pattern = re.compile(r'(?:user[=:\'\"]+\s*|User:\s*|comm="?|actor:\s*)([a-zA-Z0-9_\-\.\@]+)', re.IGNORECASE)
        self.email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')

    def parse_raw_content(self, raw_content: str, source_name: str, artifact_type: str = "log") -> ParsedEntities:
        """Extracts IPs, timestamps, users, and forensic system events from raw content."""
        ips = list(set(self.ip_pattern.findall(raw_content)))
        raw_timestamps = list(set(self.timestamp_pattern.findall(raw_content)))
        
        # Standardize timestamps
        timestamps = []
        for ts in raw_timestamps:
            clean_ts = ts.replace(" UTC", "Z").replace(" ", "T")
            if not clean_ts.endswith("Z") and "+" not in clean_ts:
                clean_ts += "Z"
            timestamps.append(clean_ts)
        
        if not timestamps:
            timestamps = [datetime.utcnow().isoformat() + "Z"]

        # Extract users and emails
        users_set: Set[str] = set()
        for match in self.user_pattern.finditer(raw_content):
            user_val = match.group(1).strip()
            if user_val.lower() not in ['yes', 'no', 'true', 'false'] and len(user_val) > 1:
                users_set.add(user_val)
        
        for email in self.email_pattern.findall(raw_content):
            users_set.add(email)

        # Detect System Events / Security Indicators
        system_events: List[str] = []
        lower_content = raw_content.lower()

        if "sshd" in lower_content and "accepted" in lower_content:
            system_events.append("SSH_LOGIN_ACCEPTED")
        if "sudo" in lower_content and "root" in lower_content:
            system_events.append("SUDO_ROOT_SESSION")
        if "deadlock" in lower_content:
            system_events.append("DEADLOCK_DETECTED")
        if "fatal" in lower_content or "crash" in lower_content or "panic" in lower_content:
            system_events.append("SYSTEM_FATAL_ERROR")
        if "powershell" in lower_content and "-enc" in lower_content:
            system_events.append("ENCODED_POWERSHELL_DETECTED")
        if "vssadmin" in lower_content and "delete" in lower_content:
            system_events.append("VSS_SHADOW_COPY_DELETION")
        if "copy (" in lower_content or "to program" in lower_content or "exfiltration" in lower_content:
            system_events.append("DATA_EXFILTRATION_ACTIVITY")
        if "rm" in lower_content and "wtmp" in lower_content or "auditd" in lower_content and "killed" in lower_content:
            system_events.append("ANTI_FORENSICS_TAMPERING")
        if "crontab" in lower_content or "cron" in lower_content:
            system_events.append("CRON_PERSISTENCE_EVENT")
        if "alter table" in lower_content or "create index" in lower_content:
            system_events.append("SCHEMA_MIGRATION_LOCK")

        if not system_events:
            system_events.append("FORENSIC_TELEMETRY_INGESTED")

        return ParsedEntities(
            timestamps=sorted(list(set(timestamps))),
            ipAddresses=sorted(ips),
            users=sorted(list(users_set)),
            systemEvents=sorted(list(set(system_events)))
        )

    def run(self, case: IncidentCase) -> IncidentCase:
        """Processes all raw evidence artifacts in the case."""
        for art in case.evidenceArtifacts:
            parsed = self.parse_raw_content(art.rawContent, art.source, art.type)
            art.parsedEntities = ParsedEntities(
                timestamps=sorted(list(set(art.parsedEntities.timestamps + parsed.timestamps))),
                ipAddresses=sorted(list(set(art.parsedEntities.ipAddresses + parsed.ipAddresses))),
                users=sorted(list(set(art.parsedEntities.users + parsed.users))),
                systemEvents=sorted(list(set(art.parsedEntities.systemEvents + parsed.systemEvents)))
            )
        case.metrics.totalArtifacts = len(case.evidenceArtifacts)
        return case
