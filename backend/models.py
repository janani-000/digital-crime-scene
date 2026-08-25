from typing import List, Optional, Literal, Dict, Any
from pydantic import BaseModel, Field
from datetime import datetime

class ParsedEntities(BaseModel):
    timestamps: List[str] = Field(default_factory=list)
    ipAddresses: List[str] = Field(default_factory=list)
    users: List[str] = Field(default_factory=list)
    systemEvents: List[str] = Field(default_factory=list)

class EvidenceArtifact(BaseModel):
    id: str
    caseId: str
    type: Literal["screenshot", "log", "email", "file_diff", "browser_history"]
    source: str
    rawContent: str
    uploadedAt: str
    parsedEntities: ParsedEntities = Field(default_factory=ParsedEntities)

class TimelineEvent(BaseModel):
    id: str
    caseId: str
    timestamp: str  # ISO-8601 string
    actor: str
    action: str
    target: str
    status: Literal["success", "warning", "failure"]
    confidenceScore: float = Field(ge=0.0, le=1.0, default=0.95)
    evidenceIds: List[str] = Field(default_factory=list)
    sourceType: Optional[str] = "System Logs"

class ContradictionRecord(BaseModel):
    id: str
    caseId: str
    severity: Literal["low", "medium", "high"]
    description: str
    conflictingEventIds: List[str] = Field(default_factory=list)
    agentNotes: str

class LikelyChainStep(BaseModel):
    step: int
    eventId: str
    impact: str

class RootCauseDiagnosis(BaseModel):
    id: str
    caseId: str
    primaryTrigger: str
    likelyChainOfEvents: List[LikelyChainStep] = Field(default_factory=list)
    mitigationRecommendation: str

class CaseMetrics(BaseModel):
    totalArtifacts: int = 0
    reconstructedEvents: int = 0
    detectedAnomalies: int = 0

class IncidentCase(BaseModel):
    caseId: str
    title: str
    summary: str
    classification: str = "CRITICAL INCIDENT"
    status: Literal["In Progress", "Critical", "Resolved"] = "In Progress"
    threatActor: Optional[str] = "Unknown Threat Actor"
    targetSystem: Optional[str] = "Production Cluster"
    createdAt: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    leadAnalyst: str = "Agent Zero (Lead SOC Forensic Specialist)"
    confidenceScore: int = 85
    metrics: CaseMetrics = Field(default_factory=CaseMetrics)
    evidenceArtifacts: List[EvidenceArtifact] = Field(default_factory=list)
    timelineEvents: List[TimelineEvent] = Field(default_factory=list)
    contradictionRecords: List[ContradictionRecord] = Field(default_factory=list)
    rootCauseDiagnosis: Optional[RootCauseDiagnosis] = None

class CreateCaseRequest(BaseModel):
    title: str
    threatActor: Optional[str] = "Unknown Threat Actor"
    targetSystem: Optional[str] = "Production Infrastructure"
    summary: str
    classification: Optional[str] = "ACTIVE INVESTIGATION"

class CreateArtifactRequest(BaseModel):
    type: Literal["screenshot", "log", "email", "file_diff", "browser_history"]
    source: str
    rawContent: str

class QueryAgentRequest(BaseModel):
    query: str

class QueryAgentResponse(BaseModel):
    caseId: str
    query: str
    agentName: str
    response: str
    confidenceScore: int
    evidenceReferences: List[str] = Field(default_factory=list)

# Authentication & Analyst Models

UserRole = Literal[
    "Lead Forensics Specialist",
    "Senior SOC Analyst",
    "Incident Responder",
    "Forensics Specialist",
    "Security Auditor",
    "Malware Analyst"
]

ClearanceLevel = Literal[
    "Level 4 - TOP SECRET / SCI",
    "Level 3 - SECRET",
    "Level 2 - RESTRICTED"
]

class User(BaseModel):
    id: str
    username: str
    email: str
    fullName: str
    role: str = "Forensics Specialist"
    clearanceLevel: str = "Level 3 - SECRET"
    badgeInitials: str = "AG"
    hashedPassword: str
    salt: str
    createdAt: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    lastLogin: Optional[str] = None

class UserPublic(BaseModel):
    id: str
    username: str
    email: str
    fullName: str
    role: str
    clearanceLevel: str
    badgeInitials: str
    createdAt: str
    lastLogin: Optional[str] = None

class UserLoginRequest(BaseModel):
    usernameOrEmail: str
    password: str

class UserRegisterRequest(BaseModel):
    username: str
    email: str
    fullName: str
    password: str
    role: Optional[str] = "Forensics Specialist"
    clearanceLevel: Optional[str] = "Level 3 - SECRET"

class AuthResponse(BaseModel):
    token: str
    user: UserPublic
    message: str = "Authentication successful"

