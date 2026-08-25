import os
import random
import secrets
from typing import List, Optional
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse, JSONResponse

from .models import (
    IncidentCase,
    CreateCaseRequest,
    CreateArtifactRequest,
    EvidenceArtifact,
    QueryAgentRequest,
    QueryAgentResponse,
    CaseMetrics,
    User,
    UserPublic,
    UserLoginRequest,
    UserRegisterRequest,
    AuthResponse
)
from .database import db
from .agents.pipeline import MultiAgentPipeline
from .agents.evidence_agent import EvidenceAgent
from .agents.root_cause_agent import RootCauseAgent

app = FastAPI(
    title="Digital Crime Scene Investigator (DCSI) API",
    description="Multi-agent AI backend for parsing, analyzing, and reconstructing digital timelines from unstructured forensic evidence.",
    version="2.0.0"
)

# Enable CORS for frontend flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pipeline = MultiAgentPipeline()
evidence_agent = EvidenceAgent()
root_cause_agent = RootCauseAgent()

# API Routes

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "system": "Digital Crime Scene Investigator (DCSI) Platform",
        "tagline": "Reconstruct the Unseen.",
        "activeAgents": [
            "Evidence Agent (Extraction & Parsing)",
            "Timeline Agent (Chronological Synthesis)",
            "Contradiction Agent (Anomaly Detection)",
            "Root-Cause Agent (Causal Deduction)"
        ]
    }

# Authentication Routes

@app.post("/api/auth/register", response_model=AuthResponse)
def register_user(req: UserRegisterRequest):
    """Registers a new SOC analyst or digital forensics investigator."""
    if not req.username or not req.email or not req.password:
        raise HTTPException(status_code=400, detail="Username, email, and password are required")
    
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")

    existing_user = db.get_user_by_username(req.username)
    if existing_user:
        raise HTTPException(status_code=400, detail=f"Username '{req.username}' is already registered")

    existing_email = db.get_user_by_email(req.email)
    if existing_email:
        raise HTTPException(status_code=400, detail=f"Email '{req.email}' is already in use")

    new_user = db.create_user(req)
    token = f"dcsi_sec_{new_user.id}_{secrets.token_hex(12)}"
    
    public_user = UserPublic(
        id=new_user.id,
        username=new_user.username,
        email=new_user.email,
        fullName=new_user.fullName,
        role=new_user.role,
        clearanceLevel=new_user.clearanceLevel,
        badgeInitials=new_user.badgeInitials,
        createdAt=new_user.createdAt,
        lastLogin=new_user.lastLogin
    )
    return AuthResponse(
        token=token,
        user=public_user,
        message="Investigator account successfully initialized and granted clearance."
    )

@app.post("/api/auth/login", response_model=AuthResponse)
def login_user(req: UserLoginRequest):
    """Authenticates analyst credentials against stored hashes."""
    if not req.usernameOrEmail or not req.password:
        raise HTTPException(status_code=400, detail="Username/email and password required")

    user = db.authenticate_user(req.usernameOrEmail, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid analyst identifier or clearance password")

    token = f"dcsi_sec_{user.id}_{secrets.token_hex(12)}"
    public_user = UserPublic(
        id=user.id,
        username=user.username,
        email=user.email,
        fullName=user.fullName,
        role=user.role,
        clearanceLevel=user.clearanceLevel,
        badgeInitials=user.badgeInitials,
        createdAt=user.createdAt,
        lastLogin=user.lastLogin
    )
    return AuthResponse(
        token=token,
        user=public_user,
        message=f"Access Granted. Clearance verified for {user.fullName}."
    )

@app.get("/api/auth/users", response_model=List[UserPublic])
def list_analysts():
    """Returns roster of registered forensics specialists."""
    users = db.get_all_users()
    return [
        UserPublic(
            id=u.id,
            username=u.username,
            email=u.email,
            fullName=u.fullName,
            role=u.role,
            clearanceLevel=u.clearanceLevel,
            badgeInitials=u.badgeInitials,
            createdAt=u.createdAt,
            lastLogin=u.lastLogin
        )
        for u in users
    ]

@app.get("/api/auth/me", response_model=UserPublic)
def get_current_user(authorization: Optional[str] = Header(None), user_id: Optional[str] = None):
    """Retrieves authenticated analyst session profile."""
    # Check by user_id or bearer token
    target_user = None
    if user_id:
        target_user = db.get_user_by_id(user_id)
    elif authorization and authorization.startswith("Bearer dcsi_sec_"):
        parts = authorization.replace("Bearer ", "").split("_")
        if len(parts) >= 3:
            uid = f"{parts[2]}" # e.g. USR-001
            target_user = db.get_user_by_id(uid)

    if not target_user:
        # Default to lead analyst if available
        users = db.get_all_users()
        if users:
            target_user = users[0]
        else:
            raise HTTPException(status_code=401, detail="No active analyst session")

    return UserPublic(
        id=target_user.id,
        username=target_user.username,
        email=target_user.email,
        fullName=target_user.fullName,
        role=target_user.role,
        clearanceLevel=target_user.clearanceLevel,
        badgeInitials=target_user.badgeInitials,
        createdAt=target_user.createdAt,
        lastLogin=target_user.lastLogin
    )

@app.post("/api/auth/logout")
def logout_user():
    """Logs out and closes current session."""
    return {"status": "success", "message": "Investigator session terminated. SOC terminal locked."}

@app.get("/api/cases", response_model=List[IncidentCase])
def list_cases():
    """Retrieve all stored forensic cases."""
    return db.get_all()

@app.get("/api/cases/{case_id}", response_model=IncidentCase)
def get_case(case_id: str):
    """Retrieve a specific forensic case by ID."""
    case = db.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    return case

@app.post("/api/cases", response_model=IncidentCase)
def create_case(req: CreateCaseRequest):
    """Create a new forensic incident workspace."""
    random_id = random.randint(1000, 9999)
    case_id = f"DCSI-2026-{random_id}"
    
    new_case = IncidentCase(
        caseId=case_id,
        title=req.title,
        summary=req.summary,
        classification=req.classification or "ACTIVE INVESTIGATION",
        status="In Progress",
        threatActor=req.threatActor or "Unknown Threat Actor",
        targetSystem=req.targetSystem or "Production Infrastructure",
        metrics=CaseMetrics()
    )
    return db.save(new_case)

@app.post("/api/cases/{case_id}/evidence", response_model=EvidenceArtifact)
def ingest_evidence(case_id: str, req: CreateArtifactRequest):
    """Ingests raw evidence and immediately runs entity parsing via Evidence Agent."""
    case = db.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    art_num = len(case.evidenceArtifacts) + 1
    art_id = f"ART-{case.caseId.split('-')[-1]}-{str(art_num).zfill(2)}"

    parsed = evidence_agent.parse_raw_content(req.rawContent, req.source, req.type)

    artifact = EvidenceArtifact(
        id=art_id,
        caseId=case.caseId,
        type=req.type,
        source=req.source,
        rawContent=req.rawContent,
        uploadedAt=req.rawContent[:10] if len(req.rawContent) >= 10 else "2026-08-16T12:00:00Z",
        parsedEntities=parsed
    )

    case.evidenceArtifacts.append(artifact)
    case.metrics.totalArtifacts = len(case.evidenceArtifacts)
    db.save(case)
    return artifact

@app.post("/api/cases/{case_id}/pipeline", response_model=IncidentCase)
def run_pipeline(case_id: str):
    """Executes the full 4-agent sequential investigation pipeline on the given case."""
    case = db.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    updated_case = pipeline.execute(case)
    return db.save(updated_case)

@app.post("/api/cases/{case_id}/query", response_model=QueryAgentResponse)
def query_root_cause_agent(case_id: str, req: QueryAgentRequest):
    """Queries the Root-Cause Agent with natural language questions regarding the incident."""
    case = db.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    return root_cause_agent.answer_query(case, req.query)

@app.get("/api/cases/{case_id}/report")
def export_report(case_id: str, format: Optional[str] = "markdown"):
    """Exports official incident report in Markdown or JSON format."""
    case = db.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    if format == "json":
        return JSONResponse(content=case.model_dump())

    # Format Markdown
    md = f"""# DIGITAL CRIME SCENE INVESTIGATOR (DCSI)
## Official Forensic Incident Disclosure Report: {case.caseId}

**Title:** {case.title}
**Classification:** {case.classification}
**Investigation Status:** {case.status}
**Lead Investigator:** {case.leadAnalyst}
**Forensic Confidence Score:** {case.confidenceScore}%

---

### 1. Executive Incident Summary
{case.summary}

### 2. Primary Root Cause Trigger
> {case.rootCauseDiagnosis.primaryTrigger if case.rootCauseDiagnosis else 'Awaiting multi-agent deduction.'}

### 3. Timeline Chain of Custody
"""
    for e in case.timelineEvents:
        md += f"- **[{e.timestamp}]** {e.actor} ➔ {e.action} (Target: `{e.target}`) [{e.status.upper()}]\n"

    md += "\n### 4. Identified Anomalies & Contradictions\n"
    for c in case.contradictionRecords:
        md += f"- **[{c.severity.upper()} SEVERITY]** {c.description}\n  *Agent Note:* {c.agentNotes}\n\n"

    md += "\n### 5. Mitigation Recommendations\n"
    md += case.rootCauseDiagnosis.mitigationRecommendation if case.rootCauseDiagnosis else "N/A"

    return PlainTextResponse(content=md, media_type="text/markdown")

# Serve frontend static assets
STATIC_DIR = os.path.dirname(os.path.dirname(__file__))

if os.path.exists(os.path.join(STATIC_DIR, "index.html")):
    app.mount("/js", StaticFiles(directory=os.path.join(STATIC_DIR, "js")), name="js")
    
    @app.get("/styles.css")
    def serve_css():
        return FileResponse(os.path.join(STATIC_DIR, "styles.css"), media_type="text/css")

    @app.get("/")
    def serve_index():
        return FileResponse(os.path.join(STATIC_DIR, "index.html"), media_type="text/html")
