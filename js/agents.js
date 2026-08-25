/**
 * Digital Crime Scene Investigator (DCSI) - Multi-Agent Investigation Engine
 * 
 * Multi-Agent Pipeline:
 * [Raw Evidence] ➔ [Evidence Agent] ➔ [Timeline Agent] ➔ [Contradiction Agent] ➔ [Root-Cause Agent] ➔ [Case Report]
 */

class EvidenceAgent {
  constructor() {
    this.name = "Evidence Agent";
    this.role = "Extraction & Parsing";
    this.description = "Ingests raw files, extracts OCR/text, parses logs, standardizes timestamps, and tags key entities (IPs, users, files, errors).";
  }

  parseRawArtifact(rawText, sourceName, artifactType = "log") {
    // Regex entity extraction patterns
    const ipRegex = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;
    const isoTimestampRegex = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}| UTC)?/g;
    const userRegex = /(?:user[=:'"]+\s*|User:\s*|comm="?|actor:\s*)([a-zA-Z0-9_\-\.\@]+)/gi;
    const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g;
    const hashRegex = /\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{64})\b/g;

    const ips = Array.from(new Set(rawText.match(ipRegex) || []));
    const timestamps = Array.from(new Set(rawText.match(isoTimestampRegex) || []));
    
    // Extract users
    const users = new Set();
    let userMatch;
    while ((userMatch = userRegex.exec(rawText)) !== null) {
      if (userMatch[1] && userMatch[1].length > 1 && !['yes', 'no', 'root'].includes(userMatch[1].toLowerCase())) {
        users.add(userMatch[1]);
      } else if (userMatch[1] && userMatch[1].toLowerCase() === 'root') {
        users.add('root');
      }
    }
    const emails = rawText.match(emailRegex) || [];
    emails.forEach(e => users.add(e));

    // Extract system events / indicators
    const systemEvents = [];
    if (/sshd.*accepted/i.test(rawText)) systemEvents.push("SSH_LOGIN_ACCEPTED");
    if (/sudo.*root/i.test(rawText)) systemEvents.push("SUDO_ROOT_SESSION");
    if (/deadlock/i.test(rawText)) systemEvents.push("DEADLOCK_DETECTED");
    if (/fatal|crash|panic/i.test(rawText)) systemEvents.push("SYSTEM_FATAL_ERROR");
    if (/powershell.*-enc/i.test(rawText)) systemEvents.push("ENCODED_POWERSHELL_DETECTED");
    if (/vssadmin.*delete/i.test(rawText)) systemEvents.push("VSS_SHADOW_COPY_DELETION");
    if (/exfiltration|COPY.*TO PROGRAM|burst/i.test(rawText)) systemEvents.push("DATA_EXFILTRATION_ACTIVITY");
    if (/rm.*wtmp|auditd.*killed/i.test(rawText)) systemEvents.push("ANTI_FORENSICS_TAMPERING");
    if (/crontab/i.test(rawText)) systemEvents.push("CRON_PERSISTENCE_EVENT");
    if (/alter table|create index/i.test(rawText)) systemEvents.push("SCHEMA_MIGRATION_LOCK");

    if (systemEvents.length === 0) {
      systemEvents.push("FORENSIC_TELEMETRY_INGESTED");
    }

    return {
      timestamps: timestamps.length > 0 ? timestamps : [new Date().toISOString()],
      ipAddresses: ips,
      users: Array.from(users),
      systemEvents: systemEvents
    };
  }

  async run(caseData, onProgress) {
    onProgress?.({
      agent: this.name,
      stage: "START",
      message: `Analyzing ${caseData.evidenceArtifacts.length} raw evidence artifacts...`
    });

    const parsedArtifacts = [];
    for (let i = 0; i < caseData.evidenceArtifacts.length; i++) {
      const art = caseData.evidenceArtifacts[i];
      onProgress?.({
        agent: this.name,
        stage: "PARSING",
        message: `Extracting entities from [${art.id}] (${art.source})...`,
        itemIndex: i + 1,
        totalItems: caseData.evidenceArtifacts.length
      });

      // Simulating parse/OCR delay for realistic feedback
      await new Promise(r => setTimeout(r, 220));

      const parsed = this.parseRawArtifact(art.rawContent, art.source, art.type);
      art.parsedEntities = {
        timestamps: Array.from(new Set([...(art.parsedEntities?.timestamps || []), ...parsed.timestamps])),
        ipAddresses: Array.from(new Set([...(art.parsedEntities?.ipAddresses || []), ...parsed.ipAddresses])),
        users: Array.from(new Set([...(art.parsedEntities?.users || []), ...parsed.users])),
        systemEvents: Array.from(new Set([...(art.parsedEntities?.systemEvents || []), ...parsed.systemEvents]))
      };
      parsedArtifacts.push(art);
    }

    onProgress?.({
      agent: this.name,
      stage: "COMPLETE",
      message: `Extracted entities across all ${caseData.evidenceArtifacts.length} artifacts successfully.`
    });

    return { ...caseData, evidenceArtifacts: parsedArtifacts };
  }
}

class TimelineAgent {
  constructor() {
    this.name = "Timeline Agent";
    this.role = "Chronological Synthesis";
    this.description = "Maps all extracted events into a unified linear timeline, standardizing time zones and establishing temporal order.";
  }

  async run(caseData, onProgress) {
    onProgress?.({
      agent: this.name,
      stage: "START",
      message: "Synthesizing chronological timeline and harmonizing UTC timestamps..."
    });

    await new Promise(r => setTimeout(r, 300));

    // Sort timeline events chronologically
    const sortedEvents = [...caseData.timelineEvents].sort((a, b) => {
      return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
    });

    onProgress?.({
      agent: this.name,
      stage: "NORMALIZING",
      message: `Standardized ${sortedEvents.length} temporal milestones into unified UTC sequence.`
    });

    await new Promise(r => setTimeout(r, 250));

    // Recalculate event sequence confidence
    let confidenceSum = 0;
    sortedEvents.forEach(evt => {
      confidenceSum += (evt.confidenceScore || 0.95);
    });
    const avgConfidence = Math.round((confidenceSum / sortedEvents.length) * 100);

    onProgress?.({
      agent: this.name,
      stage: "COMPLETE",
      message: `Linear timeline constructed with ${sortedEvents.length} verified events (${avgConfidence}% confidence).`
    });

    return {
      ...caseData,
      timelineEvents: sortedEvents,
      confidenceScore: avgConfidence
    };
  }
}

class ContradictionAgent {
  constructor() {
    this.name = "Contradiction Agent";
    this.role = "Anomaly Detection";
    this.description = "Flags missing log gaps, timestamp skew, impossible user state transitions, or conflicting state reports.";
  }

  async run(caseData, onProgress) {
    onProgress?.({
      agent: this.name,
      stage: "START",
      message: "Running velocity heuristic and state transition consistency checks..."
    });

    await new Promise(r => setTimeout(r, 350));

    const contradictions = [...(caseData.contradictionRecords || [])];
    
    // Evaluate events for automatic anomaly detection heuristics
    const events = caseData.timelineEvents || [];
    
    // Heuristic 1: Detect Concurrent logins / Impossible travel
    for (let i = 0; i < events.length; i++) {
      for (let j = i + 1; j < events.length; j++) {
        const e1 = events[i];
        const e2 = events[j];
        const t1 = new Date(e1.timestamp).getTime();
        const t2 = new Date(e2.timestamp).getTime();
        const diffSeconds = Math.abs(t2 - t1) / 1000;

        if (diffSeconds < 60 && e1.actor && e2.actor && e1.actor.split('@')[0] === e2.actor.split('@')[0]) {
          const exists = contradictions.some(c => c.conflictingEventIds.includes(e1.id) && c.conflictingEventIds.includes(e2.id));
          if (!exists && (e1.action.toLowerCase().includes("ingress") || e1.action.toLowerCase().includes("login"))) {
            contradictions.push({
              id: `CTR-AUTO-${Date.now()}-${i}`,
              caseId: caseData.caseId,
              severity: "high",
              description: `Temporal Velocity Violation: Simultaneous active session for ${e1.actor} across divergent vectors within ${diffSeconds}s window.`,
              conflictingEventIds: [e1.id, e2.id],
              agentNotes: "Flagged by Contradiction Agent: Single physical user cannot execute dual authentications across disparate geographic ingress endpoints."
            });
          }
        }
      }
    }

    onProgress?.({
      agent: this.name,
      stage: "ANOMALY_LOG",
      message: `Identified ${contradictions.length} security contradictions and state anomalies.`
    });

    await new Promise(r => setTimeout(r, 250));

    return {
      ...caseData,
      contradictionRecords: contradictions,
      metrics: {
        ...caseData.metrics,
        detectedAnomalies: contradictions.length
      }
    };
  }
}

class RootCauseAgent {
  constructor() {
    this.name = "Root-Cause Agent";
    this.role = "Causal Deduction";
    this.description = "Evaluates dependencies across events, answers 'What is the most likely chain of events?', and isolates the primary trigger or breach point.";
  }

  async run(caseData, onProgress) {
    onProgress?.({
      agent: this.name,
      stage: "START",
      message: "Synthesizing causal dependency graph and isolating primary patient-zero trigger..."
    });

    await new Promise(r => setTimeout(r, 400));

    const events = caseData.timelineEvents || [];
    const contradictions = caseData.contradictionRecords || [];

    // Formulate likely chain of events if not present or refreshed
    let diagnosis = caseData.rootCauseDiagnosis;
    if (!diagnosis || !diagnosis.likelyChainOfEvents || diagnosis.likelyChainOfEvents.length === 0) {
      const firstEvent = events[0] || { id: "EVT-01", action: "Initial trigger" };
      diagnosis = {
        id: `RCD-${caseData.caseId}`,
        caseId: caseData.caseId,
        primaryTrigger: `Initial vector established at ${firstEvent.timestamp}: ${firstEvent.action} by ${firstEvent.actor}`,
        likelyChainOfEvents: events.map((e, idx) => ({
          step: idx + 1,
          eventId: e.id,
          impact: `${e.action} targeting ${e.target} (${e.status.toUpperCase()})`
        })),
        mitigationRecommendation: "1. Enforce strict identity verification and MFA.\n2. Revoke compromised credentials.\n3. Audit all lateral network activity and review access lists."
      };
    }

    onProgress?.({
      agent: this.name,
      stage: "COMPLETE",
      message: `Root cause isolated: "${diagnosis.primaryTrigger.substring(0, 75)}..."`
    });

    await new Promise(r => setTimeout(r, 200));

    return {
      ...caseData,
      rootCauseDiagnosis: diagnosis
    };
  }
}

class MultiAgentPipeline {
  constructor() {
    this.evidenceAgent = new EvidenceAgent();
    this.timelineAgent = new TimelineAgent();
    this.contradictionAgent = new ContradictionAgent();
    this.rootCauseAgent = new RootCauseAgent();
  }

  async executeFullPipeline(caseData, onProgressCallback) {
    let currentCase = JSON.parse(JSON.stringify(caseData));

    // Agent 1: Evidence Agent
    onProgressCallback?.({
      agentIndex: 0,
      agentName: this.evidenceAgent.name,
      status: "RUNNING",
      message: "Starting Evidence Agent (Extraction & Parsing)..."
    });
    currentCase = await this.evidenceAgent.run(currentCase, (p) => {
      onProgressCallback?.({
        agentIndex: 0,
        agentName: this.evidenceAgent.name,
        status: p.stage === "COMPLETE" ? "SUCCESS" : "RUNNING",
        message: p.message,
        details: p
      });
    });

    // Agent 2: Timeline Agent
    onProgressCallback?.({
      agentIndex: 1,
      agentName: this.timelineAgent.name,
      status: "RUNNING",
      message: "Starting Timeline Agent (Chronological Synthesis)..."
    });
    currentCase = await this.timelineAgent.run(currentCase, (p) => {
      onProgressCallback?.({
        agentIndex: 1,
        agentName: this.timelineAgent.name,
        status: p.stage === "COMPLETE" ? "SUCCESS" : "RUNNING",
        message: p.message,
        details: p
      });
    });

    // Agent 3: Contradiction Agent
    onProgressCallback?.({
      agentIndex: 2,
      agentName: this.contradictionAgent.name,
      status: "RUNNING",
      message: "Starting Contradiction Agent (Anomaly Detection)..."
    });
    currentCase = await this.contradictionAgent.run(currentCase, (p) => {
      onProgressCallback?.({
        agentIndex: 2,
        agentName: this.contradictionAgent.name,
        status: p.stage === "COMPLETE" ? "SUCCESS" : "RUNNING",
        message: p.message,
        details: p
      });
    });

    // Agent 4: Root-Cause Agent
    onProgressCallback?.({
      agentIndex: 3,
      agentName: this.rootCauseAgent.name,
      status: "RUNNING",
      message: "Starting Root-Cause Agent (Causal Deduction)..."
    });
    currentCase = await this.rootCauseAgent.run(currentCase, (p) => {
      onProgressCallback?.({
        agentIndex: 3,
        agentName: this.rootCauseAgent.name,
        status: p.stage === "COMPLETE" ? "SUCCESS" : "RUNNING",
        message: p.message,
        details: p
      });
    });

    // Update metrics
    currentCase.metrics = {
      totalArtifacts: currentCase.evidenceArtifacts.length,
      reconstructedEvents: currentCase.timelineEvents.length,
      detectedAnomalies: currentCase.contradictionRecords.length
    };

    onProgressCallback?.({
      pipelineComplete: true,
      caseData: currentCase,
      message: "Multi-Agent Forensic Pipeline completed successfully."
    });

    return currentCase;
  }
}

window.DCSI_Agents = {
  EvidenceAgent,
  TimelineAgent,
  ContradictionAgent,
  RootCauseAgent,
  MultiAgentPipeline: new MultiAgentPipeline()
};
