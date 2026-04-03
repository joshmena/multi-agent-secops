"""
Specialist Sub-Agents

Each agent handles one type of investigation subtask.
They receive only the context they need (least privilege for context).
"""

import json
from typing import Optional

import anthropic

from ..cost.tracker import CostTracker


class BaseAgent:
    """Base class for specialist agents."""

    def __init__(
        self,
        model: str = "claude-haiku-4-5-20251001",
        cost_tracker: Optional[CostTracker] = None,
    ):
        self.model = model
        self.client = anthropic.Anthropic()
        self.cost_tracker = cost_tracker or CostTracker()

    def _call(self, system: str, user_msg: str, task_name: str) -> dict:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=2048,
            temperature=0.0,
            system=system,
            messages=[{"role": "user", "content": user_msg}],
        )
        raw = response.content[0].text
        self.cost_tracker.record(
            model=self.model,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            task=task_name,
        )
        return self._parse_json(raw)

    def _parse_json(self, text: str) -> dict:
        clean = text.strip()
        if clean.startswith("```"):
            clean = clean.split("\n", 1)[1] if "\n" in clean else clean[3:]
        if clean.endswith("```"):
            clean = clean[:-3]
        try:
            return json.loads(clean.strip())
        except json.JSONDecodeError:
            return {"error": f"Parse failed", "raw": text[:300]}


class LogAnalyzerAgent(BaseAgent):
    """
    Analyzes log data to extract timeline, IOCs, and anomalies.
    Uses the cheaper Haiku model — log analysis is high-volume, pattern-based work.
    """

    def analyze(self, task_description: str, log_data: str, context: str = "") -> dict:
        system = """You are a security log analyst. Analyze the provided log data and extract:
- Timeline of events (chronological)
- IOCs (IP addresses, domains, hashes, file paths, user accounts)
- Anomalies (deviations from normal patterns)

Respond with valid JSON:
{
  "timeline": [{"timestamp": "...", "event": "...", "significance": "high/medium/low"}],
  "iocs": [{"type": "ip/domain/hash/file/account", "value": "...", "context": "..."}],
  "anomalies": [{"description": "...", "evidence": "...", "risk_level": "high/medium/low"}],
  "confidence": 0.0-1.0,
  "summary": "2-3 sentence summary"
}"""

        user_msg = f"Task: {task_description}\n\nLog Data:\n{log_data}"
        if context:
            user_msg += f"\n\nRelevant Context:\n{context}"

        return self._call(system, user_msg, "log_analysis")


class PolicyCheckerAgent(BaseAgent):
    """
    Checks findings against security policies.
    Critical for compliance — must always run in the investigation pipeline.
    """

    def check(self, task_description: str, findings: str, policy_context: str) -> dict:
        system = """You are a security policy compliance checker. Given investigation findings
and relevant security policies, identify:
- Policy violations
- Applicable policy references
- Compliance impact

Respond with valid JSON:
{
  "violations": [
    {"policy": "...", "section": "...", "violation": "...", "severity": "critical/high/medium/low"}
  ],
  "relevant_policies": [{"policy": "...", "section": "...", "relevance": "..."}],
  "compliance_impact": "description of compliance implications",
  "remediation_required": true/false,
  "confidence": 0.0-1.0,
  "summary": "2-3 sentence summary"
}

Rules:
- Reference specific policy sections, not vague statements
- DO NOT recommend specific technical fixes (scope boundary)
- Flag if policies are insufficient for the situation"""

        user_msg = (
            f"Task: {task_description}\n\n"
            f"Investigation Findings:\n{findings}\n\n"
            f"Applicable Policies:\n{policy_context}"
        )
        return self._call(system, user_msg, "policy_check")


class ReportGeneratorAgent(BaseAgent):
    """
    Generates the final investigation report.
    Uses Sonnet for higher quality output on this critical deliverable.
    """

    def __init__(self, cost_tracker: Optional[CostTracker] = None):
        super().__init__(
            model="claude-sonnet-4-20250514",
            cost_tracker=cost_tracker,
        )

    def generate(self, synthesis: dict, all_findings: dict) -> dict:
        system = """You are generating a formal security investigation report.
Produce a structured report suitable for security leadership review.

Respond with valid JSON:
{
  "title": "Investigation Report: <incident type>",
  "executive_summary": "3-5 sentences for leadership",
  "incident_details": {"description": "...", "detection_time": "...", "affected_systems": [...]},
  "timeline": [{"time": "...", "event": "...", "significance": "..."}],
  "findings": [{"finding": "...", "evidence": "...", "impact": "..."}],
  "policy_violations": [{"policy": "...", "violation": "...", "severity": "..."}],
  "severity_assessment": {"level": "critical/high/medium/low", "justification": "..."},
  "recommended_actions": [{"action": "...", "priority": "immediate/short-term/long-term", "owner": "..."}],
  "investigation_gaps": ["things we couldn't determine"],
  "confidence": 0.0-1.0
}

Rules:
- Write for a CISO audience: clear, direct, actionable
- Recommended actions should be strategic, not specific commands
- Be explicit about what is confirmed vs suspected
- Note any gaps in the investigation"""

        user_msg = json.dumps({
            "synthesis": synthesis,
            "agent_findings": all_findings,
        }, indent=2, default=str)

        return self._call(system, user_msg, "report_generation")
