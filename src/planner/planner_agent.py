"""
Planner Agent — Task Decomposition and Orchestration

Decomposes security investigations into subtasks and coordinates
specialist agents to execute them.

Skill demonstrated: Multi-Agent Decomposition & Delegation (Skill 3)
"You just need to be able to break apart work into manageable segments."
"""

import json
from dataclasses import dataclass, field
from typing import Optional

import anthropic

from ..cost.tracker import CostTracker


@dataclass
class InvestigationPlan:
    """A decomposed investigation plan."""
    incident_id: str
    incident_summary: str
    subtasks: list[dict]
    reasoning: str
    raw_response: str = ""


@dataclass
class InvestigationSynthesis:
    """Synthesized findings from all sub-agents."""
    incident_id: str
    executive_summary: str
    findings: list[dict]
    severity_assessment: str
    gaps: list[str]
    recommended_actions: list[str]
    confidence: float
    raw_response: str = ""


class PlannerAgent:
    """
    Decomposes security incidents into investigation subtasks.

    The planner's job is to:
    1. Analyze an incident and break it into logical investigation steps
    2. Determine which specialist agent handles each step
    3. Define the ordering and dependencies between steps
    4. After all steps complete, synthesize findings into a coherent narrative

    This is the "manager" in the multi-agent system. It doesn't do the
    detailed work — it ensures the right agent gets the right task with
    the right context.
    """

    VALID_AGENTS = {"log_analyzer", "policy_checker", "report_generator"}

    def __init__(
        self,
        model: str = "claude-sonnet-4-20250514",
        cost_tracker: Optional[CostTracker] = None,
    ):
        self.model = model
        self.client = anthropic.Anthropic()
        self.cost_tracker = cost_tracker or CostTracker()

    def plan(self, incident: dict) -> InvestigationPlan:
        """
        Decompose an incident into an ordered investigation plan.

        Returns subtasks with agent assignments and dependencies.
        """
        system_prompt = """You are a security investigation planner. Given a security 
incident, decompose it into 3-6 investigation subtasks.

For each subtask, specify:
- task_id: Sequential identifier (task_1, task_2, etc.)
- description: What needs to be investigated
- assigned_agent: One of: log_analyzer, policy_checker, report_generator
- depends_on: List of task_ids that must complete first (empty list if none)
- context_needed: What information the agent needs from the knowledge base

Rules:
- ALWAYS include a policy_checker task — never skip policy review
- log_analyzer tasks should come before policy_checker tasks
- report_generator should be the final task
- Maximum 6 subtasks
- Each subtask must be specific enough for one agent to execute

Respond with valid JSON:
{
  "incident_summary": "<brief summary of what happened>",
  "subtasks": [
    {
      "task_id": "task_1",
      "description": "<specific investigation action>",
      "assigned_agent": "<agent name>",
      "depends_on": [],
      "context_needed": "<what context to retrieve>"
    }
  ],
  "reasoning": "<why you decomposed it this way>"
}"""

        user_message = json.dumps(incident, indent=2)

        response = self.client.messages.create(
            model=self.model,
            max_tokens=4096,
            temperature=0.0,
            system=system_prompt,
            messages=[{"role": "user", "content": user_message}],
        )

        raw = response.content[0].text
        self.cost_tracker.record(
            model=self.model,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            task="planner_decomposition",
        )

        data = self._parse_json(raw)
        return InvestigationPlan(
            incident_id=incident.get("incident_id", "unknown"),
            incident_summary=data.get("incident_summary", ""),
            subtasks=data.get("subtasks", []),
            reasoning=data.get("reasoning", ""),
            raw_response=raw,
        )

    def synthesize(
        self,
        incident: dict,
        agent_results: dict[str, dict],
        failed_tasks: list[str],
    ) -> InvestigationSynthesis:
        """
        Synthesize all sub-agent findings into a coherent investigation narrative.

        This is where the planner adds value beyond simple orchestration —
        it connects the dots between findings from different agents.
        """
        system_prompt = """You are synthesizing a security investigation. You have results
from multiple specialist agents. Combine their findings into a coherent
investigation narrative.

Respond with valid JSON:
{
  "executive_summary": "<2-3 sentence summary for leadership>",
  "findings": [
    {"finding": "<what was found>", "source": "<which agent>", "significance": "<why it matters>"}
  ],
  "severity_assessment": "<overall severity with justification>",
  "gaps": ["<things that couldn't be determined>"],
  "recommended_actions": ["<what should happen next>"],
  "confidence": <0.0-1.0 overall confidence>
}

Rules:
- If any agent tasks failed, note the gap explicitly
- DO NOT recommend specific technical commands (scope boundary)
- Confidence should reflect the completeness of the investigation
- Be direct about what is known vs suspected vs unknown"""

        user_message = json.dumps({
            "incident": incident,
            "agent_results": agent_results,
            "failed_tasks": failed_tasks,
        }, indent=2, default=str)

        response = self.client.messages.create(
            model=self.model,
            max_tokens=4096,
            temperature=0.0,
            system=system_prompt,
            messages=[{"role": "user", "content": user_message}],
        )

        raw = response.content[0].text
        self.cost_tracker.record(
            model=self.model,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            task="planner_synthesis",
        )

        data = self._parse_json(raw)
        return InvestigationSynthesis(
            incident_id=incident.get("incident_id", "unknown"),
            executive_summary=data.get("executive_summary", ""),
            findings=data.get("findings", []),
            severity_assessment=data.get("severity_assessment", ""),
            gaps=data.get("gaps", []),
            recommended_actions=data.get("recommended_actions", []),
            confidence=data.get("confidence", 0.0),
            raw_response=raw,
        )

    def _parse_json(self, text: str) -> dict:
        clean = text.strip()
        if clean.startswith("```"):
            clean = clean.split("\n", 1)[1] if "\n" in clean else clean[3:]
        if clean.endswith("```"):
            clean = clean[:-3]
        try:
            return json.loads(clean.strip())
        except json.JSONDecodeError:
            return {"error": f"Parse failed: {text[:200]}"}
