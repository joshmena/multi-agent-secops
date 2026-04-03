"""
Investigation Orchestrator

Coordinates the full investigation workflow: planner decomposes the incident,
specialist agents execute subtasks, planner synthesizes, report is generated.

This is where multi-agent decomposition meets context architecture —
each agent gets scoped context from the knowledge base.

Demonstrates: Skill 3 (Multi-Agent Decomposition) + Skill 6 (Context Architecture)
"""

import json
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

from ..planner.planner_agent import PlannerAgent
from ..agents.specialists import LogAnalyzerAgent, PolicyCheckerAgent, ReportGeneratorAgent
from ..context.knowledge_base import KnowledgeBase
from ..cost.tracker import CostTracker


@dataclass
class InvestigationResult:
    """Complete result of a multi-agent investigation."""
    incident_id: str
    status: str  # "completed", "partial", "failed"
    plan: dict
    agent_results: dict
    synthesis: dict
    report: dict
    failed_tasks: list
    total_agent_calls: int
    duration_seconds: float
    cost_summary: dict

    def to_dict(self) -> dict:
        return asdict(self)


class Orchestrator:
    """
    Orchestrates multi-agent security investigations.

    Workflow:
    1. Planner decomposes the incident into subtasks
    2. Subtasks are executed in dependency order
    3. Each agent gets scoped context from the knowledge base
    4. Planner synthesizes all findings
    5. Report generator produces the final deliverable

    Error handling:
    - Individual subtask failures are logged but don't stop the investigation
    - Failed tasks are noted as gaps in the final report
    - Total agent calls are capped to prevent runaway costs
    """

    MAX_AGENT_CALLS = 10

    def __init__(self, cost_tracker: Optional[CostTracker] = None):
        self.cost_tracker = cost_tracker or CostTracker()
        self.knowledge_base = KnowledgeBase()
        self.planner = PlannerAgent(cost_tracker=self.cost_tracker)
        self.log_analyzer = LogAnalyzerAgent(cost_tracker=self.cost_tracker)
        self.policy_checker = PolicyCheckerAgent(cost_tracker=self.cost_tracker)
        self.report_generator = ReportGeneratorAgent(cost_tracker=self.cost_tracker)

    def investigate(self, incident: dict) -> InvestigationResult:
        """
        Run a complete multi-agent investigation.

        Args:
            incident: Dict with incident_id, description, log_data, and metadata.
        """
        start_time = time.time()
        agent_calls = 0
        agent_results = {}
        failed_tasks = []

        print(f"\n{'='*60}")
        print(f"INVESTIGATION: {incident.get('incident_id', 'unknown')}")
        print(f"{'='*60}")

        # Step 1: Planner decomposes the incident
        print("\n[Planner] Decomposing incident into subtasks...")
        plan = self.planner.plan(incident)
        agent_calls += 1
        print(f"  Created {len(plan.subtasks)} subtasks")

        for task in plan.subtasks:
            print(f"  - {task['task_id']}: {task['description'][:60]}... -> {task['assigned_agent']}")

        # Step 2: Execute subtasks in dependency order
        completed_tasks = set()
        for task in self._resolve_execution_order(plan.subtasks):
            if agent_calls >= self.MAX_AGENT_CALLS:
                print(f"\n[Warning] Agent call limit ({self.MAX_AGENT_CALLS}) reached. Stopping subtasks.")
                failed_tasks.append(task["task_id"])
                continue

            # Check dependencies
            deps = task.get("depends_on", [])
            unmet = [d for d in deps if d not in completed_tasks]
            if unmet:
                print(f"\n[{task['task_id']}] Skipping — unmet dependencies: {unmet}")
                failed_tasks.append(task["task_id"])
                continue

            print(f"\n[{task['assigned_agent']}] Executing: {task['description'][:60]}...")

            try:
                result = self._execute_subtask(task, incident, agent_results)
                agent_results[task["task_id"]] = result
                completed_tasks.add(task["task_id"])
                agent_calls += 1
                confidence = result.get("confidence", "N/A")
                print(f"  Done (confidence: {confidence})")
            except Exception as e:
                print(f"  FAILED: {e}")
                failed_tasks.append(task["task_id"])
                agent_results[task["task_id"]] = {"error": str(e)}

        # Step 3: Planner synthesizes findings
        print("\n[Planner] Synthesizing findings...")
        synthesis = self.planner.synthesize(incident, agent_results, failed_tasks)
        agent_calls += 1
        print(f"  Severity: {synthesis.severity_assessment}")
        print(f"  Confidence: {synthesis.confidence}")

        # Step 4: Generate report
        print("\n[Report Generator] Producing final report...")
        if agent_calls < self.MAX_AGENT_CALLS:
            report = self.report_generator.generate(
                synthesis=asdict(synthesis),
                all_findings=agent_results,
            )
            agent_calls += 1
        else:
            report = {"error": "Agent call limit reached before report generation"}

        duration = time.time() - start_time
        cost_summary = self.cost_tracker.summary()

        status = "completed"
        if failed_tasks:
            status = "partial" if agent_results else "failed"

        result = InvestigationResult(
            incident_id=incident.get("incident_id", "unknown"),
            status=status,
            plan=asdict(plan),
            agent_results=agent_results,
            synthesis=asdict(synthesis),
            report=report,
            failed_tasks=failed_tasks,
            total_agent_calls=agent_calls,
            duration_seconds=duration,
            cost_summary=cost_summary,
        )

        self._print_summary(result)
        return result

    def _execute_subtask(
        self,
        task: dict,
        incident: dict,
        prior_results: dict,
    ) -> dict:
        """Execute a single subtask with appropriate context."""
        agent_name = task["assigned_agent"]
        description = task["description"]
        context_query = task.get("context_needed", description)

        if agent_name == "log_analyzer":
            context = self.knowledge_base.get_context_for_agent(
                "log_analyzer", context_query
            )
            return self.log_analyzer.analyze(
                task_description=description,
                log_data=incident.get("log_data", "No log data provided"),
                context=context,
            )

        elif agent_name == "policy_checker":
            # Policy checker gets findings from prior agents + policy context
            findings_summary = json.dumps(
                {k: v for k, v in prior_results.items() if "error" not in v},
                indent=2, default=str,
            )
            policy_context = self.knowledge_base.get_context_for_agent(
                "policy_checker", context_query
            )
            return self.policy_checker.check(
                task_description=description,
                findings=findings_summary,
                policy_context=policy_context,
            )

        elif agent_name == "report_generator":
            return self.report_generator.generate(
                synthesis=prior_results,
                all_findings=prior_results,
            )

        else:
            raise ValueError(f"Unknown agent: {agent_name}")

    def _resolve_execution_order(self, subtasks: list[dict]) -> list[dict]:
        """
        Topological sort of subtasks based on dependencies.

        Ensures tasks execute only after their dependencies complete.
        This is the mechanical version of "what order do I assign work in."
        """
        task_map = {t["task_id"]: t for t in subtasks}
        visited = set()
        order = []

        def visit(task_id):
            if task_id in visited:
                return
            visited.add(task_id)
            task = task_map.get(task_id)
            if not task:
                return
            for dep in task.get("depends_on", []):
                visit(dep)
            order.append(task)

        for task in subtasks:
            visit(task["task_id"])

        return order

    def _print_summary(self, result: InvestigationResult):
        """Print investigation summary."""
        print(f"\n{'='*60}")
        print(f"INVESTIGATION COMPLETE")
        print(f"{'='*60}")
        print(f"Status:       {result.status}")
        print(f"Agent calls:  {result.total_agent_calls}")
        print(f"Duration:     {result.duration_seconds:.1f}s")
        print(f"Failed tasks: {result.failed_tasks or 'None'}")

        cost = result.cost_summary
        print(f"\nCost:")
        print(f"  Total tokens: {cost.get('total_tokens', 0):,}")
        print(f"  Total cost:   ${cost.get('total_cost_usd', 0):.4f}")
        if cost.get("by_model"):
            for model, data in cost["by_model"].items():
                short_name = model.split("-")[1] if "-" in model else model
                print(f"  {short_name}: {data['calls']} calls, ${data['cost_usd']:.4f}")
        print(f"{'='*60}\n")
