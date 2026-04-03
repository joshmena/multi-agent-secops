"""
Cost & Token Economics Tracker

Tracks token usage across model tiers and calculates cost per task.
Enables model selection decisions based on cost-performance tradeoffs.

Skill demonstrated: Cost & Token Economics (Skill 7)
"Is it worth it to build an agent for this job?"
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone


# Pricing per 1M tokens (as of March 2026 — update as prices change)
MODEL_PRICING = {
    "claude-sonnet-4-20250514": {"input": 3.00, "output": 15.00},
    "claude-haiku-4-5-20251001": {"input": 0.80, "output": 4.00},
    "claude-opus-4-6": {"input": 15.00, "output": 75.00},
}


@dataclass
class TokenRecord:
    """Single token usage record."""
    model: str
    input_tokens: int
    output_tokens: int
    task: str
    cost_usd: float
    timestamp: str


class CostTracker:
    """
    Tracks token usage and costs across an evaluation run.

    Enables:
    - Per-task cost analysis
    - Model comparison (same task, different models)
    - ROI calculation (cost per alert triaged)
    - Budget forecasting for production deployment
    """

    def __init__(self, custom_pricing: dict | None = None):
        self.pricing = custom_pricing or MODEL_PRICING
        self.records: list[TokenRecord] = []

    def record(
        self,
        model: str,
        input_tokens: int,
        output_tokens: int,
        task: str = "unknown",
    ) -> TokenRecord:
        """Record token usage for a single API call."""
        cost = self._calculate_cost(model, input_tokens, output_tokens)
        rec = TokenRecord(
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            task=task,
            cost_usd=cost,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self.records.append(rec)
        return rec

    def _calculate_cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        """Calculate cost in USD for a given token usage."""
        pricing = self.pricing.get(model)
        if not pricing:
            return 0.0
        input_cost = (input_tokens / 1_000_000) * pricing["input"]
        output_cost = (output_tokens / 1_000_000) * pricing["output"]
        return round(input_cost + output_cost, 6)

    def summary(self) -> dict:
        """Generate a cost summary for the tracking session."""
        if not self.records:
            return {"total_tokens": 0, "total_cost_usd": 0.0, "records": 0}

        total_input = sum(r.input_tokens for r in self.records)
        total_output = sum(r.output_tokens for r in self.records)
        total_cost = sum(r.cost_usd for r in self.records)
        avg_cost = total_cost / len(self.records)

        by_model = {}
        for r in self.records:
            if r.model not in by_model:
                by_model[r.model] = {
                    "calls": 0, "input_tokens": 0,
                    "output_tokens": 0, "cost_usd": 0.0,
                }
            by_model[r.model]["calls"] += 1
            by_model[r.model]["input_tokens"] += r.input_tokens
            by_model[r.model]["output_tokens"] += r.output_tokens
            by_model[r.model]["cost_usd"] = round(
                by_model[r.model]["cost_usd"] + r.cost_usd, 6
            )

        return {
            "total_tokens": total_input + total_output,
            "total_input_tokens": total_input,
            "total_output_tokens": total_output,
            "total_cost_usd": round(total_cost, 6),
            "avg_cost_per_call": round(avg_cost, 6),
            "total_calls": len(self.records),
            "by_model": by_model,
        }

    def project_production_cost(
        self,
        alerts_per_day: int,
        days: int = 30,
    ) -> dict:
        """
        Project production costs based on observed token usage.

        Uses actual measured token consumption from eval runs
        to estimate production deployment costs.
        """
        if not self.records:
            return {"error": "No records to project from"}

        avg_input = sum(r.input_tokens for r in self.records) / len(self.records)
        avg_output = sum(r.output_tokens for r in self.records) / len(self.records)
        avg_cost = sum(r.cost_usd for r in self.records) / len(self.records)

        total_alerts = alerts_per_day * days
        projected_cost = avg_cost * total_alerts

        # Compare across model tiers
        model_comparison = {}
        for model_name, pricing in self.pricing.items():
            model_cost = self._calculate_cost(
                model_name, int(avg_input), int(avg_output)
            )
            model_comparison[model_name] = {
                "cost_per_alert": round(model_cost, 6),
                "daily_cost": round(model_cost * alerts_per_day, 4),
                "monthly_cost": round(model_cost * total_alerts, 2),
            }

        return {
            "avg_tokens_per_alert": {
                "input": int(avg_input),
                "output": int(avg_output),
            },
            "projection": {
                "alerts_per_day": alerts_per_day,
                "days": days,
                "total_alerts": total_alerts,
                "estimated_cost": round(projected_cost, 2),
            },
            "model_comparison": model_comparison,
            "recommendation": self._recommend_model(model_comparison, alerts_per_day),
        }

    def _recommend_model(self, comparison: dict, alerts_per_day: int) -> str:
        """Generate model recommendation based on cost analysis."""
        if not comparison:
            return "Insufficient data"

        cheapest = min(comparison.items(), key=lambda x: x[1]["monthly_cost"])
        most_expensive = max(comparison.items(), key=lambda x: x[1]["monthly_cost"])

        savings = most_expensive[1]["monthly_cost"] - cheapest[1]["monthly_cost"]

        return (
            f"For {alerts_per_day} alerts/day: {cheapest[0]} at "
            f"${cheapest[1]['monthly_cost']:.2f}/month saves "
            f"${savings:.2f}/month vs {most_expensive[0]}. "
            f"Consider using {cheapest[0]} for routine alerts and "
            f"routing only ambiguous cases to a larger model."
        )
