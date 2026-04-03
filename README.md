# Multi-Agent SecOps

A multi-agent system for security incident investigation. A planner agent decomposes incidents into subtasks, delegates to specialist agents, and synthesizes findings into an actionable investigation report — all backed by a structured knowledge base.

## What This Is

A working multi-agent security operations system that demonstrates how to decompose complex security investigations into manageable, delegatable subtasks. The system coordinates three specialist agents through a planner/orchestrator pattern, with each agent receiving scoped context from a policy knowledge base.

| Component | What It Proves |
|-----------|----------------|
| `src/planner/planner_agent.py` | Multi-agent decomposition — breaks incidents into subtasks with dependencies |
| `src/planner/orchestrator.py` | Delegation and coordination — executes subtasks in dependency order, handles failures |
| `src/agents/specialists.py` | Agent specialization — log analyzer (Haiku), policy checker (Haiku), report generator (Sonnet) |
| `src/context/knowledge_base.py` | Context architecture — scoped retrieval so each agent gets only relevant policy context |
| `src/cost/tracker.py` | Token economics — tracks cost across model tiers with production projections |
| `specs/system_spec.yaml` | Formal system specification — complete behavioral contract for the multi-agent system |

## Architecture

```
                    ┌─────────────────────┐
                    │   Planner Agent      │
                    │   (Sonnet)           │
                    │   - Decompose        │
                    │   - Assign           │
                    │   - Synthesize       │
                    └──────┬──────────────┘
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
    ┌─────────────┐ ┌────────────┐ ┌─────────────┐
    │Log Analyzer │ │  Policy    │ │  Report     │
    │  (Haiku)    │ │  Checker   │ │  Generator  │
    │             │ │  (Haiku)   │ │  (Sonnet)   │
    └──────┬──────┘ └─────┬──────┘ └─────────────┘
           │              │
           └──────┬───────┘
                  ▼
         ┌────────────────┐
         │ Knowledge Base │
         │ (Scoped RAG)   │
         │ - Policies     │
         │ - Compliance   │
         │ - Procedures   │
         │ - Assets       │
         └────────────────┘
```

**Key design decisions:**
- **Model routing by task complexity**: Haiku for pattern-based work (log analysis, policy lookup), Sonnet for reasoning-heavy work (planning, report writing). This cuts costs while maintaining quality where it matters.
- **Least-privilege context**: Each agent receives only the knowledge base sections relevant to its role. The log analyzer doesn't see compliance frameworks; the policy checker doesn't see asset inventory details.
- **Dependency-ordered execution**: Subtasks run in topological order based on declared dependencies. Log analysis runs before policy checking because the policy checker needs findings to check against.
- **Graceful degradation**: If a subtask fails, the investigation continues. Gaps are noted in the final report rather than killing the entire workflow.

## Quick Start

```bash
# Install
git clone https://github.com/joshmena/multi-agent-secops.git
cd multi-agent-secops
pip install -e .

# Set API key
export ANTHROPIC_API_KEY=your-key-here

# Run an investigation
python -m examples.run_investigation                    # Data exfiltration incident
python -m examples.run_investigation --incident 2       # Unauthorized admin account
python -m examples.run_investigation --incident 3       # Ransomware detection

# Project production costs
python -m examples.run_investigation --project-cost 100

# Save results
python -m examples.run_investigation --output results.json
```

## Sample Incidents

1. **Data exfiltration via personal cloud storage** — Employee transferring confidential files to Dropbox/Google Drive after submitting resignation
2. **Unauthorized admin account creation** — New Domain Admin account created at 2:30 AM from foreign IP with no change ticket
3. **Ransomware activity** — Rapid file encryption on finance workstation with Tor C2 beacon and lateral movement

## Context Architecture

The knowledge base implements a simplified version of production RAG patterns:

- **Chunking**: Documents are split into sections with keyword metadata
- **Scoped retrieval**: Agent role determines which document types are searchable
- **Relevance scoring**: Keyword-based ranking (production would use embeddings)
- **Context window management**: Results are truncated to fit agent token budgets

Built-in policy corpus includes access control policies, data protection rules, incident response procedures, compliance framework mappings (SOC 2, NIST CSF), and asset inventory.

## Cost Economics

The system tracks actual token usage across all agents and projects production costs:

```
Cost Summary:
  Planner (Sonnet):    2 calls, $0.0180
  Log Analyzer (Haiku): 1 call,  $0.0014
  Policy Checker (Haiku): 1 call, $0.0016
  Report Generator (Sonnet): 1 call, $0.0095
  Total: $0.0305 per investigation

  Production projection (100 investigations/day, 30 days):
    All Sonnet: $285.00/month
    Haiku + Sonnet routing: $91.50/month (68% savings)
```

## License

MIT

## Author

Josh Mena — [LinkedIn](https://linkedin.com/in/joshmena) · [GitHub](https://github.com/joshmena)
