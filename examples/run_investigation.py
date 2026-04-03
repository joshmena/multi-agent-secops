#!/usr/bin/env python3
"""
Run a multi-agent security investigation.

Usage:
    python -m examples.run_investigation                    # Run sample incident
    python -m examples.run_investigation --incident 2       # Run incident #2
    python -m examples.run_investigation --project-cost 100 # Project costs for 100 investigations/day
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.planner.orchestrator import Orchestrator
from src.cost.tracker import CostTracker


SAMPLE_INCIDENTS = [
    {
        "incident_id": "INC-2026-0042",
        "description": (
            "Suspicious data transfer detected from engineering workstation to personal "
            "cloud storage. DLP alert triggered for multiple transfers over the past week."
        ),
        "log_data": (
            "[2026-03-14 09:15:22] DLP: Outbound transfer 120MB from ENG-WS-042 to dropbox.com\n"
            "[2026-03-14 09:15:23] DLP: File match: architecture_review_v3.pdf (Confidential)\n"
            "[2026-03-14 14:30:11] DLP: Outbound transfer 340MB from ENG-WS-042 to dropbox.com\n"
            "[2026-03-14 14:30:12] DLP: File match: api_keys_staging.env (Restricted)\n"
            "[2026-03-15 08:45:00] DLP: Outbound transfer 280MB from ENG-WS-042 to drive.google.com/personal\n"
            "[2026-03-15 08:45:01] DLP: File match: customer_export_q1_2026.csv (Restricted)\n"
            "[2026-03-15 08:45:02] IAM: User jdoe last password change: 2025-12-01\n"
            "[2026-03-15 08:45:03] HR: User jdoe submitted resignation effective 2026-04-01\n"
        ),
        "metadata": {
            "affected_user": "jdoe",
            "affected_systems": ["ENG-WS-042"],
            "detection_source": "DLP",
        },
    },
    {
        "incident_id": "INC-2026-0043",
        "description": (
            "New admin account created outside of change management window at 2:30 AM. "
            "No corresponding ServiceNow ticket found. Account immediately granted "
            "Domain Admin privileges."
        ),
        "log_data": (
            "[2026-03-15 02:28:15] IAM: User mike.jones authenticated via VPN from IP 198.51.100.45\n"
            "[2026-03-15 02:28:16] GeoIP: 198.51.100.45 resolves to Bucharest, Romania\n"
            "[2026-03-15 02:28:17] IAM: mike.jones normal location: Miami, FL\n"
            "[2026-03-15 02:30:01] AzureAD: Account created: svc-backup-admin\n"
            "[2026-03-15 02:30:02] AzureAD: Creator: mike.jones\n"
            "[2026-03-15 02:30:15] AzureAD: svc-backup-admin added to group: Domain Admins\n"
            "[2026-03-15 02:30:16] AzureAD: svc-backup-admin added to group: Global Administrators\n"
            "[2026-03-15 02:31:00] ITSM: No change request found for account creation\n"
            "[2026-03-15 02:35:22] AzureAD: svc-backup-admin first login from IP 203.0.113.99\n"
            "[2026-03-15 02:35:23] GeoIP: 203.0.113.99 resolves to Kyiv, Ukraine\n"
            "[2026-03-15 02:36:00] AzureAD: svc-backup-admin accessed Exchange Online admin portal\n"
        ),
        "metadata": {
            "affected_user": "mike.jones",
            "affected_systems": ["Azure AD", "Exchange Online"],
            "detection_source": "IAM",
        },
    },
    {
        "incident_id": "INC-2026-0044",
        "description": (
            "CrowdStrike EDR detected rapid file modification consistent with ransomware "
            "activity on a finance department workstation."
        ),
        "log_data": (
            "[2026-03-15 10:42:00] EDR: Process svchost_update.exe started on WS-FIN-042\n"
            "[2026-03-15 10:42:01] EDR: Process hash: a1b2c3d4e5f6 (not in known-good database)\n"
            "[2026-03-15 10:42:02] EDR: Binary is unsigned, no publisher information\n"
            "[2026-03-15 10:42:15] EDR: File enumeration started in /shares/finance/\n"
            "[2026-03-15 10:42:30] EDR: 500 files renamed to .encrypted extension in 15 seconds\n"
            "[2026-03-15 10:43:00] EDR: 1500 files renamed to .encrypted extension\n"
            "[2026-03-15 10:44:00] EDR: 2847 files renamed total\n"
            "[2026-03-15 10:44:01] EDR: README_RESTORE.txt created in 47 directories\n"
            "[2026-03-15 10:44:05] Network: Outbound connection to 185.220.101.45 (Tor exit node)\n"
            "[2026-03-15 10:44:06] EDR: Lateral movement attempt detected to WS-FIN-043\n"
            "[2026-03-15 10:44:07] EDR: SMB connection attempt from WS-FIN-042 to WS-FIN-043\n"
        ),
        "metadata": {
            "affected_systems": ["WS-FIN-042", "/shares/finance/"],
            "detection_source": "EDR",
        },
    },
]


def main():
    parser = argparse.ArgumentParser(description="Multi-Agent Security Investigation")
    parser.add_argument("--incident", type=int, default=1, choices=[1, 2, 3],
                        help="Which sample incident to investigate (1-3)")
    parser.add_argument("--project-cost", type=int, default=None,
                        help="Project costs for N investigations per day")
    parser.add_argument("--output", default=None, help="Save results to JSON")
    args = parser.parse_args()

    incident = SAMPLE_INCIDENTS[args.incident - 1]
    cost_tracker = CostTracker()
    orchestrator = Orchestrator(cost_tracker=cost_tracker)

    result = orchestrator.investigate(incident)

    if args.project_cost:
        projection = cost_tracker.project_production_cost(
            alerts_per_day=args.project_cost
        )
        print(f"\nCOST PROJECTION: {args.project_cost} investigations/day")
        for model, costs in projection["model_comparison"].items():
            print(f"  {model}: ${costs['monthly_cost']:.2f}/month")
        print(f"  Recommendation: {projection['recommendation']}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(result.to_dict(), f, indent=2, default=str)
        print(f"\nResults saved to {args.output}")


if __name__ == "__main__":
    main()
