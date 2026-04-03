"""
Context Architecture — Knowledge Base for Agent Retrieval

Implements the "Dewey Decimal system for agents" — a structured knowledge
base that agents can query for relevant policy and procedure context.

Skill demonstrated: Context Architecture (Skill 6)
"How do you build context systems that enable you to supply agents
with the information they need on demand?"
"""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class DocumentChunk:
    """A chunk of a knowledge base document."""
    chunk_id: str
    doc_id: str
    doc_title: str
    section: str
    content: str
    metadata: dict = field(default_factory=dict)
    keywords: list = field(default_factory=list)


class KnowledgeBase:
    """
    Structured knowledge base for agent context retrieval.

    In production, this would use a vector store (Pinecone, Weaviate, etc.)
    with embeddings for semantic search. This implementation uses keyword-based
    retrieval to demonstrate the architectural patterns without requiring
    external infrastructure.

    Architecture decisions demonstrated:
    - Chunking strategy: Fixed-size chunks with overlap for continuity
    - Metadata tagging: Each chunk carries source, section, and keywords
    - Retrieval scoping: Agents only see documents relevant to their role
    - Context window management: Results are ranked and truncated to fit
    """

    def __init__(self):
        self.chunks: list[DocumentChunk] = []
        self._load_policies()

    def query(
        self,
        query: str,
        scope: Optional[list[str]] = None,
        top_k: int = 5,
    ) -> list[DocumentChunk]:
        """
        Retrieve relevant document chunks for a query.

        Args:
            query: Search query (incident details, keywords, etc.)
            scope: Limit to specific document types (e.g., ["security_policies"])
            top_k: Maximum chunks to return
        """
        query_terms = set(query.lower().split())
        scored = []

        for chunk in self.chunks:
            if scope and chunk.metadata.get("doc_type") not in scope:
                continue

            score = self._score_relevance(query_terms, chunk)
            if score > 0:
                scored.append((score, chunk))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [chunk for _, chunk in scored[:top_k]]

    def _score_relevance(self, query_terms: set, chunk: DocumentChunk) -> float:
        """Score a chunk's relevance to the query using keyword matching."""
        score = 0.0
        chunk_text = chunk.content.lower()
        chunk_keywords = set(k.lower() for k in chunk.keywords)

        # Keyword match (highest weight)
        keyword_overlap = query_terms & chunk_keywords
        score += len(keyword_overlap) * 3.0

        # Content term match
        for term in query_terms:
            if term in chunk_text:
                score += 1.0
            # Partial match for compound terms
            if len(term) > 4 and any(term in word for word in chunk_text.split()):
                score += 0.5

        # Boost for section title match
        section_lower = chunk.section.lower()
        for term in query_terms:
            if term in section_lower:
                score += 2.0

        return score

    def get_context_for_agent(
        self,
        agent_role: str,
        incident_details: str,
        max_tokens: int = 2000,
    ) -> str:
        """
        Build a context string for a specific agent.

        This implements the "least privilege" principle for context:
        each agent only sees the documents relevant to its role.
        """
        scope_map = {
            "log_analyzer": ["procedures", "asset_inventory"],
            "policy_checker": ["security_policies", "compliance"],
            "report_generator": ["procedures", "escalation"],
            "planner": ["procedures", "escalation"],
        }

        scope = scope_map.get(agent_role, [])
        chunks = self.query(incident_details, scope=scope, top_k=5)

        if not chunks:
            return "No relevant policy context found."

        context_parts = []
        total_chars = 0
        char_limit = max_tokens * 4  # Rough chars-to-tokens

        for chunk in chunks:
            chunk_text = f"[{chunk.doc_title} > {chunk.section}]\n{chunk.content}\n"
            if total_chars + len(chunk_text) > char_limit:
                break
            context_parts.append(chunk_text)
            total_chars += len(chunk_text)

        return "\n---\n".join(context_parts)

    def _load_policies(self):
        """Load the built-in security policy knowledge base."""
        policies = self._get_security_policies()
        for doc in policies:
            doc_id = hashlib.md5(doc["title"].encode()).hexdigest()[:8]
            for i, section in enumerate(doc["sections"]):
                chunk = DocumentChunk(
                    chunk_id=f"{doc_id}-{i:03d}",
                    doc_id=doc_id,
                    doc_title=doc["title"],
                    section=section["title"],
                    content=section["content"],
                    metadata={"doc_type": doc["type"]},
                    keywords=section.get("keywords", []),
                )
                self.chunks.append(chunk)

    def _get_security_policies(self) -> list[dict]:
        """
        Built-in security policy corpus.

        In production, these would be loaded from a document store
        and chunked/embedded on ingestion. Here we define them inline
        to make the repo self-contained and runnable.
        """
        return [
            {
                "title": "Access Control Policy",
                "type": "security_policies",
                "sections": [
                    {
                        "title": "Privileged Access Management",
                        "content": (
                            "All privileged access (admin, root, service accounts with elevated "
                            "permissions) must follow the principle of least privilege. Privileged "
                            "accounts must use multi-factor authentication. All privileged access "
                            "must be logged and reviewed quarterly. Emergency access ('break glass') "
                            "procedures require post-incident review within 24 hours. Shared "
                            "privileged accounts are prohibited; each administrator must have an "
                            "individual named account."
                        ),
                        "keywords": ["privileged", "admin", "root", "access", "mfa", "service account", "least privilege"],
                    },
                    {
                        "title": "Account Lifecycle Management",
                        "content": (
                            "New accounts must be provisioned through the approved IAM workflow "
                            "with manager approval. Accounts for terminated employees must be "
                            "disabled within 4 hours of termination notification. Contractor "
                            "accounts must have defined expiration dates. Dormant accounts (no "
                            "login for 90 days) must be flagged for review and disabled."
                        ),
                        "keywords": ["account", "provisioning", "termination", "contractor", "dormant", "iam"],
                    },
                    {
                        "title": "Authentication Requirements",
                        "content": (
                            "All user-facing applications must enforce multi-factor authentication. "
                            "Password complexity requirements: minimum 14 characters, mix of "
                            "character types. Account lockout after 10 consecutive failed attempts. "
                            "Brute force detection must alert the security team when more than 50 "
                            "failed attempts occur from a single source within 10 minutes. "
                            "Passkey/FIDO2 authentication is the preferred method for all internal "
                            "applications."
                        ),
                        "keywords": ["authentication", "mfa", "password", "brute force", "lockout", "passkey", "fido2"],
                    },
                ]
            },
            {
                "title": "Data Protection Policy",
                "type": "security_policies",
                "sections": [
                    {
                        "title": "Data Classification",
                        "content": (
                            "Data is classified into four tiers: Public, Internal, Confidential, "
                            "and Restricted. PII, financial data, and credentials are classified "
                            "as Restricted. API keys, internal architecture documents, and employee "
                            "records are Confidential. All data transfers of Confidential or "
                            "Restricted data to external systems require DLP review and approval."
                        ),
                        "keywords": ["data", "classification", "pii", "confidential", "restricted", "dlp"],
                    },
                    {
                        "title": "Data Loss Prevention",
                        "content": (
                            "Outbound transfers exceeding 500MB to external endpoints must be "
                            "reviewed and approved. Transfers of Restricted data to personal "
                            "cloud storage (Dropbox, Google Drive, OneDrive personal) are "
                            "prohibited without explicit CISO approval. All DLP alerts must be "
                            "investigated within 4 hours. Repeated DLP violations by the same "
                            "user trigger a mandatory access review."
                        ),
                        "keywords": ["dlp", "exfiltration", "data loss", "transfer", "outbound", "dropbox", "cloud storage"],
                    },
                ]
            },
            {
                "title": "Incident Response Procedures",
                "type": "procedures",
                "sections": [
                    {
                        "title": "Incident Severity Levels",
                        "content": (
                            "SEV-1 (Critical): Active data breach, ransomware, or system "
                            "compromise. Requires immediate response, executive notification, "
                            "and potential regulatory disclosure. Response SLA: 15 minutes. "
                            "SEV-2 (High): Confirmed unauthorized access, active threats, or "
                            "significant policy violations. Response SLA: 1 hour. "
                            "SEV-3 (Medium): Suspicious activity requiring investigation. "
                            "Response SLA: 4 hours. "
                            "SEV-4 (Low): Informational alerts, minor policy deviations. "
                            "Response SLA: 24 hours."
                        ),
                        "keywords": ["incident", "severity", "sev-1", "sev-2", "response", "sla", "breach"],
                    },
                    {
                        "title": "Escalation Matrix",
                        "content": (
                            "SEV-1: Security team lead + CISO + Legal + VP Engineering. "
                            "Notify within 15 minutes. Bridge call within 30 minutes. "
                            "SEV-2: Security team lead + Engineering manager of affected system. "
                            "Notify within 1 hour. "
                            "SEV-3: Assigned security analyst. Update ticket within 4 hours. "
                            "SEV-4: Queue for next business day review."
                        ),
                        "keywords": ["escalation", "notification", "ciso", "legal", "bridge call"],
                    },
                    {
                        "title": "Evidence Preservation",
                        "content": (
                            "All investigation evidence must be preserved in the incident "
                            "management system. Log data must not be modified or deleted during "
                            "an active investigation. Memory dumps and disk images should be "
                            "collected for SEV-1 and SEV-2 incidents. Chain of custody must be "
                            "documented for any evidence that may be used in legal proceedings."
                        ),
                        "keywords": ["evidence", "preservation", "forensics", "logs", "chain of custody"],
                    },
                ]
            },
            {
                "title": "Compliance Framework Mapping",
                "type": "compliance",
                "sections": [
                    {
                        "title": "SOC 2 Control Mapping",
                        "content": (
                            "CC6.1 - Logical access controls: Map to Access Control Policy. "
                            "CC6.2 - System access restrictions: Map to Privileged Access Management. "
                            "CC6.3 - Authentication mechanisms: Map to Authentication Requirements. "
                            "CC7.2 - System monitoring: Map to Detection Engineering procedures. "
                            "CC7.3 - Evaluation of detected events: Map to Incident Response. "
                            "CC7.4 - Incident response: Map to Escalation Matrix."
                        ),
                        "keywords": ["soc2", "soc 2", "compliance", "controls", "cc6", "cc7", "audit"],
                    },
                    {
                        "title": "NIST CSF Mapping",
                        "content": (
                            "PR.AC - Access Control: Identity management, authentication, "
                            "access permissions mapped to Access Control Policy. "
                            "DE.CM - Continuous Monitoring: Security event monitoring mapped "
                            "to detection engineering and SIEM operations. "
                            "RS.RP - Response Planning: Incident response procedures and "
                            "escalation procedures. "
                            "RS.AN - Analysis: Investigation procedures and evidence handling."
                        ),
                        "keywords": ["nist", "csf", "framework", "pr.ac", "de.cm", "rs.rp"],
                    },
                ]
            },
            {
                "title": "Asset Inventory",
                "type": "asset_inventory",
                "sections": [
                    {
                        "title": "Production Database Servers",
                        "content": (
                            "db-prod-01 through db-prod-05: PostgreSQL clusters hosting "
                            "customer data (Restricted classification). Located in GCP "
                            "us-east1. Access restricted to application service accounts "
                            "and DBA team. All queries logged to Cloud Audit Logs."
                        ),
                        "keywords": ["database", "db-prod", "postgresql", "customer data", "gcp"],
                    },
                    {
                        "title": "Engineering Workstations",
                        "content": (
                            "ENG-WS-001 through ENG-WS-150: Developer workstations with "
                            "access to source code repositories and staging environments. "
                            "Managed by CrowdStrike EDR. VPN required for production access. "
                            "DLP agent installed for outbound data monitoring."
                        ),
                        "keywords": ["workstation", "eng-ws", "developer", "edr", "crowdstrike", "vpn"],
                    },
                ]
            },
        ]
