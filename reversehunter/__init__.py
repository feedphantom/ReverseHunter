"""ReverseHunter: local static triage and external sandbox-report ingest.

The analysed sample is never executed. Findings are investigative leads
with provenance, exported as hunter.bundle/v1 for CaseHunter.
"""
from .static import analyze_bytes
from .sandbox import parse_sandbox_report

__all__ = ["analyze_bytes", "parse_sandbox_report"]
__version__ = "0.2.0"
