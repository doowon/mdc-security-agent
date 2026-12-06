"""Update/patch support: Dockerfile remediation, LLM proposals (review required), workflow."""

from .dockerfile import Issue, Remediation, lint, parse, remediate, suggest_base_fix
from .llm import LLMPatchProposer, OpenAICompatibleProvider, Proposal, validate
from .workflow import PatchRecord, PatchWorkflow

__all__ = [
    "Issue", "LLMPatchProposer", "OpenAICompatibleProvider", "PatchRecord", "PatchWorkflow", "Proposal",
    "Remediation", "lint", "parse", "remediate", "suggest_base_fix", "validate",
]
