"""Rule registry. To add a rule: define it in catalog.py, write a check, add it to CHECKS."""

from typing import Callable, Iterable, List

from ..models import Finding, ScanTarget
from . import access, approvals, content, parsing, secrets, supply_chain
from .catalog import ALL_RULES, RULES_BY_ID

Check = Callable[[ScanTarget], Iterable[Finding]]

CHECKS: List[Check] = [
    secrets.check,
    supply_chain.check_unpinned,
    supply_chain.check_remote_code,
    supply_chain.check_hidden_command,
    access.check_filesystem,
    access.check_transport,
    access.check_env_hijack,
    supply_chain.check_containers,
    approvals.check_auto_approve,
    approvals.check_permissions,
    approvals.check_auto_run_task,
    content.check_hidden_unicode,
    content.check_injection,
    content.check_credential_read,
    parsing.check_unparseable,
]

__all__ = ["ALL_RULES", "RULES_BY_ID", "CHECKS", "Check"]
