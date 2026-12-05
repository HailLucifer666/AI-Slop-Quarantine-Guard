"""The combined SQG010 runner: workflows + containers under one rule id.

The coverage model requires exactly one row per rule, so two analyzers cannot be two
entries in the runner list. This module is the one place they are joined.
"""

from typing import List

from .base import Finding
from .ci_supply_chain import check_ci_supply_chain
from .containers import check_containers


async def check_supply_chain(diff: str, repo_context: dict) -> List[Finding]:
    return (
        await check_ci_supply_chain(diff, repo_context)
        + await check_containers(diff, repo_context)
    )
