"""Licensing and plan metadata for VisiNet SaaS.

Pilot stage: read-only catalogue. No live billing wired yet.
"""

from licensing.plans import (
    PILOT_PLAN_KEY,
    PLAN_CATALOGUE,
    PlanDefinition,
    get_plan,
    list_plans,
)

__all__ = [
    "PILOT_PLAN_KEY",
    "PLAN_CATALOGUE",
    "PlanDefinition",
    "get_plan",
    "list_plans",
]
