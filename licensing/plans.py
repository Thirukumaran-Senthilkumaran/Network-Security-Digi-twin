"""Plan catalogue for the VisiNet SaaS pilot.

These numbers are intentionally simple and editable from one place. Update them
once pricing is finalised; the rest of the app reads through `get_plan()` so a
change here propagates automatically.
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class PlanDefinition:
    key: str
    name: str
    seats_allowed: int
    tenants_allowed: int
    price_inr_monthly: int
    tagline: str
    features: List[str] = field(default_factory=list)
    is_default: bool = False


PILOT_PLAN_KEY = "pilot"


PLAN_CATALOGUE: Dict[str, PlanDefinition] = {
    "pilot": PlanDefinition(
        key="pilot",
        name="Pilot",
        seats_allowed=3,
        tenants_allowed=5,
        price_inr_monthly=0,
        tagline="Free pilot for early MSP partners.",
        features=[
            "Up to 5 client tenants",
            "Config Compare with risk + rollout decision",
            "Digital Twin baselines and drift detection",
            "Per-device approvals + decision history",
            "Email support",
        ],
        is_default=True,
    ),
    "starter": PlanDefinition(
        key="starter",
        name="Starter",
        seats_allowed=5,
        tenants_allowed=15,
        price_inr_monthly=4999,
        tagline="For small MSPs running multiple SMB clients.",
        features=[
            "Everything in Pilot",
            "Up to 15 client tenants",
            "On-prem collector for SNMP + MAC + routing scans",
            "Cisco IOS / ASA config parser",
            "Standard support",
        ],
    ),
    "pro": PlanDefinition(
        key="pro",
        name="Pro",
        seats_allowed=15,
        tenants_allowed=50,
        price_inr_monthly=14999,
        tagline="For growing MSPs with audit + change-control needs.",
        features=[
            "Everything in Starter",
            "Up to 50 client tenants",
            "Vendor parsers: Cisco, Fortinet, Palo Alto, MikroTik",
            "Scheduled drift alerts (email + webhook)",
            "Audit trail export (CSV + JSON)",
            "Priority support",
        ],
    ),
}


def get_plan(plan_key: str) -> PlanDefinition:
    """Return a plan definition. Falls back to the pilot plan when unknown."""
    return PLAN_CATALOGUE.get(plan_key) or PLAN_CATALOGUE[PILOT_PLAN_KEY]


def list_plans() -> List[PlanDefinition]:
    """Return all plans in display order: pilot first, then ascending price."""
    plans = list(PLAN_CATALOGUE.values())
    plans.sort(key=lambda plan: (0 if plan.is_default else 1, plan.price_inr_monthly))
    return plans
