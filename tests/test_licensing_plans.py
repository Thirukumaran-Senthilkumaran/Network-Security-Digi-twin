"""Tests for the licensing plan catalogue (v0.2.1)."""

from licensing import PILOT_PLAN_KEY, PLAN_CATALOGUE, get_plan, list_plans


def test_pilot_plan_is_default_and_free():
    plan = get_plan(PILOT_PLAN_KEY)
    assert plan.is_default is True
    assert plan.price_inr_monthly == 0
    assert plan.tenants_allowed >= 1


def test_unknown_plan_falls_back_to_pilot():
    plan = get_plan("does-not-exist")
    assert plan.key == PILOT_PLAN_KEY


def test_list_plans_starts_with_pilot():
    plans = list_plans()
    assert plans, "Plan catalogue must not be empty."
    assert plans[0].key == PILOT_PLAN_KEY


def test_paid_plans_are_ordered_by_price():
    paid_plans = [plan for plan in list_plans() if not plan.is_default]
    prices = [plan.price_inr_monthly for plan in paid_plans]
    assert prices == sorted(prices)


def test_every_plan_has_features():
    for plan in PLAN_CATALOGUE.values():
        assert plan.features, f"Plan {plan.key} must list at least one feature."


def test_every_plan_has_positive_seats_and_tenants():
    for plan in PLAN_CATALOGUE.values():
        assert plan.seats_allowed > 0
        assert plan.tenants_allowed > 0
