"""Provisioning M4 hardware as a builder role (--role), not the hostname-default tester role."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from orchestrator import workflow
from orchestrator.config import get_settings
from orchestrator.errors import ReprovisionError

HOST = "macmini-m4-290"
BUILDER = "gecko_1_b_osx_arm64"


def test_role_override_on_resolve_offline():
    assert workflow.resolve_offline(HOST).role == "gecko_t_osx_1500_m4"
    assert workflow.resolve_offline(HOST, BUILDER).role == BUILDER


def test_unknown_role_is_refused():
    with pytest.raises(ReprovisionError, match="unknown role"):
        workflow.resolve_offline(HOST, "gecko_3_b_osx_arm64")  # L3: deliberately not supported


def test_builder_role_maps_to_its_pool():
    assert workflow.candidate_pools(BUILDER)[-1] == "releng-hardware/gecko-1-b-osx-arm64"


def test_bootstrap_group_tester_default_and_unconfigured_builder_refused():
    s = get_settings()
    assert workflow.bootstrap_group_for("gecko_t_osx_1500_m4") == s.bootstrap_group_id
    with patch.object(s, "bootstrap_group_ids_by_role", {}):
        with pytest.raises(ReprovisionError, match="no bootstrap group configured"):
            workflow.bootstrap_group_for(BUILDER)


def test_bootstrap_group_for_configured_builder():
    s = get_settings()
    with patch.object(s, "bootstrap_group_ids_by_role", {BUILDER: 7654321}):
        assert workflow.bootstrap_group_for(BUILDER) == 7654321


def _provision_builder(**kw):
    calls = []
    rec = lambda name: (lambda *a, **k: calls.append((name, k)))  # noqa: E731
    with (
        patch("orchestrator.workflow.step_preflight", rec("preflight")),
        patch("orchestrator.workflow.step_mint", rec("mint")),
        patch("orchestrator.workflow.step_escrow_bst", rec("escrow")),
        patch("orchestrator.workflow.step_wait_for_bootstrap_pkg", rec("pkg")),
        patch("orchestrator.workflow.step_wait_for_sentinel", rec("sentinel")),
        patch("orchestrator.workflow.step_screencapture_grant", rec("screencapture")),
        patch("orchestrator.workflow.step_wait_for_builder_registration", rec("registration")),
        patch("orchestrator.workflow.step_quarantine_on_register", rec("quarantine")),
        patch("orchestrator.workflow.tc_credentials", return_value=("id", "tok")),
    ):
        workflow.provision(HOST, role=BUILDER, require_sip_disabled=False, **kw)
    return calls


def test_builder_provision_follows_taskcluster_not_ssh():
    names = [c[0] for c in _provision_builder()]
    assert names == ["preflight", "mint", "escrow", "registration"]


def test_builder_provision_quarantines_with_the_whole_bootstrap_as_budget():
    calls = _provision_builder(quarantine_on_register=True)
    assert [c[0] for c in calls] == ["preflight", "mint", "escrow", "quarantine"]
    assert calls[-1][1]["max_wait_seconds"] == get_settings().bootstrap_max_wait_seconds


def test_builder_registration_timeout_is_loud():
    ctx = workflow.resolve_offline(HOST, BUILDER)
    with (
        patch("orchestrator.workflow._wait_for_registration", return_value=None),
        pytest.raises(TimeoutError, match="never registered"),
    ):
        workflow.step_wait_for_builder_registration(ctx)


def test_builder_registration_sets_pool():
    ctx = workflow.resolve_offline(HOST, BUILDER)
    with patch(
        "orchestrator.workflow._wait_for_registration",
        return_value="releng-hardware/gecko-1-b-osx-arm64",
    ):
        workflow.step_wait_for_builder_registration(ctx)
    assert ctx.worker_pool_id == "releng-hardware/gecko-1-b-osx-arm64"
