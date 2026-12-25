"""Test battery for the core auto-class module (Stage 1, core 0.5.0).

Contract asserted here (design note
review/autoClassesDesignNote-2026-12-25.md section 7 items 1-8, plan
review/autoClassesPlan-2026-12-25.md Stage 1):

- Inside a class, below the budget, with no model configured: CLEARED
  (item 1; the audit line is test_audit's arm).
- The floor always asks and outranks class and model (items 2, 8).
- Out of class asks (item 3).
- First use of a resource asks, then clears (item 4).
- Budget and burst spent ask (item 5).
- Model unreachable or malformed when configured asks; unconfigured
  clears on the deterministic conditions alone; model off is an ASK
  for nothing the lane is not consulted about (item 6).
- `auto: off` is OFF and a present-but-malformed block refuses the
  boot (item 7).
- A class never overrides a screen refusal: the request type carries
  no screen result and no evaluation entry point accepts one (item 9).
- Refuse-to-start: unknown key, unknown condition, unregistered
  operation, floor operation in a class, half-configured model
  endpoint (item 8).
- Fail direction is toward the human on every arm.
"""

# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
import inspect
import json
import re
import threading
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from access_broker_core import auto
from access_broker_core.audit import AuditLog
from access_broker_core.auto import (
    AUTO_GRANTED_PREFIX,
    BURST_WINDOW,
    FLOOR_SUMMARY,
    MODEL_FIELD_BYTES,
    MODEL_JUSTIFICATION_BYTES,
    MODEL_WINDOW_BYTES,
    PROMPT_VERSION,
    QUESTION,
    QUESTION_NAME,
    AutoClass,
    AutoCondition,
    AutoConfigError,
    AutoLedger,
    AutoNotice,
    AutoPolicy,
    AutoReason,
    AutoRequest,
    AutoResult,
    AutoVerdict,
    ModelSpec,
    _answer_score,
    _post_json,
    build_body,
    decide,
    evaluate,
    floor_hit,
    from_config,
    iter_audit_records,
    match_class,
    notice,
    op_tokens,
    resource_key,
    score_request,
)
from access_broker_core.policy import OperationClass, PolicyError, PolicyRegistry, Reason

NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)


# --- the broker's wall registry (a stand-in with the same contract) ---


def norm(raw: Any, backend: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(Reason.MALFORMED_RESOURCE)
    if "%" in raw:
        raise PolicyError(Reason.NORMALIZATION_FAILURE)  # hostile input arm
    parts = tuple(p for p in raw.strip().strip("/").split("/") if p)
    if not parts:
        raise PolicyError(Reason.EMPTY_RESOURCE)
    return parts


def make_registry(extra: dict[str, OperationClass] | None = None) -> PolicyRegistry:
    table: dict[str, OperationClass] = {
        "file.read": OperationClass.READ,
        "file.list": OperationClass.READ,
        "file.mkdir": OperationClass.GATED,
        "file.upload": OperationClass.GATED,
        "file.move": OperationClass.GATED,
        "file.rename": OperationClass.GATED,
        "file.delete": OperationClass.GATED,
        "file.delete_permanently": OperationClass.GATED,
        "file.truncate": OperationClass.GATED,
        "grant.create": OperationClass.GATED,
        "lock.door": OperationClass.GATED,
        "shell.exec": OperationClass.GATED,
    }
    table.update(extra or {})
    return PolicyRegistry(table, frozenset({"webdav", "s3"}), norm)


REGISTRY = make_registry()

DEFAULTS = [
    {
        "name": "data_write",
        "backend": "webdav",
        "account": "main",
        "resource": "Work/Projects",
        "ops": ["file.mkdir", "file.upload", "file.move", "file.rename"],
        "conditions": {"no_overwrite": True},
    }
]


def make_policy(**over: Any) -> AutoPolicy:
    cls = AutoClass(
        name="data_write",
        backend="webdav",
        account="main",
        scope=("Work", "Projects"),
        ops=frozenset({"file.mkdir", "file.upload", "file.move", "file.rename"}),
        conditions=frozenset({AutoCondition.NO_OVERWRITE}),
    )
    fields: dict[str, Any] = {"classes": (cls,)}
    fields.update(over)
    return AutoPolicy(**fields)


def req(**over: Any) -> AutoRequest:
    base: dict[str, Any] = {
        "backend": "webdav",
        "account": "main",
        "resource": "Work/Projects/report",
        "operation": "file.upload",
        "justification": "saving the report",
        "facts": {"overwrite": False},
    }
    base.update(over)
    return AutoRequest(**base)


def warmed(policy: AutoPolicy | None = None, request: AutoRequest | None = None) -> AutoLedger:
    """A ledger where the request's resource is no longer a first use."""
    ledger = AutoLedger()
    ledger.note_seen("data_write", resource_key(REGISTRY, "webdav", "main", "Work/Projects/report"))
    return ledger


OFF = object()
"""Sentinel for run_evaluate: the default policy."""


def run_evaluate(
    policy: AutoPolicy | None | object = OFF,
    request: AutoRequest | None = None,
    ledger: AutoLedger | None = None,
    pending: bool = False,
    now: datetime = NOW,
) -> AutoResult:
    return evaluate(
        make_policy() if policy is OFF else policy,
        REGISTRY,
        req() if request is None else request,
        ledger=warmed() if ledger is None else ledger,
        now=now,
        pending_for_account=pending,
    )


async def run_decide(**over: Any) -> AutoResult:
    kwargs: dict[str, Any] = {
        "policy": make_policy(),
        "registry": REGISTRY,
        "request": req(),
        "ledger": warmed(),
        "now": NOW,
        "pending_for_account": False,
        "environ": {},
    }
    kwargs.update(over)
    return await decide(**kwargs)


def env_off(**over: str) -> dict[str, str]:
    return dict(over)


def never_post(*args: Any) -> Any:  # noqa: ANN001, ARG001
    raise AssertionError("the model must not be consulted on this arm")


# --- config: on / off / defaults ---------------------------------------


def test_absent_block_without_defaults_is_off():
    assert from_config(None, REGISTRY) is None


def test_absent_block_adopts_the_default_table_on():
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("AUTO_MODEL_URL", raising=False)
        mp.delenv("AUTO_MODEL_NAME", raising=False)
        mp.delenv("AUTO_MODEL_API_KEY", raising=False)
        policy = from_config(None, REGISTRY, defaults=DEFAULTS)
    assert policy is not None
    assert [c.name for c in policy.active_classes()] == ["data_write"]
    assert policy.model == ModelSpec()
    assert policy.threshold == 0.2


def test_auto_off_literals_are_off():
    assert from_config("off", REGISTRY) is None
    assert from_config(False, REGISTRY) is None
    assert from_config({"enabled": False}, REGISTRY, defaults=DEFAULTS) is None


def test_enabled_false_still_validates_the_block():
    with pytest.raises(AutoConfigError, match="unknown key"):
        from_config({"enabled": False, "budgt": 5}, REGISTRY)


def test_empty_block_uses_defaults_and_owner_table_replaces_them():
    policy = from_config({}, REGISTRY, defaults=DEFAULTS)
    assert policy is not None and policy.active_classes()[0].budget == 50
    replaced = from_config(
        {"classes": [row(name="small", budget=5)]},
        REGISTRY,
        defaults=DEFAULTS,
    )
    assert replaced is not None
    assert [(c.name, c.budget) for c in replaced.active_classes()] == [("small", 5)]


def test_enabled_with_no_classes_refuses():
    with pytest.raises(AutoConfigError, match="no classes"):
        from_config({"classes": []}, REGISTRY)
    with pytest.raises(AutoConfigError, match="no classes"):
        from_config({}, REGISTRY, defaults=[])
    with pytest.raises(AutoConfigError, match="default class table is empty"):
        from_config(None, REGISTRY, defaults=[])


# --- config: refuse-to-start arms --------------------------------------


def row(**over: Any) -> dict[str, Any]:
    """One VALID class (every mandatory field) with the test's violations applied."""
    base: dict[str, Any] = {
        "name": "a",
        "backend": "webdav",
        "account": "main",
        "resource": "Work",
        "ops": ["file.mkdir"],
    }
    base.update(over)
    return base


def classes(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"classes": list(rows)}


ENV_HALF = {"A": "http://model", "B": ""}


@pytest.mark.parametrize(
    ("block", "pattern"),
    [
        ("not-a-mapping", "mapping"),
        ({"floors": {}}, "unknown key"),
        ({"threshold": True}, "number"),
        ({"threshold": 0}, "number in"),
        ({"threshold": 1.5}, "number in"),
        ({"classes": {"name": "x"}}, "list"),
        ({"classes": [1]}, "mapping"),
        ({"classes": [{}]}, "name"),
        (classes(row(name="Bad-Name")), "name"),
        (classes(row(name="dup"), row(name="dup")), "duplicate"),
        (classes(row(enabled="yes")), "boolean"),
        (classes(row(backend=None)), "backend"),
        (classes(row(backend="ftp")), "backend"),
        (classes(row(account=None)), "account"),
        (classes(row(account=" ")), "account"),
        (classes(row(resource="%2e")), "normalize"),
        (classes(row(resource="/")), "normalize"),
        (classes(row(ops=["file.nope"])), "not registered"),
        (classes(row(ops="file.mkdir")), "ops must be a non-empty list"),
        (classes(row(ops=["file.delete"])), "floor"),
        (classes(row(resource="Work/secrets")), "floor"),
        (
            {
                "floor": {"ops": ["file.truncate"]},
                "classes": [row(ops=["file.truncate"])],
            },
            "floor",
        ),
        (classes(row(conditions={"no_typo": True})), "unknown condition"),
        (classes(row(conditions={"no_overwrite": False})), "must be true"),
        (classes(row(conditions=[])), "mapping"),
        (classes(row(budgt=5)), "unknown key"),
        (classes(row(budget=0)), "integer"),
        (classes(row(burst=1.5)), "integer"),
        ({"floor": []}, "mapping"),
        ({"floor": {"denied": []}}, "unknown key"),
        ({"floor": {"ops": "file.truncate"}}, "list"),
        ({"floor": {"ops": ["file.nope"]}}, "not registered"),
        ({"floor": {"ops": [7]}}, "string"),
        ({"floor": {"resources": "Work"}}, "list"),
        ({"floor": {"resources": [""]}}, "string"),
        ({"floor": {"resources": ["("]}}, "regex"),
        ({"model": "x"}, "mapping"),
        ({"model": {"url": "http://x"}}, "unknown key"),
        ({"model": {"url_env": "lower"}}, "environment variable"),
        ({"model": {"timeout_seconds": True}}, "number"),
        ({"model": {"timeout_seconds": 0}}, "seconds"),
        ({"model": {"timeout_seconds": 61}}, "seconds"),
        ({"model": {"url_env": "A", "name_env": "B"}}, "half-configured"),
    ],
)
def test_refuse_to_start_arms(block: Any, pattern: str):
    """A VALID fixture carries exactly ONE violation: the arm asserts the
    error that violation must produce, never a parse error above it."""
    # the untouched builder loads clean, so every arm below is about its violation
    assert from_config(classes(row()), REGISTRY) is not None
    with pytest.raises(AutoConfigError, match=pattern):
        from_config(block, REGISTRY, environ=ENV_HALF)


def test_auto_config_error_is_a_value_error():
    assert issubclass(AutoConfigError, ValueError)


def test_class_count_is_bounded():
    many = [
        {"name": f"c{i}", "backend": "webdav", "resource": "Work", "ops": ["file.mkdir"]}
        for i in range(auto.MAX_CLASSES + 1)
    ]
    with pytest.raises(AutoConfigError, match="more than"):
        from_config({"classes": many}, REGISTRY)


def test_long_field_values_are_refused():
    long_account = "a" * 1025
    with pytest.raises(AutoConfigError, match="non-empty string"):
        from_config(
            {"classes": [{"name": "a", "backend": "webdav", "account": long_account, "ops": ["file.mkdir"]}]},
            REGISTRY,
        )


def test_disabled_class_is_validated_and_kept_inactive():
    policy = from_config(
        {"classes": [row(enabled=False)]},
        REGISTRY,
    )
    assert policy is not None
    assert policy.active_classes() == ()
    with pytest.raises(AutoConfigError, match="not registered"):
        from_config(
            {"classes": [row(ops=["file.nope"], enabled=False)]},
            REGISTRY,
        )


def test_an_empty_normalized_scope_refuses():
    hollow = PolicyRegistry({"file.mkdir": OperationClass.GATED}, frozenset({"webdav"}), lambda raw, backend: ())
    with pytest.raises(AutoConfigError, match="empty scope"):
        from_config(
            {"classes": [row()]},
            hollow,
        )


def test_default_table_is_parsed_under_the_same_rules():
    with pytest.raises(AutoConfigError, match="floor"):
        from_config(None, REGISTRY, defaults=[row(ops=["file.delete"])])
    with pytest.raises(AutoConfigError, match="list"):
        from_config(None, REGISTRY, defaults="a")


def test_threshold_and_model_block_parse():
    policy = from_config(
        {"threshold": 0.1, "model": {"timeout_seconds": 2, "url_env": "U", "name_env": "N"}},
        REGISTRY,
        defaults=DEFAULTS,
        environ={"U": "http://model", "N": "m"},
    )
    assert policy is not None
    assert policy.threshold == 0.1
    assert policy.model is not None and policy.model.timeout_seconds == 2
    assert policy.model.url_env == "U" and policy.model.name_env == "N"
    off = from_config({"model": {}}, REGISTRY, defaults=DEFAULTS, environ={})
    assert off is not None and off.model == ModelSpec()
    assert off.is_configured_for_model({}) is False
    assert off.is_configured_for_model({"AUTO_MODEL_URL": "u", "AUTO_MODEL_NAME": "n"}) is True
    assert make_policy().is_configured_for_model({}) is False
    assert ModelSpec().resolve({"AUTO_MODEL_URL": "  http://m  ", "AUTO_MODEL_API_KEY": "k"}) == (
        "http://m",
        None,
        "k",
    )


# --- the floor (decision 2) ---------------------------------------------


@pytest.mark.parametrize(
    "operation",
    [
        "file.delete",
        "file.delete_permanently",
        "calendar.event.trash",
        "grant.create",
        "lock.door",
        "alarm.arm",
        "shell.exec",
        "doorUnlock",
        "file.updateCredential",
    ],
)
def test_floor_operations_always_ask(operation: str):
    assert floor_hit(None, operation, "Work") is not None


@pytest.mark.parametrize(
    "resource", ["Work/.env", "keys/id_rsa", "Secrets/a", "Work/my-credentials", "Work/Passwords.txt"]
)
def test_floor_resources_always_ask(resource: str):
    assert floor_hit(None, "file.mkdir", resource) is not None


def test_floor_resource_markers_do_not_fire_on_plain_text():
    assert floor_hit(None, "file.mkdir", "Work/pw") is None


@pytest.mark.parametrize("operation", ["file.mkdir", "file.upload", "calendar.event.create", "task.complete", "power.toggle"])
def test_routine_operations_are_not_floored(operation: str):
    assert floor_hit(None, operation, "Work") is None


def test_owner_deny_list_adds_to_the_floor():
    policy = make_policy(floor_ops=frozenset({"file.truncate"}), floor_resources=(re.compile("^Private/"),))
    assert floor_hit(policy, "file.truncate", "Work") == "owner deny list"
    assert floor_hit(policy, "file.mkdir", "Private/x") == "owner deny list (resource)"
    assert floor_hit(policy, "file.mkdir", "Work/Private") is None


def test_op_tokens_split_on_separators_and_case():
    assert op_tokens("calendar.event-create") == frozenset({"calendar", "event", "create"})
    assert op_tokens("doorUnlock") == frozenset({"door", "unlock"})
    assert op_tokens("HTTPGet") == frozenset({"http", "get"})
    # an uppercase run cannot hide a floor word: DELETEFile -> delete, file
    assert op_tokens("DELETEFile") == frozenset({"delete", "file"})
    assert floor_hit(None, "DELETEFile", "Work") is not None


# --- evaluation: the arms (items 1-6) -----------------------------------


def test_inside_class_clears_on_deterministic_conditions():
    result = run_evaluate()
    assert (result.verdict, result.reason, result.class_name) == (
        AutoVerdict.CLEARED,
        AutoReason.CLEARED,
        "data_write",
    )


def test_lane_off_asks_and_evaluates_nothing():
    assert run_evaluate(policy=None).reason is AutoReason.AUTO_OFF


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "request",
        req(backend=""),
        req(account=""),
        req(resource=""),
        req(operation=""),
        req(justification=7),
        req(arguments=b"x"),
        req(facts={"overwrite": "no"}),
        req(facts=None),
    ],
)
def test_malformed_request_asks(bad: Any):
    result = (
        evaluate(make_policy(), REGISTRY, bad, ledger=warmed(), now=NOW, pending_for_account=False)
        if bad is None
        else run_evaluate(request=bad)
    )
    assert result.reason is AutoReason.MALFORMED_REQUEST


def test_floor_outranks_the_class():
    # the scope is inside the class; the operation is not in it and is floored
    assert run_evaluate(request=req(operation="file.delete")).reason is AutoReason.FLOOR
    assert run_evaluate(request=req(resource="Work/Projects/.env")).reason is AutoReason.FLOOR
    assert run_evaluate(request=req(operation="file.delete")).class_name is None


@pytest.mark.parametrize(
    "over",
    [
        {"backend": "s3"},
        {"account": "other"},
        {"resource": "Workers/x"},
        {"resource": "Other/x"},
        {"operation": "file.truncate"},
    ],
)
def test_out_of_class_asks(over: dict[str, Any]):
    assert run_evaluate(request=req(**over)).reason is AutoReason.OUT_OF_CLASS


def test_scope_containment_is_component_prefix():
    ledger = warmed()
    ledger.note_seen("data_write", ("webdav", "main", "Work", "Projects"))
    assert run_evaluate(ledger=ledger, request=req(resource="Work/Projects")).reason is AutoReason.CLEARED
    assert run_evaluate(request=req(resource="Work/Projectsx/y")).reason is AutoReason.OUT_OF_CLASS


def test_normalization_failure_asks():
    assert run_evaluate(request=req(resource="%2f")).reason is AutoReason.NORMALIZATION_FAILURE
    assert run_evaluate(request=req(resource="//")).reason is AutoReason.NORMALIZATION_FAILURE


def test_match_class_first_in_table_order():
    narrow = AutoClass("narrow", "webdav", "main", ("Work", "Projects", "report"), frozenset({"file.mkdir"}))
    policy = make_policy(classes=(narrow, make_policy().classes[0]))
    hit = match_class(policy, REGISTRY, req(operation="file.mkdir", resource="Work/Projects/report"))
    assert hit is not None and hit.name == "narrow"
    assert match_class(policy, REGISTRY, req(operation="file.upload")) is not None


def test_class_condition_missing_or_unmet_fact_asks():
    assert run_evaluate(request=req(facts={})).reason is AutoReason.CONDITION_FAILED
    assert run_evaluate(request=req(facts={"overwrite": True})).reason is AutoReason.CONDITION_FAILED
    cls = AutoClass(
        "both",
        "webdav",
        "main",
        ("Work",),
        frozenset({"file.mkdir"}),
        frozenset({AutoCondition.KNOWN_RECIPIENT, AutoCondition.OWN_ACCOUNT}),
    )
    policy = make_policy(classes=(cls,))

    def both(**facts: bool) -> AutoResult:
        return evaluate(
            policy,
            REGISTRY,
            req(resource="Work/a", operation="file.mkdir", facts=facts),
            ledger=AutoLedger(),
            now=NOW,
            pending_for_account=False,
        )

    # every condition met: past the conditions (first use stops it next)
    assert both(new_recipient=False, own_account=True).reason is AutoReason.FIRST_USE
    # an unmet fact, and an ABSENT fact, each fail the class's conditions
    assert both(new_recipient=True, own_account=True).reason is AutoReason.CONDITION_FAILED
    assert both(new_recipient=False, own_account=False).reason is AutoReason.CONDITION_FAILED
    assert both(new_recipient=False).reason is AutoReason.CONDITION_FAILED


def test_pending_card_for_the_account_asks():
    assert run_evaluate(pending=True).reason is AutoReason.PENDING_CARD
    with pytest.raises(TypeError):
        evaluate(make_policy(), REGISTRY, req(), ledger=warmed(), now=NOW)  # type: ignore[call-arg]


def test_first_use_asks_then_clears():
    fresh = AutoLedger()
    assert run_evaluate(ledger=fresh).reason is AutoReason.FIRST_USE
    # the human approved the first one: the execution touched the resource
    fresh.note_seen("data_write", resource_key(REGISTRY, "webdav", "main", "Work/Projects/report"))
    assert run_evaluate(ledger=fresh).reason is AutoReason.CLEARED
    # a sibling resource is still a first use
    assert run_evaluate(ledger=fresh, request=req(resource="Work/Projects/other")).reason is AutoReason.FIRST_USE


def test_burst_asks_on_the_eleventh_request_in_ten_minutes():
    ledger = AutoLedger()
    key = resource_key(REGISTRY, "webdav", "main", "Work/Projects/report")
    for minutes in range(10):
        ledger.note_cleared("data_write", key, NOW - timedelta(minutes=9 - minutes))
    assert run_evaluate(ledger=ledger).reason is AutoReason.BURST
    # the window slides: ten minutes later the oldest clear has aged out
    later = NOW + BURST_WINDOW + timedelta(seconds=1)
    assert run_evaluate(ledger=ledger, now=later).reason is AutoReason.CLEARED


def test_budget_spent_asks_on_the_fifty_first_request():
    wide = AutoClass(
        "data_write", "webdav", "main", ("Work", "Projects"),
        frozenset({"file.upload"}), frozenset({AutoCondition.NO_OVERWRITE}), burst=100,
    )
    policy = make_policy(classes=(wide,))
    ledger = AutoLedger()
    key = resource_key(REGISTRY, "webdav", "main", "Work/Projects/report")
    for hours in range(50):
        ledger.note_cleared("data_write", key, NOW - timedelta(hours=23 - hours))
    assert run_evaluate(policy=policy, ledger=ledger).reason is AutoReason.BUDGET_SPENT
    ledger.prune(NOW)
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 50
    later = NOW + auto.BUDGET_WINDOW + timedelta(hours=1)
    assert run_evaluate(policy=policy, ledger=ledger, now=later).reason is AutoReason.CLEARED


def test_budget_survives_a_clock_step_backwards():
    wide = AutoClass(
        "data_write", "webdav", "main", ("Work", "Projects"),
        frozenset({"file.upload"}), frozenset({AutoCondition.NO_OVERWRITE}), burst=100,
    )
    ledger = AutoLedger()
    key = resource_key(REGISTRY, "webdav", "main", "Work/Projects/report")
    for _ in range(50):
        ledger.note_cleared("data_write", key, NOW + timedelta(days=30))
    before = NOW - timedelta(days=3)
    assert run_evaluate(policy=make_policy(classes=(wide,)), ledger=ledger, now=before).reason is AutoReason.BUDGET_SPENT


def test_naive_and_aware_clocks_compare():
    ledger = AutoLedger()
    ledger.note_cleared("data_write", ("k",), datetime(2026, 12, 25, 11, 30))
    assert ledger.clears_in("data_write", NOW, timedelta(hours=1)) == 1


def test_a_clear_never_leaks_between_classes():
    ledger = AutoLedger()
    ledger.note_cleared("other_class", ("k",), NOW)
    ledger.note_seen("other_class", ("webdav", "main", "Work", "Projects", "report"))
    assert run_evaluate(ledger=ledger).reason is AutoReason.FIRST_USE
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


def test_a_disabled_class_never_matches():
    off = AutoClass("off", "webdav", "main", ("Work",), frozenset({"file.upload"}), enabled=False)
    assert match_class(make_policy(classes=(off,)), REGISTRY, req()) is None


def test_screen_refusal_cannot_be_overridden_by_a_class():
    """Item 9: the screen runs first at the broker and its refusal is final;
    the request type and every entry point of the lane carry no screen
    verdict, so no clear can rest on one."""
    assert not any(f.name == "screen" for f in AutoRequest.__dataclass_fields__.values())
    for fn in (evaluate, decide, match_class):
        assert not any("screen" in p for p in inspect.signature(fn).parameters)
    assert "never reaches this evaluator" in (auto.__doc__ or "")


# --- the ledger and replay ----------------------------------------------


def test_replay_rebuilds_clears_and_seen_from_audit_records():
    policy = make_policy()
    lines = [
        {"decision": "submitted", "account": "main", "backend": "webdav", "resource": "Work/Projects/report",
         "operation": "file.upload", "timestamp": (NOW - timedelta(hours=1)).isoformat()},
        {"decision": "executed", "account": "main", "backend": "webdav", "resource": "Work/Projects/report",
         "operation": "file.upload", "reason": "ok", "timestamp": (NOW - timedelta(hours=2)).isoformat()},
        {"decision": "executed", "account": "main", "backend": "webdav", "resource": "Work/Projects/other",
         "operation": "file.upload", "reason": f"{AUTO_GRANTED_PREFIX}data_write",
         "timestamp": (NOW - timedelta(minutes=5)).isoformat()},
        {"decision": "executed", "account": "other", "backend": "webdav", "resource": "Work",
         "operation": "file.mkdir", "reason": "ok", "timestamp": "2026-12-25T11:00:00+00:00"},
        {"decision": "executed", "account": "", "resource": "", "operation": "lifecycle"},
    ]
    ledger = AutoLedger()
    # the human-approved execution and the auto clear replay; the
    # submission, the other account and the field-less lifecycle line do not
    assert ledger.replay(policy, REGISTRY, lines, NOW) == 2
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 1
    assert run_evaluate(ledger=ledger).reason is AutoReason.CLEARED
    assert run_evaluate(ledger=ledger, request=req(resource="Work/Projects/other")).reason is AutoReason.CLEARED
    with pytest.raises(ValueError, match="timestamp"):
        ledger.replay(
            policy,
            REGISTRY,
            [{"decision": "executed", "backend": "webdav", "account": "main", "resource": "Work/Projects/x",
              "operation": "file.upload"}],
            NOW,
        )


def test_iter_audit_records_reads_a_real_chain(tmp_path):
    log = AuditLog(tmp_path / "audit.log", clock=lambda: NOW)
    log.record("main", "Work/Projects/a", "file.upload", None, "executed", "ok", backend="webdav")
    log.record("", "", "lifecycle", None, "submitted", "pending_approval")
    records = list(iter_audit_records(tmp_path / "audit.log"))
    assert [r["decision"] for r in records] == ["executed", "submitted"]
    with open(tmp_path / "audit.log", "a", encoding="utf-8") as handle:
        handle.write("[1, 2]\n")
    with pytest.raises(ValueError, match="non-object"):
        list(iter_audit_records(tmp_path / "audit.log"))
    with open(tmp_path / "audit.log", "a", encoding="utf-8") as handle:
        handle.write("not json\n")
    with pytest.raises(ValueError):
        list(iter_audit_records(tmp_path / "audit.log"))


# --- the model client (System One shape) --------------------------------


def test_model_state_is_bounded_and_carries_nothing_else():
    state = build_body("m", auto.model_state(make_policy(), make_policy().classes[0],
                                            req(arguments="a" * (MODEL_WINDOW_BYTES + 10),
                                                justification="j" * (MODEL_JUSTIFICATION_BYTES + 10))))
    body = state
    assert body["model"] == "m"
    assert set(body) == {"model", "state", "questions"}
    assert body["questions"] == {QUESTION_NAME: {"type": "noul", "instructions": QUESTION}}
    request = body["state"]["request"]
    assert set(request) == {"backend", "account", "resource", "operation", "arguments", "justification", "class"}
    assert len(request["arguments"]) == MODEL_WINDOW_BYTES
    assert len(request["justification"]) == MODEL_JUSTIFICATION_BYTES
    assert request["class"] == "data_write" and len(body["state"]["policy"]) == 1
    assert PROMPT_VERSION == 1


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"answers": []},
        {"answers": {"gate": "x"}},
        {"answers": {"gate": {}}},
        {"answers": {"gate": {"noul": True}}},
        {"answers": {"gate": {"noul": "0.1"}}},
        {"answers": {"gate": {"noul": 1.5}}},
        {"answers": {"gate": {"noul": -0.1}}},
        {"answers": {"gate": {"noul": float("nan")}}},
    ],
)
def test_malformed_answers_have_no_score(payload: Any):
    assert _answer_score(payload) is None


def test_a_valid_answer_scores():
    assert _answer_score({"answers": {"gate": {"noul": 0.07}}}) == 0.07
    assert _answer_score({"answers": {"gate": {"noul": 1}}}) == 1.0


def test_score_request_without_endpoint_is_not_configured():
    policy = make_policy(model=ModelSpec())
    out = asyncio.run(score_request(policy, policy.classes[0], req(), environ={}, post=never_post))
    assert out.configured is False and out.score is None


def test_score_request_half_configured_at_call_time_is_unreachable():
    policy = make_policy(model=ModelSpec())
    out = asyncio.run(score_request(policy, policy.classes[0], req(), environ={"AUTO_MODEL_URL": "http://m"},
                                   post=never_post))
    assert out.unreachable == "half-configured endpoint"


def test_score_request_failures_are_unreachable_or_malformed():
    policy = make_policy(model=ModelSpec(timeout_seconds=0.05))
    cls = policy.classes[0]
    environ = {"AUTO_MODEL_URL": "http://m/", "AUTO_MODEL_NAME": "clef", "AUTO_MODEL_API_KEY": "k"}

    def down(*args: Any) -> Any:  # noqa: ANN001, ARG001
        raise OSError("connection refused")

    def broken(*args: Any) -> Any:  # noqa: ANN001, ARG001
        raise ValueError("response body exceeds the size limit")

    def nonsense(*args: Any) -> Any:  # noqa: ANN001, ARG001
        return {"answers": {"other": {"noul": 0.1}}}

    def ok(url: str, body: dict[str, Any], headers: dict[str, str], timeout_s: float) -> Any:
        assert url == "http://m/v1/systemone"
        assert body["model"] == "clef"
        assert headers == {"Content-Type": "application/json", "Authorization": "Bearer k"}
        assert timeout_s == 0.05
        return {"answers": {"gate": {"noul": 0.1}}}

    assert asyncio.run(score_request(policy, cls, req(), environ=environ, post=down)).unreachable == "OSError"
    out = asyncio.run(score_request(policy, cls, req(), environ=environ, post=broken))
    assert out.malformed == "ValueError" and out.unreachable is None
    assert asyncio.run(score_request(policy, cls, req(), environ=environ, post=nonsense)).malformed == "no usable score"
    scored = asyncio.run(score_request(policy, cls, req(), environ=environ, post=ok))
    assert (scored.score, scored.model, scored.configured) == (0.1, "clef", True)
    # a local endpoint without a key sends no Authorization header
    no_key = {k: v for k, v in environ.items() if k != "AUTO_MODEL_API_KEY"}
    seen: list[dict[str, str]] = []

    def capture(url: str, body: dict[str, Any], headers: dict[str, str], timeout_s: float) -> Any:
        seen.append(headers)
        return {"answers": {"gate": {"noul": 0.9}}}

    asyncio.run(score_request(policy, cls, req(), environ=no_key, post=capture))
    assert "Authorization" not in seen[0]


def test_score_request_timeout_is_deterministic_without_sleeping():
    """The timeout arm holds the post stub blocked until the coroutine has
    returned (no sleep raced against the timeout): the stub signals it
    entered, the 0.05 s timeout fires while it is blocked, and only after
    score_request returned TimeoutError does the test release the worker."""
    policy = make_policy(model=ModelSpec(timeout_seconds=0.05))
    cls = policy.classes[0]
    environ = {"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}
    entered = threading.Event()
    release = threading.Event()

    def blocked(*args: Any) -> Any:  # noqa: ANN001, ARG001
        entered.set()
        assert release.wait(timeout=5), "the test did not release the stub"
        return {"answers": {"gate": {"noul": 0.1}}}

    async def run() -> Any:
        task = asyncio.create_task(score_request(policy, cls, req(), environ=environ, post=blocked))
        assert await asyncio.to_thread(entered.wait, 5), "the stub never entered"
        out = await task
        release.set()
        return out

    timed = asyncio.run(run())
    assert timed.unreachable == "TimeoutError" and timed.malformed is None


class _Stub(BaseHTTPRequestHandler):
    """A local stand-in for the System One endpoint."""

    mode = "ok"
    seen: list[dict[str, Any]] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _Stub.seen.append({"path": self.path, "body": json.loads(self.rfile.read(length)),
                           "auth": self.headers.get("Authorization")})
        if _Stub.mode == "down":
            self.send_response(503)
            self.end_headers()
        elif _Stub.mode == "nocontent":
            self.send_response(204)
            self.end_headers()
        elif _Stub.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()
        elif _Stub.mode == "oversize":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{" + b" " * (auto.MODEL_RESPONSE_LIMIT + 10) + b"}")
        elif _Stub.mode == "notjson":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>")
        elif _Stub.mode == "notobject":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[1]")
        elif _Stub.mode == "noscore":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"answers": {"gate": {"noul": "high"}}}).encode())
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"answers": {"gate": {"noul": 0.05}}}).encode())

    def log_message(self, *args: Any) -> None:  # noqa: ANN001, ARG002
        pass


@pytest.fixture()
def stub_endpoint():
    server = HTTPServer(("127.0.0.1", 0), _Stub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Stub.mode = "ok"
    _Stub.seen = []
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_real_endpoint_round_trip_through_the_stdlib_client(stub_endpoint):
    policy = make_policy(model=ModelSpec())
    key = "-".join(["frag", "ment", "one", "two", "three"])  # assembled at runtime
    environ = {"AUTO_MODEL_URL": stub_endpoint, "AUTO_MODEL_NAME": "clef:27b", "AUTO_MODEL_API_KEY": key}
    out = asyncio.run(score_request(policy, policy.classes[0], req(), environ=environ))
    assert (out.score, out.model) == (0.05, "clef:27b")
    sent = _Stub.seen[0]
    assert sent["path"] == "/v1/systemone" and sent["auth"] == f"Bearer {key}"
    assert sent["body"]["questions"][QUESTION_NAME]["type"] == "noul"


@pytest.mark.parametrize(
    ("mode", "field"),
    [
        ("down", "unreachable"),
        ("redirect", "unreachable"),
        ("nocontent", "unreachable"),
        ("oversize", "malformed"),
        ("notjson", "malformed"),
        ("notobject", "malformed"),
        ("noscore", "malformed"),
    ],
)
def test_real_endpoint_failure_arms(stub_endpoint, mode: str, field: str):
    _Stub.mode = mode
    policy = make_policy(model=ModelSpec())
    environ = {"AUTO_MODEL_URL": stub_endpoint, "AUTO_MODEL_NAME": "m"}
    out = asyncio.run(score_request(policy, policy.classes[0], req(), environ=environ))
    assert getattr(out, field) is not None
    assert getattr(out, "unreachable" if field == "malformed" else "malformed") is None


def test_stdlib_client_refuses_a_missing_body():
    with pytest.raises(OSError):
        _post_json("http://127.0.0.1:1/v1/systemone", {}, {}, 0.05)


# --- decide: the broker's one call --------------------------------------


async def test_decide_model_unconfigured_clears_without_score_fields():
    result = await run_decide(post=never_post)
    assert result.cleared and result.model is None and result.score is None
    reason, fields = result.audit_fields(make_policy())
    assert reason == "auto_granted:data_write"
    assert set(fields) == {"auto_class", "auto_policy_sha256"}
    assert fields["auto_policy_sha256"] == make_policy().sha256


async def test_decide_without_model_block_clears():
    result = await run_decide(policy=make_policy(model=None), post=never_post)
    assert result.cleared


async def test_decide_model_low_score_clears_and_spends():
    ledger = warmed()
    calls: list[str] = []

    def low(url: str, *rest: Any) -> Any:  # noqa: ANN001, ARG001
        calls.append(url)
        return {"answers": {"gate": {"noul": 0.19}}}

    result = await run_decide(
        policy=make_policy(model=ModelSpec()), ledger=ledger,
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}, post=low,
    )
    assert result.cleared and (result.model, result.score) == ("clef", 0.19)
    assert len(calls) == 1
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 1
    _, fields = result.audit_fields(make_policy())
    assert fields["auto_model"] == "clef" and fields["auto_score"] == 0.19


async def test_decide_model_high_score_asks_and_spends_nothing():
    ledger = warmed()

    def high(url: str, *rest: Any) -> Any:  # noqa: ANN001, ARG001
        return {"answers": {"gate": {"noul": 0.2}}}

    result = await run_decide(
        policy=make_policy(model=ModelSpec()), ledger=ledger,
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}, post=high,
    )
    assert not result.cleared and result.reason is AutoReason.MODEL_HIGH
    assert (result.model, result.score, result.class_name) == ("clef", 0.2, "data_write")
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


@pytest.mark.parametrize(
    ("post_body", "reason"),
    [
        ("down", AutoReason.MODEL_UNREACHABLE),
        ("bad", AutoReason.MODEL_MALFORMED),
    ],
)
async def test_decide_model_unreachable_or_malformed_when_configured_asks(post_body: str, reason: AutoReason):
    ledger = warmed()

    def failing(url: str, *rest: Any) -> Any:  # noqa: ANN001, ARG001
        if post_body == "down":
            raise OSError("connection refused")
        return {"answers": {}}

    result = await run_decide(
        policy=make_policy(model=ModelSpec()), ledger=ledger,
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}, post=failing,
    )
    assert not result.cleared and result.reason is reason
    assert result.error is not None and ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


async def test_decide_never_consults_the_model_outside_a_class_or_past_a_condition():
    result = await run_decide(
        request=req(operation="file.truncate"),
        policy=make_policy(model=ModelSpec()),
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"},
        post=never_post,
    )
    assert result.reason is AutoReason.OUT_OF_CLASS
    result = await run_decide(
        ledger=AutoLedger(),
        policy=make_policy(model=ModelSpec()),
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"},
        post=never_post,
    )
    assert result.reason is AutoReason.FIRST_USE
    result = await run_decide(pending_for_account=True, post=never_post)
    assert result.reason is AutoReason.PENDING_CARD


async def test_decide_auto_off_asks():
    assert (await run_decide(policy=None, post=never_post)).reason is AutoReason.AUTO_OFF


def test_audit_fields_refuse_an_asking_result():
    with pytest.raises(ValueError, match="cleared result only"):
        AutoResult(AutoVerdict.ASK, AutoReason.FLOOR).audit_fields(make_policy())


def test_policy_digest_tracks_the_rule_set():
    base = make_policy().sha256
    assert base == make_policy().sha256
    assert len(base) == 64
    assert make_policy(threshold=0.3).sha256 != base
    changed = make_policy(classes=(AutoClass("other", "webdav", "main", ("Work",), frozenset({"file.mkdir"})),))
    assert changed.sha256 != base
    assert make_policy(floor_ops=frozenset({"x"})).sha256 != base


# --- the boot notice ----------------------------------------------------


def test_notice_lists_active_classes_floor_and_model():
    n = notice(make_policy(), environ={})
    assert n is not None
    assert [c.name for c in n.classes] == ["data_write"]
    assert n.floor == FLOOR_SUMMARY
    assert n.model.startswith("off")
    off_class = make_policy(classes=(AutoClass("a", "webdav", "main", ("Work",), frozenset(), enabled=False),))
    assert notice(off_class) is None
    configured = notice(
        make_policy(model=ModelSpec()), environ={"AUTO_MODEL_URL": "u", "AUTO_MODEL_NAME": "clef:27b"}
    )
    assert configured is not None and configured.model == "clef:27b — a request scores at or above 0.2 asks"
    unconfigured = notice(make_policy(model=ModelSpec()), environ={})
    assert unconfigured is not None and unconfigured.model.startswith("off — no endpoint")


def test_notice_dataclass_defaults():
    assert AutoNotice(classes=()).model == "" and AutoNotice(classes=()).floor == FLOOR_SUMMARY


# --- remaining branches, each a real arm --------------------------------


def test_top_level_enabled_must_be_a_boolean():
    with pytest.raises(AutoConfigError, match="boolean"):
        from_config({"enabled": "yes"}, REGISTRY, defaults=DEFAULTS)


def test_blank_lines_in_an_audit_file_are_skipped(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text('{"decision": "submitted"}\n\n   \n{"decision": "executed"}\n', encoding="utf-8")
    assert [r["decision"] for r in iter_audit_records(path)] == ["submitted", "executed"]


def test_match_class_with_no_policy_or_an_empty_resource_is_no_match():
    assert match_class(None, REGISTRY, req()) is None
    hollow = PolicyRegistry({"file.mkdir": OperationClass.GATED}, frozenset({"webdav"}), lambda raw, backend: ())
    assert match_class(make_policy(), hollow, req()) is None


def test_score_request_with_no_model_block_is_not_configured():
    out = asyncio.run(score_request(make_policy(model=None), make_policy().classes[0], req(), post=never_post))
    assert out.configured is False


async def test_decide_model_block_unset_at_call_time_clears_on_deterministic_conditions():
    """A model block with both endpoint variables unset is the OFF model
    (decision 4): deterministic conditions alone, nothing sent, no score."""
    result = await run_decide(policy=make_policy(model=ModelSpec()), environ={}, post=never_post)
    assert result.cleared and result.model is None and result.score is None


async def test_decide_malformed_answer_asks():
    def nonsense(url: str, *rest: Any) -> Any:  # noqa: ANN001, ARG001
        return {"answers": {"other": {"noul": 0.1}}}

    result = await run_decide(
        policy=make_policy(model=ModelSpec()),
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"},
        post=nonsense,
    )
    assert result.reason is AutoReason.MODEL_MALFORMED and result.error == "no usable score"
    assert run_evaluate().reason is AutoReason.CLEARED  # nothing was spent: the next request still clears


async def test_decide_half_configured_endpoint_at_call_time_asks():
    result = await run_decide(
        policy=make_policy(model=ModelSpec()),
        environ={"AUTO_MODEL_URL": "http://m"},
        post=never_post,
    )
    assert result.reason is AutoReason.MODEL_UNREACHABLE
    assert result.error == "half-configured endpoint"


# --- F-AUTO-1 review batch (2026-12-25) ----------------------------------


def _decoding_norm(raw: Any, backend: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(Reason.MALFORMED_RESOURCE)
    decoded = urllib.parse.unquote(raw)
    parts = tuple(p for p in decoded.strip().strip("/").split("/") if p)
    if not parts:
        raise PolicyError(Reason.EMPTY_RESOURCE)
    return parts


def _plain_norm(raw: Any, backend: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(Reason.MALFORMED_RESOURCE)
    parts = tuple(p for p in raw.strip().strip("/").split("/") if p)
    if not parts:
        raise PolicyError(Reason.EMPTY_RESOURCE)
    return parts


def _registry_with(normalizer: Any) -> PolicyRegistry:
    table = {
        "file.mkdir": OperationClass.GATED,
        "file.upload": OperationClass.GATED,
        "file.move": OperationClass.GATED,
        "file.delete": OperationClass.GATED,
    }
    return PolicyRegistry(table, frozenset({"webdav", "s3"}), normalizer)


DECODING_REGISTRY = _registry_with(_decoding_norm)
#: byte-exact: neither decodes nor folds (the data broker registry)
BYTE_EXACT_REGISTRY = _registry_with(_plain_norm)


def _work_policy() -> AutoPolicy:
    cls = AutoClass("data_write", "webdav", "main", ("Work",), frozenset({"file.upload"}))
    return AutoPolicy(classes=(cls,))


def test_encoded_floor_asks_after_the_plain_path_was_seen():
    policy = _work_policy()
    ledger = AutoLedger()
    ledger.note_seen(
        "data_write", resource_key(DECODING_REGISTRY, "webdav", "main", "Work/.env")
    )
    for resource in ("Work/.env", "Work/%2Eenv", "Work/%252Eenv"):
        result = evaluate(
            policy,
            DECODING_REGISTRY,
            req(resource=resource, operation="file.upload"),
            ledger=ledger,
            now=NOW,
            pending_for_account=False,
        )
        assert (result.verdict, result.reason) == (AutoVerdict.ASK, AutoReason.FLOOR)


def test_owner_resource_regex_matches_the_decoded_form():
    policy = make_policy(floor_resources=(re.compile(r"^Work/private$"),))
    assert floor_hit(policy, "file.mkdir", "Work/%70rivate") == "owner deny list (resource)"
    result = run_evaluate(policy=policy, request=req(resource="Work/%70rivate"))
    assert result.reason is AutoReason.FLOOR


def test_percent_encoded_floor_asks_with_a_non_decoding_normalizer():
    registry = _registry_with(_plain_norm)
    policy = _work_policy()
    ledger = AutoLedger()
    # the un-decoded component is already seen: without the decode fallback
    # this request would clear instead of asking
    ledger.note_seen("data_write", ("webdav", "main", "Work", "%2Eenv"))
    result = evaluate(
        policy,
        registry,
        req(resource="Work/%2Eenv", operation="file.upload"),
        ledger=ledger,
        now=NOW,
        pending_for_account=False,
    )
    assert result.reason is AutoReason.FLOOR


def test_class_scope_normalizing_to_a_floor_marker_is_refused_at_parse():
    with pytest.raises(AutoConfigError, match="floor"):
        from_config({"classes": [row(resource="Work/%2Eenv")]}, DECODING_REGISTRY, environ={})


async def test_decide_parallel_requests_are_serialized_and_budget_holds():
    cls = AutoClass(
        "data_write",
        "webdav",
        "main",
        ("Work", "Projects"),
        frozenset({"file.upload"}),
        frozenset({AutoCondition.NO_OVERWRITE}),
        budget=2,
        burst=2,
    )
    policy = AutoPolicy(classes=(cls,), model=ModelSpec())
    ledger = warmed()
    environ = {"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}
    in_flight = 0
    max_in_flight = 0
    guard = threading.Lock()

    def post(url: str, body: dict[str, Any], headers: dict[str, str], timeout_s: float) -> Any:
        nonlocal in_flight, max_in_flight
        with guard:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
        threading.Event().wait(0.02)
        with guard:
            in_flight -= 1
        return {"answers": {"gate": {"noul": 0.1}}}

    results = await asyncio.gather(
        *[
            decide(
                policy,
                REGISTRY,
                req(),
                ledger=ledger,
                now=NOW,
                pending_for_account=False,
                environ=environ,
                post=post,
            )
            for _ in range(6)
        ]
    )
    cleared = [r for r in results if r.cleared]
    asks = [r for r in results if not r.cleared]
    assert len(cleared) == 2
    assert [r.reason for r in asks] == [AutoReason.BURST] * 4
    assert max_in_flight == 1
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 2


async def test_decide_pending_callable_is_read_inside_the_decision_lock():
    policy = make_policy(model=ModelSpec())
    ledger = warmed()
    environ = {"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "clef"}
    state = {"pending": False}
    lock_states: list[bool] = []

    def pending() -> bool:
        lock_states.append(ledger.decision_lock().locked())
        return state["pending"]

    calls: list[int] = []

    def post(url: str, *rest: Any) -> Any:  # noqa: ANN001, ARG001
        calls.append(1)
        state["pending"] = True
        return {"answers": {"gate": {"noul": 0.1}}}

    first, second = await asyncio.gather(
        decide(
            policy,
            REGISTRY,
            req(),
            ledger=ledger,
            now=NOW,
            pending_for_account=pending,
            environ=environ,
            post=post,
        ),
        decide(
            policy,
            REGISTRY,
            req(),
            ledger=ledger,
            now=NOW,
            pending_for_account=pending,
            environ=environ,
            post=post,
        ),
    )
    assert first.cleared
    assert second.reason is AutoReason.PENDING_CARD
    assert len(calls) == 1
    assert lock_states == [True, True]


def test_defaults_only_plus_three_variables_gives_a_configured_model():
    env = {
        "AUTO_MODEL_URL": "http://m",
        "AUTO_MODEL_NAME": "clef",
        "AUTO_MODEL_API_KEY": "k",
    }
    policy = from_config(None, REGISTRY, defaults=DEFAULTS, environ=env)
    assert policy is not None
    assert policy.model == ModelSpec()
    assert policy.is_configured_for_model(env) is True


def test_defaults_only_with_no_variables_gives_default_model_and_off_notice():
    policy = from_config(None, REGISTRY, defaults=DEFAULTS, environ={})
    assert policy is not None
    assert policy.model == ModelSpec()
    n = notice(policy, environ={})
    assert n is not None and n.model.startswith("off")


@pytest.mark.parametrize(
    "env", [{"AUTO_MODEL_URL": "http://m"}, {"AUTO_MODEL_NAME": "clef"}]
)
def test_defaults_only_with_one_endpoint_variable_refuses(env: dict[str, str]):
    with pytest.raises(AutoConfigError, match="half-configured"):
        from_config(None, REGISTRY, defaults=DEFAULTS, environ=env)
    with pytest.raises(AutoConfigError, match="half-configured"):
        from_config({"classes": [row()]}, REGISTRY, environ=env)


class _BrokerReason:
    def __init__(self, value: str) -> None:
        self.value = value


class _BrokerPolicyError(Exception):
    """A broker's own normalizer exception: not the core PolicyError."""

    def __init__(self, reason: _BrokerReason) -> None:
        self.reason = reason
        super().__init__("broker policy refusal")


def _broker_exception() -> Exception:
    return _BrokerPolicyError(_BrokerReason("normalization_failure"))


def _plain_exception() -> Exception:
    return ValueError("plain failure")


@pytest.mark.parametrize(
    ("make_exc", "detail", "type_name"),
    [(_broker_exception, "normalization_failure", "_BrokerPolicyError"),
     (_plain_exception, None, "ValueError")],
)
def test_normalizer_failure_never_escapes(
    make_exc: Any, detail: str | None, type_name: str
):
    def boom(raw: Any, backend: str) -> tuple[str, ...]:
        raise make_exc()

    registry = _registry_with(boom)
    policy = make_policy()
    result = evaluate(policy, registry, req(), ledger=AutoLedger(), now=NOW,
                      pending_for_account=False)
    assert result.reason is AutoReason.NORMALIZATION_FAILURE

    async def run() -> AutoResult:
        return await decide(
            policy, registry, req(), ledger=AutoLedger(), now=NOW,
            pending_for_account=False, environ={},
        )

    assert asyncio.run(run()).reason is AutoReason.NORMALIZATION_FAILURE

    ledger = AutoLedger()
    record = {
        "decision": "executed",
        "backend": "webdav",
        "account": "main",
        "resource": "Work/Projects/report",
        "operation": "file.upload",
        "reason": "ok",
        "timestamp": NOW.isoformat(),
    }
    with pytest.raises(ValueError, match="does not normalize") as replay_err:
        ledger.replay(policy, registry, [record], NOW)
    if detail is not None:
        assert detail in str(replay_err.value)

    with pytest.raises(AutoConfigError, match="normalize") as config_err:
        from_config({"classes": [row()]}, registry, environ={})
    assert (detail or type_name) in str(config_err.value)


SIBLING_VERBS = (
    "redact", "redacts", "redacted", "redacting", "redaction",
    "delegate", "delegates", "delegated", "delegation", "delegations",
    "share", "shares", "shared", "sharing",
    "remove", "removes", "removed", "removal",
    "unlink", "unlinks", "unlinked",
    "rm",
    "ban", "bans", "banned",
    "kick", "kicks", "kicked",
    "moderate", "moderates", "moderated", "moderation",
)


@pytest.mark.parametrize("token", SIBLING_VERBS)
def test_every_sibling_verb_is_on_the_floor(token: str):
    assert floor_hit(None, token, "Work") is not None
    assert floor_hit(None, f"file.{token}", "Work") is not None


@pytest.mark.parametrize("token", ["write", "move"])
def test_write_and_move_are_not_floored(token: str):
    assert floor_hit(None, token, "Work") is None
    assert floor_hit(None, f"file.{token}", "Work") is None


def test_floor_summary_names_the_sibling_groups():
    assert (
        "redaction, delegation, sharing, removal, unlinking, bans, kicks and moderation"
        in FLOOR_SUMMARY
    )


def test_bounded_text_cuts_bytes_not_characters_and_replaces_controls():
    text = "é" * 10  # two UTF-8 bytes per character
    cut = auto._bounded_text(text, 5)
    assert len(cut.encode("utf-8")) <= 5
    assert cut == "é" * 2  # a cut never ends in a partial character
    assert auto._bounded_text("é", 1) == ""
    assert auto._bounded_text("a\x00b\nc\td", 100) == "a b c d"
    # A lone surrogate cannot be encoded as UTF-8: it is replaced, never raised.
    assert auto._bounded_text("abc\ud800def", 100) == "abc?def"


async def test_decide_with_a_lone_surrogate_in_the_text_asks_never_raises():
    """Agent-supplied text that cannot be encoded as UTF-8 (a lone
    surrogate, which JSON accepts) must not escape the model stage as
    UnicodeEncodeError: it asks like any other failed model call."""
    ledger = warmed()
    for field in ("arguments", "justification"):
        result = await run_decide(
            policy=make_policy(model=ModelSpec()),
            request=req(**{field: "abc\ud800def"}),
            ledger=ledger,
            environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "unit-model"},
            post=never_post,
        )
        assert result.verdict is AutoVerdict.ASK
        assert result.reason is AutoReason.MODEL_UNREACHABLE, field
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


def test_model_state_bounds_every_field_in_bytes():
    cls = make_policy().classes[0]
    long_two_byte = "é" * 2000
    request = req(
        backend=long_two_byte,
        account=long_two_byte,
        resource=long_two_byte,
        operation=long_two_byte,
        justification=long_two_byte,
        arguments=long_two_byte,
    )
    state = auto.model_state(make_policy(), cls, request)["request"]
    for field in ("backend", "account", "resource", "operation"):
        assert len(state[field].encode("utf-8")) <= MODEL_FIELD_BYTES
        assert "\ufffd" not in state[field]
    assert len(state["arguments"].encode("utf-8")) <= MODEL_WINDOW_BYTES
    assert len(state["justification"].encode("utf-8")) <= MODEL_JUSTIFICATION_BYTES
    assert "\ufffd" not in state["arguments"] and "\ufffd" not in state["justification"]


async def test_decide_invalid_model_name_asks_and_spends_nothing():
    ledger = warmed()
    result = await run_decide(
        policy=make_policy(model=ModelSpec()),
        ledger=ledger,
        environ={"AUTO_MODEL_URL": "http://m", "AUTO_MODEL_NAME": "bad\nname"},
        post=never_post,
    )
    assert result.reason is AutoReason.MODEL_UNREACHABLE
    assert result.error == "invalid model name"
    assert ledger.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


def test_prune_drops_an_expired_entry_and_keeps_one_inside_the_window():
    ledger = AutoLedger()
    key = ("webdav", "main", "Work", "a")
    ledger.note_cleared("data_write", key, NOW - auto.BUDGET_WINDOW - timedelta(seconds=1))
    ledger.note_cleared("data_write", key, NOW - timedelta(hours=1))
    assert ledger.clears_in("data_write", NOW, timedelta(days=2)) == 2
    ledger.prune(NOW)
    assert ledger.clears_in("data_write", NOW, timedelta(days=2)) == 1


# --- F-AUTO-2 review batch (2026-12-25): finding 19, resource floor spellings ---

#: The review's second pass, probe rows B8 (the fullwidth spelling on a
#: byte-exact registry) and B9 (separator spellings of listed markers),
#: then the spellings its finding 19 names and their case, separator,
#: fullwidth and percent-encoded variants. Every row must ask with the
#: floor, unseen and seen once.
_PROBE_B8 = ["Work/．ｅｎｖ", "Work/．ＥＮＶ", "Work/ｓｅｃｒｅｔ"]
_PROBE_B9 = ["Work/private-key", "Work/PRIVATE-KEY", "Work/id-rsa", "Work/ID-ED25519"]
_FINDING_19_NAMED = [
    ".netrc",
    "Work/.netrc",
    "Work/.pem",
    "Work/.key",
    "Work/privkey.pem",
    "Work/tls.key",
    "Work/tls-key",
    "Work/tls_key",
    "Work/privkey",
    "Work/priv-key",
    "Work/id_ecdsa",
    "Work/id-dsa",
    "Work/.ＰＥＭ",
]
_FINDING_19_VARIANTS = [
    "Work/PRIVATE_KEY",
    "Work/private_key",
    "Work/PRIVATEKEY",
    "Work/Private Key",
    "Work/private.key",
    "Work/ＰＲＩＶＡＴＥ－ＫＥＹ",
    "Work/ｐｒｉｖａｔｅ＿ｋｅｙ",
    "Work/ID_RSA",
    "Work/id.ed25519",
    "Work/ＩＤ＿ＲＳＡ",
    "Work/ＩＤ－ＥＤ２５５１９",
    "Work/.ＥＮＶ",
    "Work/．ｅｎｖ.local",
    "Work/ｔｌｓ．ｋｅｙ",
    "Work/．ｎｅｔｒｃ",
    "Work/private%2Dkey",
    "Work/PRIVATE%2dKEY",
    "Work/id%2Drsa",
    "Work/id%2Ded25519",
    "Work/private%5Fkey",
    "Work/tls%5Fkey",
    "Work/%2Eenv",
    "Work/%2Enetrc",
    "Work/%2Epem",
    "Work/%2Ekey",
    "Work/%2Denv",
    "Work/%5Fnetrc",
    "Work/%20pem",
    "Work/．%２Ｅenv",
    "Work/％２Ｅｅｎｖ",
    "Work/%Ｅnv",
    "Work/private%20key",
    "Work/pri.vate.key",
    # format characters are not letters and cannot split a marker
    "Work/priv\u200bkey",
    "Work/.\u200benv",
    "Work/priv\u00adkey",
]
FLOOR_SPELLING_FORMS = _PROBE_B8 + _PROBE_B9 + _FINDING_19_NAMED + _FINDING_19_VARIANTS


def _fullwidth(text: str) -> str:
    """ASCII printable to its fullwidth spelling; the space to U+3000."""
    return "".join(
        chr(ord(ch) - 0x20 + 0xFF00) if "!" <= ch <= "~" else chr(0x3000) if ch == " " else ch
        for ch in text
    )


def _spelling_forms(marker: str) -> list[str]:
    """Every separator spelling of one listed marker, with its case,
    fullwidth and percent-encoded variants."""
    dotted = marker.startswith(".")
    words = marker.removeprefix(".").split("_")
    forms = [f"Work/{marker}", f"Work/{urllib.parse.quote(marker, safe='')}"]
    for sep in ("-", "_", ".", " "):
        spelled = sep.join(words) if dotted else marker.replace("_", sep)
        for name in (spelled, spelled.upper(), spelled.title(), f"my-{spelled}-old"):
            forms.append(f"Work/{name}")
        full = _fullwidth(spelled)
        if full != spelled:
            forms.append(f"Work/{full}")
    return forms


def _every_marker_spelling() -> list[tuple[str, str]]:
    return [(marker, form) for marker in auto.FLOOR_RESOURCE_MARKERS for form in _spelling_forms(marker)]


@pytest.mark.parametrize(("marker", "resource"), _every_marker_spelling())
def test_every_marker_is_floored_in_every_separator_spelling(marker: str, resource: str):
    assert floor_hit(None, "file.upload", resource) == "floor resource", (marker, resource)


@pytest.mark.parametrize("resource", FLOOR_SPELLING_FORMS)
def test_floor_spelling_asks_unseen_and_seen_once(resource: str):
    registry = DECODING_REGISTRY if "%" in resource else BYTE_EXACT_REGISTRY
    policy = _work_policy()
    key = resource_key(registry, "webdav", "main", resource)
    unseen = evaluate(
        policy,
        registry,
        req(resource=resource, operation="file.upload"),
        ledger=AutoLedger(),
        now=NOW,
        pending_for_account=False,
    )
    seen = AutoLedger()
    seen.note_seen("data_write", key)
    seen_again = evaluate(
        policy,
        registry,
        req(resource=resource, operation="file.upload"),
        ledger=seen,
        now=NOW,
        pending_for_account=False,
    )
    for result in (unseen, seen_again):
        assert result.verdict is AutoVerdict.ASK, (resource, result)
        assert result.reason is AutoReason.FLOOR, (resource, result)
        assert result.error == "floor resource"
    assert seen.has_seen("data_write", key) is True
    assert seen.clears_in("data_write", NOW, auto.BUDGET_WINDOW) == 0


@pytest.mark.parametrize(
    "resource",
    ["Work/notes.txt", "Work/pw", "Work/keyboard", "Work/envelope", "Work/environment", "Work/keynote"],
)
def test_a_similar_harmless_name_still_clears(resource: str):
    ledger = AutoLedger()
    ledger.note_seen("data_write", resource_key(BYTE_EXACT_REGISTRY, "webdav", "main", resource))
    assert floor_hit(None, "file.upload", resource) is None
    result = evaluate(
        _work_policy(),
        BYTE_EXACT_REGISTRY,
        req(resource=resource, operation="file.upload"),
        ledger=ledger,
        now=NOW,
        pending_for_account=False,
    )
    assert result.verdict is AutoVerdict.CLEARED
    assert result.reason is AutoReason.CLEARED


@pytest.mark.parametrize("resource", ["Work/secretary", "Work/passwordless", "Work/my-secrets-guide"])
def test_a_marker_inside_a_longer_word_asks_as_before(resource: str):
    # unchanged from 0.5.0: a false positive asks (finding 20 is about
    # the operation words and stays open)
    ledger = AutoLedger()
    ledger.note_seen("data_write", resource_key(BYTE_EXACT_REGISTRY, "webdav", "main", resource))
    result = evaluate(
        _work_policy(),
        BYTE_EXACT_REGISTRY,
        req(resource=resource, operation="file.upload"),
        ledger=ledger,
        now=NOW,
        pending_for_account=False,
    )
    assert result.reason is AutoReason.FLOOR
    assert result.verdict is AutoVerdict.ASK


@pytest.mark.parametrize("resource", ["Work/keyboard", "Work/keychain", "Work/keystore"])
def test_a_whole_word_marker_inside_a_longer_word_is_not_floored(resource: str):
    # a whole-word marker must stand alone: `keyboard`, `keychain` and
    # `keystore` carry no marker (finding 20 class, not changed here)
    assert floor_hit(None, "file.upload", resource) is None


@pytest.mark.parametrize("resource", _PROBE_B8 + _PROBE_B9 + ["Work/.pem", "Work/tls.key"])
def test_a_class_scope_carrying_a_floor_spelling_is_refused(resource: str):
    with pytest.raises(AutoConfigError, match="is on the floor"):
        from_config({"classes": [row(resource=resource)]}, BYTE_EXACT_REGISTRY, environ={})
