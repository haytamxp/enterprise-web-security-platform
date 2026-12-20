
import uuid

import pytest

from artex_bridge import ArtexBridge, BridgeError


TOKEN = "test-secret-token"
SESSION = "authorized-test-session"
TARGET = "https://orchidisland.immo/"


@pytest.fixture
def bridge(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    released = []
    outcomes = []
    events = []

    instance = ArtexBridge(
        authorize_target=lambda target, session: (
            target == TARGET and session == SESSION
        ),
        check_breaker=lambda target: True,
        acquire_capacity=lambda target, operation_id: (
            lambda: released.append(operation_id)
        ),
        record_outcome=lambda target, status, latency, error: (
            outcomes.append((target, status, latency, error))
        ),
        log_event=lambda event, details: (
            events.append((event, details))
        ),
    )

    instance.test_released = released
    instance.test_outcomes = outcomes
    instance.test_events = events

    yield instance

    instance.close()


def make_payload():
    return {
        "operation_id": str(uuid.uuid4()),
        "target": TARGET,
        "method": "GET",
        "authorization_session": SESSION,
    }


def test_preflight_authorizes_and_reserves(bridge):
    payload = make_payload()

    result = bridge.preflight(payload, TOKEN)

    assert result["allowed"] is True
    assert result["operation_id"] == payload["operation_id"]
    assert payload["operation_id"] in bridge._leases

    assert any(
        event == "preflight_allowed"
        for event, details in bridge.test_events
    )


def test_preflight_rejects_invalid_token(bridge):
    with pytest.raises(BridgeError):
        bridge.preflight(make_payload(), "wrong-token")


def test_preflight_fails_closed_without_controls(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    instance = ArtexBridge()

    try:
        with pytest.raises(BridgeError):
            instance.preflight(make_payload(), TOKEN)
    finally:
        instance.close()


def test_preflight_rejects_unauthorized_target(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    instance = ArtexBridge(
        authorize_target=lambda target, session: False,
        check_breaker=lambda target: True,
        acquire_capacity=lambda target, op: lambda: None,
        record_outcome=lambda *args: None,
        log_event=lambda event, details: None,
    )

    try:
        with pytest.raises(BridgeError):
            instance.preflight(make_payload(), TOKEN)

        assert len(instance._leases) == 0
    finally:
        instance.close()


def test_preflight_rejects_open_circuit_breaker(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    instance = ArtexBridge(
        authorize_target=lambda target, session: True,
        check_breaker=lambda target: False,
        acquire_capacity=lambda target, op: lambda: None,
        record_outcome=lambda *args: None,
        log_event=lambda event, details: None,
    )

    try:
        with pytest.raises(BridgeError):
            instance.preflight(make_payload(), TOKEN)

        assert len(instance._leases) == 0
    finally:
        instance.close()


def test_complete_records_result_and_releases(bridge):
    payload = make_payload()

    bridge.preflight(payload, TOKEN)

    result = bridge.complete({
        "operation_id": payload["operation_id"],
        "status": 200,
        "latency_ms": 125.5,
        "error_type": None,
    }, TOKEN)

    assert result["completed"] is True
    assert len(bridge.test_outcomes) == 1

    recorded = bridge.test_outcomes[0]

    assert recorded[0] == TARGET
    assert recorded[1] == 200
    assert recorded[2] == 125.5
    assert recorded[3] is None

    assert payload["operation_id"] in bridge.test_released
    assert payload["operation_id"] not in bridge._leases


def test_release_frees_reservation(bridge):
    payload = make_payload()

    bridge.preflight(payload, TOKEN)

    result = bridge.release({
        "operation_id": payload["operation_id"]
    }, TOKEN)

    assert result["released"] is True
    assert payload["operation_id"] in bridge.test_released
    assert payload["operation_id"] not in bridge._leases


def test_complete_rejects_invalid_status(bridge):
    payload = make_payload()

    bridge.preflight(payload, TOKEN)

    with pytest.raises(BridgeError):
        bridge.complete({
            "operation_id": payload["operation_id"],
            "status": 999,
            "latency_ms": 100,
        }, TOKEN)

    # Invalid result must not consume the lease.
    assert payload["operation_id"] in bridge._leases
    assert payload["operation_id"] not in bridge.test_released


def test_expired_lease_is_released(bridge):
    payload = make_payload()

    bridge.preflight(payload, TOKEN)

    operation_id = payload["operation_id"]

    # Simulate expiration without waiting for the TTL.
    bridge._leases[operation_id].expires_at = 0

    bridge._cleanup_expired()

    assert operation_id not in bridge._leases
    assert operation_id in bridge.test_released


def test_preflight_fails_closed_when_audit_logging_fails(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    released = []

    def failing_logger(event, details):
        raise OSError("Simulated log write failure")

    instance = ArtexBridge(
        authorize_target=lambda target, session: True,
        check_breaker=lambda target: True,
        acquire_capacity=lambda target, operation_id: (
            lambda: released.append(operation_id)
        ),
        record_outcome=lambda *args: None,
        log_event=failing_logger,
    )

    payload = make_payload()

    try:
        with pytest.raises(BridgeError):
            instance.preflight(payload, TOKEN)

        # Capacity must be released if audit logging fails.
        assert payload["operation_id"] in released
        assert payload["operation_id"] not in instance._leases

    finally:
        instance.close()
