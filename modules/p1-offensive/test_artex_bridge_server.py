
import http.client
import json
import threading
import uuid

import pytest

from artex_bridge import ArtexBridge
from artex_bridge_server import create_server


TOKEN = "test-secret-token"
SESSION = "authorized-test-session"
TARGET = "https://orchidisland.immo/"


@pytest.fixture
def running_server(monkeypatch):
    monkeypatch.setenv("P1_ARTEX_BRIDGE_TOKEN", TOKEN)

    released = []
    outcomes = []
    events = []

    bridge = ArtexBridge(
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

    server = create_server(bridge, host="127.0.0.1", port=0)

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    thread.start()

    yield {
        "host": server.server_address[0],
        "port": server.server_address[1],
        "released": released,
        "outcomes": outcomes,
        "events": events,
    }

    server.shutdown()
    server.server_close()
    bridge.close()
    thread.join(timeout=2)


def request(server, path, payload=None, token=TOKEN, method="POST"):
    connection = http.client.HTTPConnection(
        server["host"],
        server["port"],
        timeout=3,
    )

    body = None
    headers = {}

    if payload is not None:
        body = json.dumps(payload)
        headers["Content-Type"] = "application/json"

    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    connection.request(method, path, body=body, headers=headers)

    response = connection.getresponse()
    response_body = response.read()

    connection.close()

    return response.status, json.loads(response_body)


def make_payload():
    return {
        "operation_id": str(uuid.uuid4()),
        "target": TARGET,
        "method": "GET",
        "authorization_session": SESSION,
    }


def test_server_binds_to_loopback_only():
    with pytest.raises(ValueError):
        create_server(
            bridge=ArtexBridge(),
            host="0.0.0.0",
            port=8765,
        )


def test_preflight_endpoint_authorizes_operation(running_server):
    payload = make_payload()

    status, result = request(
        running_server,
        "/preflight",
        payload,
    )

    assert status == 200
    assert result["allowed"] is True
    assert result["operation_id"] == payload["operation_id"]


def test_complete_endpoint_records_http_result(running_server):
    payload = make_payload()

    status, preflight = request(
        running_server,
        "/preflight",
        payload,
    )

    assert status == 200

    status, result = request(
        running_server,
        "/complete",
        {
            "operation_id": preflight["operation_id"],
            "status": 200,
            "latency_ms": 80.5,
            "error_type": None,
        },
    )

    assert status == 200
    assert result["completed"] is True
    assert len(running_server["outcomes"]) == 1
    assert running_server["outcomes"][0][1] == 200


def test_release_endpoint_releases_capacity(running_server):
    payload = make_payload()

    status, preflight = request(
        running_server,
        "/preflight",
        payload,
    )

    assert status == 200

    operation_id = preflight["operation_id"]

    status, result = request(
        running_server,
        "/release",
        {"operation_id": operation_id},
    )

    assert status == 200
    assert result["released"] is True
    assert operation_id in running_server["released"]


def test_missing_token_is_rejected(running_server):
    status, result = request(
        running_server,
        "/preflight",
        make_payload(),
        token=None,
    )

    assert status == 401
    assert "error" in result


def test_invalid_token_is_rejected(running_server):
    status, result = request(
        running_server,
        "/preflight",
        make_payload(),
        token="wrong-token",
    )

    assert status == 403
    assert "error" in result


def test_unknown_endpoint_is_rejected(running_server):
    status, result = request(
        running_server,
        "/unknown",
        {},
    )

    assert status == 404
    assert "error" in result


def test_get_method_is_rejected(running_server):
    status, result = request(
        running_server,
        "/preflight",
        method="GET",
    )

    assert status == 405
    assert "error" in result


def test_invalid_json_content_type_is_rejected(running_server):
    connection = http.client.HTTPConnection(
        running_server["host"],
        running_server["port"],
        timeout=3,
    )

    connection.request(
        "POST",
        "/preflight",
        body='{"test": true}',
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "text/plain",
        },
    )

    response = connection.getresponse()
    body = json.loads(response.read())
    connection.close()

    assert response.status == 400
    assert "error" in body

