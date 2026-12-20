
"""
ARTEX <-> P1 Security Bridge.

Lifecycle:
- preflight: validate authorization, circuit state and reserve capacity.
- complete: record the HTTP outcome and release capacity.
- release: release capacity when ARTEX abandons an operation.

Security:
- Authorization sessions must be validated server-side by P1.
- Audit logging is mandatory (fail-closed).
- Leases expire automatically.
- Concurrent completion and release are protected.
- No HTTP request is executed by this module.
"""

from __future__ import annotations

import hmac
import math
import os
import threading
import time
import uuid

from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit


@dataclass
class Lease:
    operation_id: str
    target: str
    method: str
    created_at: float
    expires_at: float
    release_callback: Callable[[], None]
    completing: bool = False
    releasing: bool = False


class BridgeError(Exception):
    """Raised when a bridge operation is rejected."""


class ArtexBridge:

    ALLOWED_METHODS = {"GET"}

    ALLOWED_ERROR_TYPES = {
        "timeout",
        "connection_error",
        "redirect_error",
        "request_error",
        "other",
    }

    def __init__(
        self,
        authorize_target: Callable | None = None,
        check_breaker: Callable | None = None,
        acquire_capacity: Callable | None = None,
        record_outcome: Callable | None = None,
        log_event: Callable | None = None,
        lease_ttl: int = 60,
        cleanup_interval: float = 1.0,
    ):
        self.authorize_target = authorize_target
        self.check_breaker = check_breaker
        self.acquire_capacity = acquire_capacity
        self.record_outcome = record_outcome
        self.log_event = log_event

        self.lease_ttl = max(5, int(lease_ttl))
        self.cleanup_interval = max(0.25, float(cleanup_interval))

        self._leases: dict[str, Lease] = {}
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._closed = False

        self._token = os.environ.get(
            "P1_ARTEX_BRIDGE_TOKEN", ""
        ).strip()

        self._cleanup_thread = threading.Thread(
            target=self._cleanup_worker,
            name="p1-artex-lease-cleanup",
            daemon=True,
        )
        self._cleanup_thread.start()

    # ---------------------------------------------------------
    # Lifecycle
    # ---------------------------------------------------------

    def close(self) -> None:
        """Stop the cleanup worker and release active reservations."""

        with self._lock:
            if self._closed:
                return
            self._closed = True

        self._stop_event.set()

        if self._cleanup_thread.is_alive():
            self._cleanup_thread.join(timeout=2)

        with self._lock:
            operation_ids = list(self._leases.keys())

        errors = []

        for operation_id in operation_ids:
            try:
                self._release_lease(operation_id)
            except Exception as exc:
                errors.append(exc)

        if errors:
            raise BridgeError(
                "One or more capacity reservations could not be released."
            ) from errors[0]

    def _cleanup_worker(self) -> None:
        while not self._stop_event.wait(self.cleanup_interval):
            try:
                self._cleanup_expired()
            except Exception:
                # A failed release remains registered and can be retried.
                pass

    # ---------------------------------------------------------
    # Authentication
    # ---------------------------------------------------------

    def _authenticate(self, token: str) -> None:
        if not self._token:
            raise BridgeError(
                "Bridge authentication is not configured."
            )

        if not isinstance(token, str) or not token:
            raise BridgeError("Authentication failed.")

        if not hmac.compare_digest(self._token, token):
            raise BridgeError("Authentication failed.")

    # ---------------------------------------------------------
    # Input validation
    # ---------------------------------------------------------

    @staticmethod
    def _validate_target(target: str) -> str:
        if not isinstance(target, str) or not target.strip():
            raise BridgeError("Missing target.")

        target = target.strip()

        if any(ord(char) < 32 or ord(char) == 127 for char in target):
            raise BridgeError("Control characters are forbidden.")

        try:
            parsed = urlsplit(target)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError as exc:
            raise BridgeError("Invalid target URL.") from exc

        if parsed.scheme not in ("http", "https"):
            raise BridgeError("Only HTTP and HTTPS are accepted.")

        if not hostname or parsed.username or parsed.password:
            raise BridgeError("Invalid target authority.")

        if not parsed.netloc:
            raise BridgeError("Invalid target authority.")

        return target

    @staticmethod
    def _safe_target_label(target: str) -> str:
        """Return only the origin, never the path, query or credentials."""

        try:
            parsed = urlsplit(target)
            hostname = parsed.hostname or "unknown"
            port = parsed.port

            if port is not None:
                hostname = f"{hostname}:{port}"

            return f"{parsed.scheme}://{hostname}"

        except Exception:
            return "[invalid-target]"

    @staticmethod
    def _validate_operation_id(operation_id: str) -> str:
        try:
            return str(uuid.UUID(str(operation_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise BridgeError("Invalid operation_id.") from exc

    # ---------------------------------------------------------
    # Logging
    # ---------------------------------------------------------

    def _log(self, event: str, details: dict) -> None:
        if not callable(self.log_event):
            raise BridgeError(
                "Security audit logger is not configured."
            )

        try:
            self.log_event(event, details)
        except Exception as exc:
            raise BridgeError(
                "Security audit logging failed; operation refused."
            ) from exc

    # ---------------------------------------------------------
    # Lease management
    # ---------------------------------------------------------

    def _release_lease(self, operation_id: str) -> bool:
        """
        Release a reservation exactly once.

        If the callback fails, the lease stays registered so that
        a later cleanup cycle can retry the release.
        """

        with self._lock:
            lease = self._leases.get(operation_id)

            if lease is None:
                return False

            if lease.completing or lease.releasing:
                return False

            lease.releasing = True

        try:
            lease.release_callback()

        except Exception as exc:
            with self._lock:
                current = self._leases.get(operation_id)
                if current is lease:
                    current.releasing = False

            try:
                self._log("lease_release_error", {
                    "operation_id": operation_id,
                    "target": self._safe_target_label(lease.target),
                    "error_type": type(exc).__name__,
                })
            except Exception:
                pass

            raise BridgeError(
                "Capacity reservation could not be released."
            ) from exc

        with self._lock:
            current = self._leases.get(operation_id)
            if current is lease:
                self._leases.pop(operation_id, None)

        # The reservation is already released. A logging failure must
        # not put the lease back or cause a second release attempt.
        self._log("lease_released", {
            "operation_id": operation_id,
            "target": self._safe_target_label(lease.target),
        })

        return True

    def _cleanup_expired(self) -> None:
        now = time.monotonic()

        with self._lock:
            expired = [
                operation_id
                for operation_id, lease in self._leases.items()
                if (
                    lease.expires_at <= now
                    and not lease.completing
                    and not lease.releasing
                )
            ]

        for operation_id in expired:
            self._release_lease(operation_id)

    # ---------------------------------------------------------
    # PREFLIGHT
    # ---------------------------------------------------------

    def preflight(self, payload: dict, token: str) -> dict:
        self._authenticate(token)

        with self._lock:
            if self._closed:
                raise BridgeError("Bridge is closed.")

        self._cleanup_expired()

        if not isinstance(payload, dict):
            raise BridgeError("Invalid payload.")

        target = self._validate_target(payload.get("target"))

        method = payload.get("method", "GET")
        if not isinstance(method, str):
            raise BridgeError("Invalid HTTP method.")

        method = method.strip().upper()

        if method not in self.ALLOWED_METHODS:
            raise BridgeError("HTTP method not allowed.")

        operation_id = self._validate_operation_id(
            payload.get("operation_id")
        )

        session_id = payload.get("authorization_session")

        if not isinstance(session_id, str) or not session_id.strip():
            raise BridgeError("Missing authorization session.")

        with self._lock:
            if operation_id in self._leases:
                raise BridgeError(
                    "Operation already has an active lease."
                )

        controls = (
            self.authorize_target,
            self.check_breaker,
            self.acquire_capacity,
            self.record_outcome,
            self.log_event,
        )

        if not all(callable(control) for control in controls):
            raise BridgeError(
                "P1 security controls are not fully configured."
            )

        # This callback must validate the session against a P1
        # server-side authorization registry before calling
        # TargetGate.validate(target, user_confirmed=True).
        try:
            authorized = self.authorize_target(target, session_id)

        except Exception as exc:
            self._log("preflight_denied", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "reason": "authorization_check_error",
                "error_type": type(exc).__name__,
            })

            raise BridgeError(
                "Target authorization check failed."
            ) from exc

        if authorized is not True:
            self._log("preflight_denied", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "reason": "target_authorization",
            })

            raise BridgeError("Target authorization refused.")

        try:
            breaker_allows = self.check_breaker(target)

        except Exception as exc:
            self._log("preflight_denied", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "reason": "circuit_breaker_error",
                "error_type": type(exc).__name__,
            })

            raise BridgeError(
                "Circuit Breaker check failed."
            ) from exc

        if breaker_allows is not True:
            self._log("preflight_denied", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "reason": "circuit_breaker",
            })

            raise BridgeError(
                "Circuit Breaker refused the operation."
            )

        try:
            release_callback = self.acquire_capacity(
                target,
                operation_id,
            )

        except Exception as exc:
            self._log("preflight_denied", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "reason": "capacity_unavailable",
                "error_type": type(exc).__name__,
            })

            raise BridgeError(
                "RateLimiter refused the operation."
            ) from exc

        if not callable(release_callback):
            raise BridgeError("Invalid capacity reservation.")

        now = time.monotonic()

        lease = Lease(
            operation_id=operation_id,
            target=target,
            method=method,
            created_at=now,
            expires_at=now + self.lease_ttl,
            release_callback=release_callback,
        )

        registered = False

        try:
            with self._lock:
                if self._closed:
                    raise BridgeError("Bridge is closed.")

                if operation_id in self._leases:
                    raise BridgeError("Duplicate operation.")

                self._leases[operation_id] = lease
                registered = True

            # Authorization is returned only after successful audit.
            self._log("preflight_allowed", {
                "operation_id": operation_id,
                "target": self._safe_target_label(target),
                "method": method,
                "lease_ttl": self.lease_ttl,
            })

        except Exception:
            if registered:
                self._release_lease(operation_id)
            else:
                release_callback()
            raise

        return {
            "allowed": True,
            "operation_id": operation_id,
            "lease_ttl": self.lease_ttl,
        }

    # ---------------------------------------------------------
    # COMPLETE
    # ---------------------------------------------------------

    def complete(self, payload: dict, token: str) -> dict:
        self._authenticate(token)

        if not isinstance(payload, dict):
            raise BridgeError("Invalid payload.")

        operation_id = self._validate_operation_id(
            payload.get("operation_id")
        )

        status = payload.get("status")
        latency_ms = payload.get("latency_ms")
        error_type = payload.get("error_type")

        if status is not None:
            if (
                isinstance(status, bool)
                or not isinstance(status, int)
                or not 100 <= status <= 599
            ):
                raise BridgeError("Invalid HTTP status.")

        if (
            isinstance(latency_ms, bool)
            or not isinstance(latency_ms, (int, float))
            or not math.isfinite(latency_ms)
            or latency_ms < 0
        ):
            raise BridgeError("Invalid latency.")

        if error_type is not None:
            if (
                not isinstance(error_type, str)
                or error_type not in self.ALLOWED_ERROR_TYPES
            ):
                raise BridgeError("Invalid error_type.")

        if status is None and error_type is None:
            raise BridgeError(
                "A failed request must include an error_type."
            )

        if status is not None and error_type is not None:
            raise BridgeError(
                "A completed HTTP response cannot include error_type."
            )

        with self._lock:
            lease = self._leases.get(operation_id)

            if lease is None:
                raise BridgeError("Unknown or expired operation.")

            if lease.completing or lease.releasing:
                raise BridgeError("Operation is already being finalized.")

            if lease.expires_at <= time.monotonic():
                expired = True
            else:
                expired = False
                lease.completing = True

        if expired:
            self._release_lease(operation_id)
            raise BridgeError("Operation lease expired.")

        try:
            if not callable(self.record_outcome):
                raise BridgeError(
                    "Outcome recorder is not configured."
                )

            self.record_outcome(
                lease.target,
                status,
                float(latency_ms),
                error_type,
            )

            self._log("operation_completed", {
                "operation_id": operation_id,
                "target": self._safe_target_label(lease.target),
                "status": status,
                "latency_ms": float(latency_ms),
                "error_type": error_type,
            })

            return {
                "completed": True,
                "operation_id": operation_id,
            }

        finally:
            # Clear completing before calling the common release path.
            with self._lock:
                current = self._leases.get(operation_id)
                if current is lease:
                    current.completing = False

            self._release_lease(operation_id)

    # ---------------------------------------------------------
    # RELEASE
    # ---------------------------------------------------------

    def release(self, payload: dict, token: str) -> dict:
        self._authenticate(token)

        if not isinstance(payload, dict):
            raise BridgeError("Invalid payload.")

        operation_id = self._validate_operation_id(
            payload.get("operation_id")
        )

        with self._lock:
            lease = self._leases.get(operation_id)

            if lease is not None and lease.completing:
                raise BridgeError(
                    "Operation completion is already in progress."
                )

        released = self._release_lease(operation_id)

        return {
            "released": released,
            "operation_id": operation_id,
        }
