import time
import uuid


class IncidentCorrelator:
    AUTH_FAILURE_KEYWORDS = (
        "authentication fail",
        "failed password",
        "user login failed",
    )

    def __init__(self, time_window_seconds=300):
        self.time_window = time_window_seconds
        self.event_history = []
        self.processed_critical_event_ids = set()

    def _clean_old_events(self):
        now = time.time()
        self.event_history = [
            ev for ev in self.event_history
            if now - ev["_internal_timestamp"] < self.time_window
        ]

    def _is_auth_failure(self, event):
        signature = str(event.get("signature") or "").lower()
        return any(
            keyword in signature
            for keyword in self.AUTH_FAILURE_KEYWORDS
        )

    def _generate_incident(self, title, description, severity, events):
        if not events:
            return None

        asset_id = events[0].get("asset_id")
        if not asset_id:
            return None

        valid_events = [
            ev for ev in events
            if ev.get("event_id") and ev.get("timestamp")
            and ev.get("asset_id") == asset_id
        ]

        if not valid_events:
            return None

        correlation_id = f"corr-{uuid.uuid4().hex[:8]}"

        for ev in valid_events:
            ev["correlation_id"] = correlation_id

        return {
            "incident_id": f"inc-{uuid.uuid4().hex[:8]}",
            "schema_version": "1.0",
            "asset_id": asset_id,
            "timestamp": valid_events[-1]["timestamp"],
            "severity": severity,
            "confidence": 0.90,
            "title": title,
            "correlation_id": correlation_id,
            "event_ids": [ev["event_id"] for ev in valid_events],
            "description": description,
            "playbook_ref": None,
            "status": "open",
        }

    def process_event(self, event):
        if not isinstance(event, dict):
            return None

        # Copie interne : ne modifie pas l'événement original.
        tracked_event = dict(event)
        tracked_event["_internal_timestamp"] = time.time()

        self.event_history.append(tracked_event)
        self._clean_old_events()

        src_ip = tracked_event.get("src_ip")
        asset_id = tracked_event.get("asset_id")

        # RÈGLE A : 5 échecs d'authentification depuis la même IP
        # et concernant le même actif connu.
        if src_ip and asset_id and self._is_auth_failure(tracked_event):
            failures = [
                ev for ev in self.event_history
                if ev.get("src_ip") == src_ip
                and ev.get("asset_id") == asset_id
                and self._is_auth_failure(ev)
                and ev.get("event_id")
                and ev.get("timestamp")
            ]

            if len(failures) >= 5:
                incident = self._generate_incident(
                    title="Brute Force Detected",
                    description=(
                        f"{len(failures)} échecs d'authentification "
                        f"depuis {src_ip}"
                    ),
                    severity="high",
                    events=failures,
                )

                if incident:
                    self.event_history = [
                        ev for ev in self.event_history
                        if not (
                            ev.get("src_ip") == src_ip
                            and ev.get("asset_id") == asset_id
                        )
                    ]
                    return incident

        # RÈGLE B : alerte critique (sévérité 5).
        try:
            severity = int(tracked_event.get("severity", 0))
        except (ValueError, TypeError):
            severity = 0

        event_id = tracked_event.get("event_id")

        if (
            severity >= 5
            and asset_id
            and event_id
            and tracked_event.get("timestamp")
            and event_id not in self.processed_critical_event_ids
        ):
            incident = self._generate_incident(
                title="Critical Vulnerability Exploited",
                description=(
                    f"Alerte critique détectée sur {asset_id} : "
                    f"{tracked_event.get('signature') or 'Signature inconnue'}"
                ),
                severity="critical",
                events=[tracked_event],
            )

            if incident:
                self.processed_critical_event_ids.add(event_id)
                return incident

        return None
