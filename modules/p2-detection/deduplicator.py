import time
import hashlib


class EventDeduplicator:
    def __init__(self, window_seconds=60):
        self.window_seconds = window_seconds
        self.seen_events = {}

    def _get_event_key(self, event):
        event_id = event.get("event_id")

        if event_id:
            return str(event_id)

        fallback = "|".join(
            str(event.get(field) or "")
            for field in (
                "asset_id",
                "rule_id",
                "signature",
                "timestamp",
                "src_ip",
                "dest_ip",
            )
        )

        return hashlib.sha256(fallback.encode("utf-8")).hexdigest()

    def is_duplicate(self, event):
        now = time.time()

        # Supprimer les entrées dont la fenêtre est expirée.
        self.seen_events = {
            key: first_seen
            for key, first_seen in self.seen_events.items()
            if now - first_seen < self.window_seconds
        }

        key = self._get_event_key(event)

        if key in self.seen_events:
            return True

        self.seen_events[key] = now
        return False
