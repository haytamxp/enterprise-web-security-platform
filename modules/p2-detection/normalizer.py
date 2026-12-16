import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ASSET_MAP_PATH = Path(__file__).resolve().parent / "asset_map.json"

with open(ASSET_MAP_PATH, "r", encoding="utf-8") as f:
    ASSET_MAP = {
        str(key).strip().lower(): value
        for key, value in json.load(f).items()
    }


def get_asset_id(ip=None, hostname=None):
    for candidate in (ip, hostname):
        if candidate:
            asset_id = ASSET_MAP.get(str(candidate).strip().lower())
            if asset_id:
                return asset_id
    return None


def normalize_timestamp(value):
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
    except (ValueError, TypeError):
        return None


def normalize_severity(rule):
    # Conversion du niveau Wazuh (0-15) vers la sévérité P2 (1-5).
    try:
        level = int(rule.get("level", 1))
    except (ValueError, TypeError):
        level = 1

    level = max(0, min(15, level))
    return max(1, min(5, (level + 2) // 3))


def normalize_wazuh_alert(raw_alert):
    rule = raw_alert.get("rule") or {}
    data = raw_alert.get("data") or {}
    decoder = (raw_alert.get("decoder") or {}).get("name", "")
    location = str(raw_alert.get("location") or "").lower()

    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]

    groups_text = " ".join(str(group) for group in groups).lower()
    decoder_text = str(decoder).lower()

    source_product = (
        "suricata"
        if "suricata" in decoder_text
        or "suricata" in location
        or "suricata" in groups_text
        else "wazuh"
    )

    src_ip = data.get("srcip") or data.get("src_ip")
    dest_ip = data.get("dstip") or data.get("dest_ip")
    hostname = (
        data.get("dsthost")
        or data.get("hostname")
        or data.get("host")
    )

    asset_id = get_asset_id(dest_ip, hostname)

    stable_content = {
        "timestamp": raw_alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "agent": raw_alert.get("agent"),
        "location": raw_alert.get("location"),
        "full_log": raw_alert.get("full_log"),
        "data": data,
    }

    stable_json = json.dumps(
        stable_content,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    event_hash = hashlib.sha256(stable_json.encode("utf-8")).hexdigest()

    rule_id = rule.get("id")
    description = rule.get("description")

    return {
        "event_id": f"evt-{event_hash[:16]}",
        "schema_version": "1.0",
        "source_product": source_product,
        "event_type": "alert",
        "asset_id": asset_id,
        "timestamp": normalize_timestamp(raw_alert.get("timestamp")),
        "severity": normalize_severity(rule),
        "confidence": 0.85,
        "correlation_id": None,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "rule_id": str(rule_id) if rule_id is not None else None,
        "signature": description,
        "description": description,
        "raw_ref": raw_alert.get("id"),
    }
