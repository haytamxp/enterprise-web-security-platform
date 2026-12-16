import joblib
import pandas as pd

MODEL_PATH = Path(__file__).resolve().parent / "models" / "unsw_nb15_random_forest_v2.joblib"

CATEGORICAL_FEATURES = {"proto", "service", "state"}

ALIASES = {
    "dur": ("dur", "duration", "flow_duration"),
    "proto": ("proto", "protocol", "network.protocol"),
    "service": ("service", "app_protocol", "network.service"),
    "state": ("state", "conn_state", "tcp_state"),
    "spkts": ("spkts", "src_packets", "source.packets"),
    "dpkts": ("dpkts", "dst_packets", "dest_packets"),
    "sbytes": ("sbytes", "src_bytes", "source.bytes"),
    "dbytes": ("dbytes", "dst_bytes", "dest_bytes"),
    "rate": ("rate", "flow_rate"),
    "sttl": ("sttl", "src_ttl", "source.ttl"),
    "dttl": ("dttl", "dst_ttl", "destination.ttl"),
    "sload": ("sload", "src_load"),
    "dload": ("dload", "dst_load"),
    "sloss": ("sloss", "src_loss"),
    "dloss": ("dloss", "dst_loss"),
    "sinpkt": ("sinpkt", "src_iat"),
    "dinpkt": ("dinpkt", "dst_iat"),
    "sjit": ("sjit", "src_jitter"),
    "djit": ("djit", "dst_jitter"),
    "swin": ("swin", "src_window"),
    "stcpb": ("stcpb", "src_tcp_base"),
    "dtcpb": ("dtcpb", "dst_tcp_base"),
    "dwin": ("dwin", "dst_window"),
    "tcprtt": ("tcprtt", "tcp_rtt"),
    "synack": ("synack", "syn_ack"),
    "ackdat": ("ackdat", "ack_data"),
    "smean": ("smean", "src_mean"),
    "dmean": ("dmean", "dst_mean"),
    "trans_depth": ("trans_depth",),
    "response_body_len": ("response_body_len",),
    "ct_srv_src": ("ct_srv_src",),
    "ct_state_ttl": ("ct_state_ttl",),
    "ct_dst_ltm": ("ct_dst_ltm",),
    "ct_src_dport_ltm": ("ct_src_dport_ltm",),
    "ct_dst_sport_ltm": ("ct_dst_sport_ltm",),
    "ct_dst_src_ltm": ("ct_dst_src_ltm",),
    "is_ftp_login": ("is_ftp_login",),
    "ct_ftp_cmd": ("ct_ftp_cmd",),
    "ct_flw_http_mthd": ("ct_flw_http_mthd",),
    "ct_src_ltm": ("ct_src_ltm",),
    "ct_srv_dst": ("ct_srv_dst",),
    "is_sm_ips_ports": ("is_sm_ips_ports",),
}


def _lookup(data, path):
    current = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _find_value(raw, aliases):
    containers = [
        raw,
        raw.get("data", {}),
        raw.get("network", {}),
        raw.get("flow", {}),
        raw.get("packet", {}),
    ]
    for alias in aliases:
        for container in containers:
            value = _lookup(container, alias)
            if value is not None and value != "":
                return value
    return None


def _to_number(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
        return None if pd.isna(number) else number
    except (TypeError, ValueError):
        return None


def adapt_wazuh_alert(raw, feature_names):
    # Extrait uniquement les valeurs r?ellement presentes dans l'alerte.
    features = {}
    missing = []

    for feature in feature_names:
        value = _find_value(raw, ALIASES.get(feature, (feature,)))

        if feature in CATEGORICAL_FEATURES:
            if value is None:
                missing.append(feature)
                features[feature] = "unknown"
            else:
                features[feature] = str(value).lower()
            continue

        number = _to_number(value)
        if number is None:
            missing.append(feature)
        else:
            features[feature] = number

    return features, missing


def predict_wazuh_alert(raw, model=None):
    # Refuse toute prediction si une caracteristique numerique manque.
    if model is None:
        model = joblib.load(MODEL_PATH)

    feature_names = list(model.feature_names_in_)
    features, missing = adapt_wazuh_alert(raw, feature_names)

    missing_numeric = [
        name for name in missing
        if name not in CATEGORICAL_FEATURES
    ]

    if missing_numeric:
        return {
            "prediction_status": "insufficient_features",
            "predicted_attack": None,
            "confidence": None,
            "missing_features": missing_numeric,
            "message": "Statistiques de flux insuffisantes pour une prediction fiable.",
        }

    frame = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names,
    )

    prediction = model.predict(frame)[0]
    probabilities = model.predict_proba(frame)[0]

    return {
        "prediction_status": "predicted",
        "predicted_attack": str(prediction),
        "confidence": float(max(probabilities)),
        "missing_features": [],
        "message": "Prediction Random Forest V2 effectuee.",
    }
