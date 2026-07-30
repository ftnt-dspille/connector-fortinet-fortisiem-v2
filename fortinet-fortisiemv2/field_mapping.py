"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""
import json
import logging

logger = logging.getLogger('fortinet-fortisiemv2')

INCIDENT_STATUS_MAP = {
    0: "Open",
    1: "Resolved",
    2: "Closed",
    3: "Resolved",
}

INCIDENT_CATEGORY_MAP = {
    1: "Availability",
    2: "Performance",
    3: "Change",
    4: "Security",
    5: "Other",
}

SEVERITY_MAP = {
    "MINIMAL": "Minimal",
    "LOW": "Low",
    "MEDIUM": "Medium",
    "HIGH": "High",
    "CRITICAL": "Critical",
}

# Fallback when ``eventSeverityCat`` is absent: FortiSIEM's numeric
# ``eventSeverity`` runs 0-10.  Buckets chosen to line up with the five
# FortiSOAR Severity picklist values.
SEVERITY_NUMERIC_BUCKETS = (
    (2, "Minimal"),
    (5, "Low"),
    (7, "Medium"),
    (9, "High"),
)


def resolve_severity(severity_cat, severity_num=None):
    """Resolve a FortiSIEM severity to a FortiSOAR ``Severity`` picklist value.

    Always returns one of the five picklist values, never a passthrough of the
    raw FortiSIEM string -- an unmapped value makes the ingestion playbook's
    ``resolveRange`` miss and the alert POST fail with a picklist 400.
    """
    if severity_cat:
        mapped = SEVERITY_MAP.get(str(severity_cat).strip().upper())
        if mapped:
            return mapped
    try:
        num = int(severity_num)
    except (TypeError, ValueError):
        return "Low"
    for ceiling, label in SEVERITY_NUMERIC_BUCKETS:
        if num <= ceiling:
            return label
    return "Critical"

INCIDENT_TYPE_MAP = {
    ("Security", "Behavioral Anomaly"): "Anomaly Detection",
    ("Security", "Malware"): "Malware",
    ("Security", "Unauthorized Access"): "Unauthorized Access",
    ("Security", "Data Exfiltration"): "Data Exfiltration",
    ("Security", "FortiSIEM"): "System",
    ("Security", "Malware Activity"): "Malware",
    ("Security", "Brute Force"): "Brute Force",
    ("Security", "Suspicious Activity"): "Suspicious Activity",
    ("Security", "Web Attack"): "Web Attack",
    ("Security", "Network Scan"): "Network Scan",
    ("Availability", None): "Availability",
    ("Performance", None): "Performance",
    ("Change", None): "Change",
    ("Other", None): "Other",
}


def parse_attrib_pairs(attrib_str):
    """Parse FortiSIEM's 'key:value,key:value' format into a flat dict.

    FortiSIEM encodes source and target as comma-separated key:value pairs,
    e.g. ``"srcIpAddr:10.0.0.1, computer:server01"``.  This function splits
    them into a dict with the keys as-is (matching the FortiSIEM wire names).
    """
    if not attrib_str or not isinstance(attrib_str, str):
        return {}
    result = {}
    for pair in attrib_str.split(","):
        if ":" not in pair:
            continue
        idx = pair.index(":")
        key = pair[:idx].strip()
        val = pair[idx + 1:].strip()
        if key:
            result[key] = val
    return result


def parse_mitre(attack_technique_raw):
    """Parse FortiSIEM's ``attackTechnique`` field into structured MITRE fields.

    The raw value is a JSON string containing a list of objects with
    ``techniqueid`` and ``name`` keys, e.g.::

        '[{"name": "Remote Services", "techniqueid": "T1021"}]'

    Returns a dict with ``mitre_tactic_id``, ``mitre_technique_id``,
    ``mitre_technique_name``, and ``mitre_techniques`` (list of all
    technique dicts).
    """
    if not attack_technique_raw or not isinstance(attack_technique_raw, str):
        return {}
    try:
        techniques = json.loads(attack_technique_raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(techniques, list):
        techniques = [techniques] if isinstance(techniques, dict) else []

    technique_ids = []
    technique_names = []
    for t in techniques:
        if isinstance(t, dict):
            tid = t.get("techniqueid") or t.get("techniqueId") or t.get("id")
            tname = t.get("name") or t.get("techniqueName")
            if tid:
                technique_ids.append(tid)
            if tname:
                technique_names.append(tname)

    return {
        "mitre_tactic_id": technique_ids[0] if technique_ids else None,
        "mitre_technique_id": technique_ids[0] if technique_ids else None,
        "mitre_technique_name": technique_names[0] if technique_names else None,
        "mitre_technique_ids": technique_ids,
        "mitre_technique_names": technique_names,
        "mitre_techniques": techniques,
    }


def _resolve_category(category_raw):
    """Resolve phIncidentCategory (int or string) to a human label."""
    if category_raw is None:
        return None
    try:
        return INCIDENT_CATEGORY_MAP.get(int(category_raw))
    except (ValueError, TypeError):
        if isinstance(category_raw, str) and category_raw in INCIDENT_CATEGORY_MAP.values():
            return category_raw
        return str(category_raw) if category_raw else None


def _resolve_incident_type(category_label, sub_category):
    """Resolve category + sub-category to a FortiSOAR alert type."""
    key = (category_label, sub_category)
    if key in INCIDENT_TYPE_MAP:
        return INCIDENT_TYPE_MAP[key]
    key_fallback = (category_label, None)
    if key_fallback in INCIDENT_TYPE_MAP:
        return INCIDENT_TYPE_MAP[key_fallback]
    return category_label or "Other"


def map_incident_to_alert(incident):
    """Map a FortiSIEM incident dict (or pydantic model) to a FortiSOAR alert dict.

    Handles the full FortiSIEM incident shape:
    - ``incidentId``         → ``external_id``
    - ``incidentTitle``      → ``name``
    - ``incidentStatus``     → ``alert_state`` (via INCIDENT_STATUS_MAP)
    - ``eventSeverityCat``   → ``severity`` (via resolve_severity)
    - ``phIncidentCategory`` → ``category`` (via INCIDENT_CATEGORY_MAP)
    - ``phSubIncidentCategory`` → ``subcategory`` and ``alert_type``
    - ``incidentFirstSeen``  → ``alert_generation_time`` (epoch ms → iso)
    - ``incidentLastSeen``   → ``last_observed_time`` (epoch ms → iso)
    - ``incidentSrc``        → ``source_ip``, ``source_hostname``, ``source_user`` (parsed)
    - ``incidentTarget``     → ``dest_ip``, ``dest_hostname``, ``target_user`` (parsed)
    - ``attackTechnique``    → MITRE ATT&CK fields (via parse_mitre)
    - ``eventType``          → ``rule_name``
    - ``eventName``          → ``rule_description``
    - ``incidentRptDevName`` → ``reporting_device``
    - ``incidentRptIp``      → ``reporting_ip``
    - ``incidentDetail``    → ``description``
    - ``count``              → ``event_count``
    - ``events``             → ``evidence`` (list of event dicts)
    """
    raw = incident
    if hasattr(incident, "model_dump"):
        raw = incident.model_dump(by_alias=True, exclude_none=False)
    elif not isinstance(incident, dict):
        raw = dict(incident)

    incident_id = raw.get("incidentId")
    title = raw.get("incidentTitle") or raw.get("incident_title") or ""
    status_code = raw.get("incidentStatus")
    severity_cat = raw.get("eventSeverityCat") or raw.get("severity_category")
    category_raw = raw.get("phIncidentCategory") or raw.get("incident_category")
    sub_category = raw.get("phSubIncidentCategory")
    first_seen = raw.get("incidentFirstSeen") or raw.get("first_seen")
    last_seen = raw.get("incidentLastSeen") or raw.get("last_seen")
    incident_src = raw.get("incidentSrc") or raw.get("incident_src")
    incident_target = raw.get("incidentTarget") or raw.get("incident_target")
    attack_technique = raw.get("attackTechnique")
    event_type = raw.get("eventType")
    event_name = raw.get("eventName")
    rpt_dev = raw.get("incidentRptDevName")
    rpt_ip = raw.get("incidentRptIp")
    detail = raw.get("incidentDetail")
    count = raw.get("count")
    events = raw.get("events", [])

    category_label = _resolve_category(category_raw)
    alert_type = _resolve_incident_type(category_label, sub_category)

    src_parsed = parse_attrib_pairs(incident_src) if isinstance(incident_src, str) else (incident_src or {})
    target_parsed = parse_attrib_pairs(incident_target) if isinstance(incident_target, str) else (incident_target or {})

    mitre = parse_mitre(attack_technique)

    evidence = []
    if events and isinstance(events, list):
        for ev in events:
            if hasattr(ev, "model_dump"):
                evidence.append(ev.model_dump(by_alias=True, exclude_none=False))
            elif isinstance(ev, dict):
                evidence.append(ev)

    alert = {
        "external_id": str(incident_id) if incident_id is not None else None,
        "name": title,
        "alert_state": INCIDENT_STATUS_MAP.get(status_code, "Open"),
        "severity": resolve_severity(severity_cat, raw.get("eventSeverity")),
        "category": category_label,
        "subcategory": sub_category,
        "alert_type": alert_type,
        "alert_generation_time": _epoch_ms_to_iso(first_seen),
        "last_observed_time": _epoch_ms_to_iso(last_seen),
        "source_ip": src_parsed.get("srcIpAddr") if isinstance(src_parsed, dict) else None,
        "source_hostname": src_parsed.get("computer") or src_parsed.get("hostName") if isinstance(src_parsed, dict) else None,
        "source_user": src_parsed.get("user") if isinstance(src_parsed, dict) else None,
        "dest_ip": target_parsed.get("destIpAddr") if isinstance(target_parsed, dict) else None,
        "dest_hostname": target_parsed.get("destName") or target_parsed.get("hostName") if isinstance(target_parsed, dict) else None,
        "dest_port": _safe_int(target_parsed.get("destIpPort")) if isinstance(target_parsed, dict) else None,
        "target_user": target_parsed.get("targetUser") or target_parsed.get("user") if isinstance(target_parsed, dict) else None,
        "target_hostname": target_parsed.get("hostName") or target_parsed.get("destName") if isinstance(target_parsed, dict) else None,
        "target_ip": target_parsed.get("hostIpAddr") or target_parsed.get("destIpAddr") if isinstance(target_parsed, dict) else None,
        "rule_name": event_type,
        "rule_description": event_name,
        "reporting_device": rpt_dev,
        "reporting_ip": rpt_ip,
        "description": detail,
        "event_count": count,
        "evidence": evidence,
        "raw_incident": raw,
    }

    alert.update(mitre)

    return {k: v for k, v in alert.items() if v is not None}


def _epoch_ms_to_iso(epoch_ms):
    """Convert epoch milliseconds to ISO 8601 string, or None."""
    if not epoch_ms:
        return None
    try:
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(int(epoch_ms) / 1000, tz=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    except (ValueError, TypeError, OSError):
        return None


def _safe_int(val):
    """Safely convert a value to int, or None."""
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def map_incidents_batch(incidents):
    """Map a list of FortiSIEM incidents to FortiSOAR alert dicts."""
    return [map_incident_to_alert(inc) for inc in incidents]
