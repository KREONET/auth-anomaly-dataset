#!/usr/bin/env python3
"""Synthetic log data generator.

Usage:
    python -m generator.synthetic_logs --n-normal 10000 --n-attack 500 --output data/dataset.jsonl
    python -m generator.synthetic_logs --n-normal 1000 --n-attack 100 --output data/small.jsonl --seed 42
"""

import argparse
import json
import random
import sys
from pathlib import Path

from collections import defaultdict

from .normal_flows import NORMAL_FLOW_GENERATORS
from .attack_flows import ATTACK_FLOW_GENERATORS
from .evasive_attack_flows import EVASIVE_FLOW_GENERATORS

# ── HTTP status code corrections ──
# Maps event_types to correct HTTP status codes.
# Applied post-generation to fix unrealistic http_status=200 on failure events.
_EVENT_HTTP_STATUS = {
    # Login failures → 401 Unauthorized
    'auth_login_failed_rejected': 401,
    'auth_login_failed_user_not_found': 401,
    'auth_login_failed_pending': 401,
    'auth_login_by_idp_failed_inactive': 401,
    'auth_login_by_idp_failed_unique_value': 401,
    # Login failures → 403 Forbidden (account locked)
    'auth_login_failed_blocked': 403,
    # Login failures → 429 Too Many Requests
    'auth_login_failed_over_attempts': 429,
    # Registration failures
    'auth_registration_failed_field': 400,
    'auth_registration_failed_captcha': 400,
    'auth_registration_failed_duplicate': 409,
    # Password / account failures
    'auth_password_change_failed': 400,
    'auth_user_deletion_failed_admin': 403,
    # Audit records of auth failures
    'auth_access_log_failed': 401,
    'auth_access_log_failed_clear': 401,
    # Protocol client errors (bad request / missing session / invalid state)
    'rp_oidc_login_error': 400,
    'rp_oidc_logout_error': 400,
    'op_end_session_error': 400,
    'idp_session_key_error': 400,
    'idp_state_error': 400,
    'idp_slo_response_error': 400,
    'sp_session_key_error': 400,
    'sp_saml_acs_error': 400,
    'sp_slo_request_error': 400,
}

# Back-channel (server-to-server) events: user_agent must be null.
_BACKCHANNEL_EVENTS = {
    'op_token_request', 'op_token_revocation',
    'idp_samlresponse_created', 'idp_samlresponse_sent',
}


def normalize_log_realism(all_logs):
    """Post-process all logs for realistic HTTP status codes and back-channel
    semantics.

    1. Fix HTTP status codes for failed auth/protocol events (200 → 4xx).
    2. Null user_agent for back-channel (server-to-server) events.

    NOTE: Event types used in BOTH client-error and server-error contexts
    (op_endpoint_error, idp_samlresponse_error, rp_oidc_finalize_error,
    op_authorize_error) are NOT in _EVENT_HTTP_STATUS — they are fixed
    individually at the call site to preserve error_rate_spike semantics.
    """
    fixed_status = 0
    fixed_ua = 0
    for log in all_logs:
        evt = log.get('event_type', '')
        if evt in _EVENT_HTTP_STATUS and log.get('http_status') != _EVENT_HTTP_STATUS[evt]:
            log['http_status'] = _EVENT_HTTP_STATUS[evt]
            fixed_status += 1
        if evt in _BACKCHANNEL_EVENTS and log.get('user_agent') is not None:
            log['user_agent'] = None
            fixed_ua += 1
    return fixed_status, fixed_ua


# ── 3-tier label mapping ──

NOISE_CATEGORY = {
    'noise_login_typo': 'login_error', 'noise_login_typo_twice': 'login_error',
    'noise_login_caps_lock': 'login_error', 'noise_login_expired_password': 'login_error',
    'noise_session_expired': 'session_error', 'noise_session_refresh_timeout': 'session_error',
    'noise_concurrent_tab': 'session_error',
    'noise_oidc_callback_retry': 'protocol_error', 'noise_oidc_state_expired': 'protocol_error',
    'noise_saml_decode_transient': 'protocol_error', 'noise_saml_state_timeout': 'protocol_error',
    'noise_wrong_url': 'protocol_error',
    'noise_wrong_service': 'infra_error', 'noise_bookmark_stale': 'infra_error',
    'noise_server_error_transient': 'infra_error', 'noise_slow_response': 'infra_error',
}

BEHAVIORAL_ANOMALY = {
    'unusual_time_access', 'impossible_travel', 'dormant_account_activity',
    'evasive_impossible_travel', 'evasive_dormant_account',
}

# v6: New anomaly flows (legitimate user, unusual behavior) → mapped to 3-tier labels.
ANOMALY_CATEGORY = {
    # location_anomaly
    'anomaly_new_ip_login': 'location_anomaly',
    'anomaly_vpn_ip_change': 'location_anomaly',
    'anomaly_mobile_network': 'location_anomaly',
    'anomaly_travel_login': 'location_anomaly',
    # temporal_anomaly
    'anomaly_offhours_access': 'temporal_anomaly',
    'anomaly_weekend_login': 'temporal_anomaly',
    'anomaly_post_vacation': 'temporal_anomaly',
    'anomaly_frequency_spike': 'temporal_anomaly',
    # device_anomaly
    'anomaly_new_browser': 'device_anomaly',
    'anomaly_device_switch': 'device_anomaly',
    'anomaly_os_update': 'device_anomaly',
    # access_anomaly
    'anomaly_new_service': 'access_anomaly',
    'anomaly_rapid_service_switch': 'access_anomaly',
    'anomaly_first_admin': 'access_anomaly',
    'anomaly_concurrent_legit': 'access_anomaly',
}

ATTACK_CATEGORY = {
    'brute_force': 'credential', 'credential_stuffing': 'credential',
    'password_spraying': 'credential', 'login_flood': 'credential',
    'account_lockout_trigger': 'credential', 'password_change_abuse': 'credential',
    'forced_password_reset': 'credential',
    'evasive_brute_force': 'credential', 'evasive_credential_stuffing': 'credential',
    'evasive_password_spraying': 'credential', 'evasive_login_flood': 'credential',
    'evasive_password_change_abuse': 'credential',
    'token_abuse': 'protocol_abuse', 'authorization_error_flood': 'protocol_abuse',
    'unknown_client_scan': 'protocol_abuse', 'issuer_scanning': 'protocol_abuse',
    'oidc_callback_manipulation': 'protocol_abuse', 'rp_registration_abuse': 'protocol_abuse',
    'saml_response_forgery': 'protocol_abuse', 'saml_request_injection': 'protocol_abuse',
    'saml_response_creation_error_flood': 'protocol_abuse', 'saml_session_attack': 'protocol_abuse',
    'slo_abuse': 'protocol_abuse', 'entityid_scanning': 'protocol_abuse',
    'flow_step_skip': 'protocol_abuse', 'flow_step_reversal': 'protocol_abuse',
    'unauthorized_federation_fetch': 'protocol_abuse', 'federation_metadata_harvesting': 'protocol_abuse',
    'endpoint_scanning': 'protocol_abuse', 'error_rate_spike': 'protocol_abuse',
    'logout_error_flood': 'protocol_abuse', 'forced_logout': 'protocol_abuse',
    'evasive_token_abuse': 'protocol_abuse', 'evasive_issuer_injection': 'protocol_abuse',
    'evasive_client_enumeration': 'protocol_abuse', 'evasive_oidc_callback_manipulation': 'protocol_abuse',
    'evasive_scope_escalation': 'protocol_abuse', 'evasive_federation_harvest': 'protocol_abuse',
    'evasive_forced_logout': 'protocol_abuse', 'evasive_bulk_config_change': 'protocol_abuse',
    'evasive_abnormal_sp_access': 'protocol_abuse',
    'account_takeover': 'account_abuse', 'account_enumeration': 'account_abuse',
    'mass_account_creation': 'account_abuse', 'registration_abuse': 'account_abuse',
    'privilege_escalation': 'account_abuse', 'admin_abuse': 'account_abuse',
    'admin_deletion_blocked': 'account_abuse', 'bulk_config_change': 'account_abuse',
    'concurrent_sessions': 'account_abuse', 'abnormal_sp_access': 'account_abuse',
    'evasive_account_enumeration': 'account_abuse', 'evasive_mass_account_creation': 'account_abuse',
    'evasive_registration_abuse': 'account_abuse', 'evasive_account_takeover': 'account_abuse',
    'evasive_privilege_escalation': 'account_abuse', 'evasive_concurrent_sessions': 'account_abuse',
    'evasive_session_hijack': 'account_abuse',
    'session_hijack': 'behavioral_attack', 'ip_hopping': 'behavioral_attack',
    'user_agent_anomaly': 'behavioral_attack',
    'evasive_ip_hopping': 'behavioral_attack', 'evasive_user_agent_anomaly': 'behavioral_attack',
}


def _infer_benign_category(events):
    """Infer benign category from event_type list."""
    all_ev = ' '.join(events)
    if 'logout' in all_ev or 'slo' in all_ev or 'end_session' in all_ev:
        return 'logout'
    if 'password_change' in all_ev:
        return 'account'
    if 'registration' in all_ev and 'rp_registration' not in all_ev:
        return 'account'
    if 'rp_registration' in all_ev or 'rp_unregistration' in all_ev:
        return 'admin'
    if events and events[0].startswith('admin_'):
        return 'admin'
    if events and (events[0].startswith('ldap_') or events[0].startswith('request_')):
        return 'infra'
    if 'device' in all_ev:
        return 'infra'
    if 'session_refresh' in all_ev or 'session_clear' in all_ev:
        return 'session'
    if 'userinfo' in all_ev or 'multi_service' in all_ev:
        return 'session'
    return 'login'


def _get_attack_category(old_label):
    """Map attack subcategory to category."""
    if old_label in ATTACK_CATEGORY:
        return ATTACK_CATEGORY[old_label]
    if old_label.startswith('novel_'):
        name = old_label[6:]
        if any(k in name for k in ['registration', 'admin', 'escalation', 'takeover']):
            return 'account_abuse'
        if any(k in name for k in ['saml', 'oidc', 'token', 'slo', 'logout', 'callback',
                                     'protocol', 'assertion', 'request', 'fuzzing']):
            return 'protocol_abuse'
        if any(k in name for k in ['credential', 'brute', 'password', 'login']):
            return 'credential'
        if any(k in name for k in ['session', 'travel', 'time', 'ip']):
            return 'behavioral_attack'
        return 'protocol_abuse'
    return 'protocol_abuse'


def apply_label_mapping(all_logs):
    """Apply 3-tier label/category/subcategory mapping in-place."""
    # Group by trace_id
    traces = defaultdict(list)
    for i, log in enumerate(all_logs):
        traces[log['trace_id']].append(i)

    for tid, indices in traces.items():
        old_label = all_logs[indices[0]].get('label')
        events = [all_logs[i]['event_type'] for i in indices]

        if old_label is None:
            new_label = 'benign'
            category = _infer_benign_category(events)
            subcategory = None
        elif old_label in NOISE_CATEGORY:
            new_label = 'anomaly'
            category = NOISE_CATEGORY[old_label]
            subcategory = old_label
        elif old_label in ANOMALY_CATEGORY:
            new_label = 'anomaly'
            category = ANOMALY_CATEGORY[old_label]
            subcategory = old_label
        elif old_label in BEHAVIORAL_ANOMALY:
            new_label = 'anomaly'
            category = 'behavioral'
            subcategory = old_label
        else:
            new_label = 'attack'
            category = _get_attack_category(old_label)
            subcategory = old_label

        for idx in indices:
            all_logs[idx]['label'] = new_label
            all_logs[idx]['category'] = category
            all_logs[idx]['subcategory'] = subcategory


def weighted_choice(generators_with_weights):
    """Weighted random selection."""
    funcs, weights = zip(*generators_with_weights)
    return random.choices(funcs, weights=weights, k=1)[0]


def generate_normal_flows(n: int) -> list[dict]:
    """Generate n normal flows. Each flow consists of multiple log records."""
    all_logs = []
    for _ in range(n):
        gen_func = weighted_choice(NORMAL_FLOW_GENERATORS)
        all_logs.extend(gen_func())
    return all_logs


def generate_attack_flows(n: int) -> list[dict]:
    """Generate n attack flows. Uniformly sampled from 43 patterns."""
    all_logs = []
    for _ in range(n):
        gen_func = random.choice(ATTACK_FLOW_GENERATORS)
        all_logs.extend(gen_func())
    return all_logs


def generate_evasive_flows(n: int) -> list[dict]:
    """Generate n evasive/novel attack flows."""
    all_logs = []
    for _ in range(n):
        gen_func = random.choice(EVASIVE_FLOW_GENERATORS)
        all_logs.extend(gen_func())
    return all_logs


def stealth_rewrite_traces(attack_logs: list[dict], normal_event_types: set) -> list[dict]:
    """Replace each attack trace with a normal OIDC/SAML failed login flow.

    For each unique trace_id, generate a 5-event OIDC failed login flow using
    only event_types that also appear in normal traffic. Keeps trace_id, label,
    client_ip, user_agent, and base timestamp.

    This eliminates attack-only event_types and equalizes trace_event_count
    and trace_unique_modules to match normal flows.
    """
    from datetime import datetime, timedelta
    from .config import OIDC_CLIENTS, SAML_SPS, FEDERATIONS, IDP_ENTITYID

    # Group by trace_id
    trace_map: dict[str, list[dict]] = {}
    trace_order: list[str] = []
    for log in attack_logs:
        tid = log["trace_id"]
        if tid not in trace_map:
            trace_order.append(tid)
            trace_map[tid] = []
        trace_map[tid].append(log)

    # Determine if the trace is SAML or OIDC based
    result = []
    for tid in trace_order:
        trace_logs = trace_map[tid]
        first = trace_logs[0]
        ip = first["client_ip"]
        ua = first["user_agent"]
        label = first["label"]
        ts_str = first["timestamp"]
        user_id = next((l.get("user_id") for l in trace_logs if l.get("user_id")), None)

        # Parse base timestamp
        base_dt = datetime.strptime(ts_str[:23], "%Y-%m-%dT%H:%M:%S.%f")

        def _fmt(dt):
            return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"

        # Determine protocol from modules
        modules = {l["module"] for l in trace_logs}
        is_saml = bool(modules & {"sp", "idp"})

        # Pick service reference
        ref_id = next((l.get("ref_id") for l in trace_logs if l.get("ref_id")), None)
        ref = next((l.get("ref") for l in trace_logs if l.get("ref")), None)

        if is_saml:
            if not ref_id:
                sp = random.choice(SAML_SPS)
                ref_id, ref = sp["ref_id"], sp["ref"]
            # SAML failed login: sp_saml_login → idp_sso_request → auth_login_attempt → auth_login_failed_rejected → auth_access_log_failed
            result.append({"timestamp": _fmt(base_dt), "trace_id": tid, "module": "sp",
                "event_type": "sp_saml_login", "level": "INFO", "user_id": None, "action_by": None,
                "ref_id": ref_id, "ref": ref, "client_ip": ip, "user_agent": ua,
                "http_method": "GET", "uri": "/secure/dashboard", "http_status": 302,
                "duration_ms": random.randint(5, 20), "referer": None,
                "message": f"SAML login request: ref_id={ref_id}",
                "payload": {"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
                "label": label})
            result.append({"timestamp": _fmt(base_dt + timedelta(milliseconds=random.randint(200, 500))),
                "trace_id": tid, "module": "idp", "event_type": "idp_sso_request", "level": "INFO",
                "user_id": None, "action_by": None, "ref_id": ref_id, "ref": ref,
                "client_ip": ip, "user_agent": ua,
                "http_method": "GET", "uri": "/idp/profile/SAML2/Redirect/SSO", "http_status": 200,
                "duration_ms": random.randint(30, 80), "referer": None,
                "message": "SAML SSO request received", "payload": {},
                "label": label})
        else:
            if not ref_id:
                client = random.choice(OIDC_CLIENTS)
                ref_id, ref = client["ref_id"], client["ref"]
            # OIDC failed login: rp_oidc_login → op_authorize_request → auth_login_attempt → auth_login_failed_rejected → auth_access_log_failed
            result.append({"timestamp": _fmt(base_dt), "trace_id": tid, "module": "rp",
                "event_type": "rp_oidc_login", "level": "INFO", "user_id": None, "action_by": None,
                "ref_id": ref_id, "ref": ref, "client_ip": ip, "user_agent": ua,
                "http_method": "GET", "uri": "/auth/login", "http_status": 302,
                "duration_ms": random.randint(3, 15), "referer": None,
                "message": "OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
                "payload": {"issuer": "op.keycloud.example.com"},
                "label": label})
            result.append({"timestamp": _fmt(base_dt + timedelta(milliseconds=random.randint(200, 400))),
                "trace_id": tid, "module": "op", "event_type": "op_authorize_request", "level": "INFO",
                "user_id": None, "action_by": None, "ref_id": ref_id, "ref": ref,
                "client_ip": ip, "user_agent": ua,
                "http_method": "GET", "uri": "/authorize", "http_status": 200,
                "duration_ms": random.randint(20, 60), "referer": None,
                "message": f"Authorization request: client_id={ref}",
                "payload": {"client_id": ref},
                "label": label})

        # Common auth events (same for both protocols)
        username = f"user_{random.randint(1000, 9999)}"
        result.append({"timestamp": _fmt(base_dt + timedelta(milliseconds=random.randint(2000, 4000))),
            "trace_id": tid, "module": "auth", "event_type": "auth_login_attempt", "level": "INFO",
            "user_id": None, "action_by": None, "ref_id": ref_id, "ref": None,
            "client_ip": ip, "user_agent": ua,
            "http_method": "POST", "uri": "/modules/core/auth/api/login", "http_status": 200,
            "duration_ms": random.randint(200, 500), "referer": None,
            "message": f"Login attempt: username={username}",
            "payload": {"username": username},
            "label": label})
        result.append({"timestamp": _fmt(base_dt + timedelta(milliseconds=random.randint(4000, 5000))),
            "trace_id": tid, "module": "auth", "event_type": "auth_login_failed_rejected", "level": "WARNING",
            "user_id": user_id, "action_by": None, "ref_id": ref_id, "ref": None,
            "client_ip": ip, "user_agent": ua,
            "http_method": "POST", "uri": "/modules/core/auth/api/login", "http_status": 200,
            "duration_ms": random.randint(3, 10), "referer": None,
            "message": f"Login failed: user rejected",
            "payload": {"username": username},
            "label": label})
        result.append({"timestamp": _fmt(base_dt + timedelta(milliseconds=random.randint(5000, 5500))),
            "trace_id": tid, "module": "auth", "event_type": "auth_access_log_failed", "level": "LOG",
            "user_id": user_id, "action_by": None, "ref_id": None, "ref": None,
            "client_ip": ip, "user_agent": ua,
            "http_method": "POST", "uri": "/modules/core/auth/api/login", "http_status": 200,
            "duration_ms": random.randint(30, 60), "referer": None,
            "message": "Login failed",
            "payload": {"action": "failed"},
            "label": label})

    return result


def shorten_attack_traces(attack_logs: list[dict], max_events: int = 7) -> list[dict]:
    """Split any trace with more than `max_events` records into multiple traces
    with fresh trace_ids, simulating firewall/WAF blocking after a few attempts.

    Keeps log ordering intact; chunk i of a long trace becomes a new trace_id.
    Returns a new list (does not mutate input)."""
    from collections import OrderedDict
    groups: "OrderedDict[str, list[dict]]" = OrderedDict()
    for log in attack_logs:
        groups.setdefault(log["trace_id"], []).append(log)

    from .utils import gen_trace_id as _new_tid
    out = []
    for tid, events in groups.items():
        if len(events) <= max_events:
            out.extend(events)
            continue
        for i in range(0, len(events), max_events):
            chunk = events[i:i + max_events]
            new_tid = _new_tid()
            for e in chunk:
                e = dict(e)  # shallow copy so original is unmodified
                e["trace_id"] = new_tid
                out.append(e)
    return out


def pad_short_traces(logs: list[dict], min_events: int = 4,
                     match_benign_distribution: bool = True,
                     server_ip_probability: float = 0.4) -> list[dict]:
    """v6: pad any trace with < `min_events` records with OIDC/SAML protocol
    framing events (rp_oidc_login → op_authorize_request before, and a mix of
    auth_access_log_* / op_token_request after) so that trace_event_count,
    trace_duration_ms, trace_unique_modules, and trace_unique_ips all overlap
    across benign/anomaly/attack.

    When `match_benign_distribution` is True, each short trace is padded to a
    random target count drawn from benign flows' event-count distribution
    (weights: 4→0.45, 5→0.08, 6→0.10, 7→0.32, 8→0.05) rather than a flat
    `min_events`. This removes the bimodal trace_event_count signature that
    would otherwise let the model distinguish naturally-long benign flows
    (7 events) from padded attack/anomaly (4 events).

    To match benign's `trace_unique_ips = 1.3`, a fraction of padded traces
    (~40%) include an `op_token_request` post-event that uses a server-side IP
    — mirroring the server-to-server token exchange present in real OIDC
    flows.

    The wrapper events copy the trace's existing label, client_ip, user_agent,
    ref_id, ref so they are indistinguishable from the trace's core events.
    The protocol (OIDC vs SAML) is chosen based on modules already present;
    otherwise OIDC is used.
    """
    from collections import OrderedDict
    from datetime import datetime, timedelta
    from .utils import random_timestamp
    from .config import OIDC_CLIENTS, SAML_SPS, IDP_ENTITYID, FEDERATIONS, SERVER_IPS

    # Target event-count distribution, approximating benign flows.
    _TARGET_COUNTS = [4, 5, 6, 7, 8]
    _TARGET_WEIGHTS = [0.45, 0.08, 0.10, 0.32, 0.05]

    groups: "OrderedDict[str, list[dict]]" = OrderedDict()
    for log in logs:
        groups.setdefault(log["trace_id"], []).append(log)

    # OIDC pre-event templates (rp_oidc_login, op_authorize_request)
    OIDC_PRE = [
        {"module": "rp", "event_type": "rp_oidc_login", "level": "INFO",
         "http_method": "GET", "uri": "/auth/login", "http_status": 302,
         "duration_ms_range": (3, 15),
         "message": "OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
         "payload": {"issuer": "op.keycloud.example.com", "scope": "openid profile email"}},
        {"module": "op", "event_type": "op_authorize_request", "level": "INFO",
         "http_method": "GET", "uri": "/authorize", "http_status": 200,
         "duration_ms_range": (20, 60),
         "message": "Authorization request",
         "payload": {}},
    ]
    # SAML pre-event templates (sp_saml_login, idp_sso_request)
    SAML_PRE = [
        {"module": "sp", "event_type": "sp_saml_login", "level": "INFO",
         "http_method": "GET", "uri": "/secure/dashboard", "http_status": 302,
         "duration_ms_range": (5, 20),
         "message": "SAML login request",
         "payload": {"federation": None, "entityid": IDP_ENTITYID}},
        {"module": "idp", "event_type": "idp_sso_request", "level": "INFO",
         "http_method": "GET", "uri": "/idp/profile/SAML2/Redirect/SSO", "http_status": 200,
         "duration_ms_range": (30, 80),
         "message": "SAML SSO request received",
         "payload": {}},
    ]
    # Post-event templates (audit log). LOG level like benign access logs.
    POST_TEMPLATES = [
        {"module": "auth", "event_type": "auth_access_log_failed", "level": "LOG",
         "http_method": "POST", "uri": "/modules/core/auth/api/login", "http_status": 200,
         "duration_ms_range": (30, 60),
         "message": "Access log: login failed",
         "payload": {"action": "failed"}},
        {"module": "auth", "event_type": "auth_access_log_success", "level": "LOG",
         "http_method": "POST", "uri": "/modules/core/auth/api/login", "http_status": 200,
         "duration_ms_range": (30, 60),
         "message": "Access log: login success",
         "payload": {"action": "success"}},
    ]

    def _parse_ts(ts):
        try:
            return datetime.strptime(ts[:23], "%Y-%m-%dT%H:%M:%S.%f")
        except Exception:
            return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")

    def _make_filler(tmpl, base_dt, offset_ms, tid, ip, ua, ref_id, ref, user_id, label):
        t = base_dt + timedelta(milliseconds=offset_ms)
        ts_str = t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
        payload = dict(tmpl["payload"])
        if "federation" in payload and payload["federation"] is None:
            payload["federation"] = random.choice(FEDERATIONS) if FEDERATIONS else "default"
        return {
            "timestamp": ts_str,
            "trace_id": tid,
            "module": tmpl["module"],
            "event_type": tmpl["event_type"],
            "level": tmpl["level"],
            "user_id": user_id,
            "action_by": None,
            "ref_id": ref_id,
            "ref": ref,
            "client_ip": ip,
            "user_agent": ua,
            "http_method": tmpl["http_method"],
            "uri": tmpl["uri"],
            "http_status": tmpl["http_status"],
            "duration_ms": random.randint(*tmpl["duration_ms_range"]),
            "referer": None,
            "message": tmpl["message"],
            "payload": payload,
            "label": label,
            "category": None,
            "subcategory": None,
        }

    # op_token_request template (server-side, introduces a second unique IP).
    OP_TOKEN_TMPL = {
        "module": "op", "event_type": "op_token_request", "level": "INFO",
        "http_method": "POST", "uri": "/token", "http_status": 200,
        "duration_ms_range": (100, 300),
        "message": "Token request",
        "payload": {"grant_type": "authorization_code"},
    }

    out = []
    for tid, events in groups.items():
        current_len = len(events)

        # Decide target length: sampled from benign distribution (so traces
        # that are already within the benign range may still be padded up by
        # 1-3 events to further blur structure; traces already at/above the
        # target are left untouched).
        if match_benign_distribution:
            target = random.choices(_TARGET_COUNTS, weights=_TARGET_WEIGHTS, k=1)[0]
            target = max(target, min_events)
        else:
            target = min_events

        if current_len >= target:
            out.extend(events)
            continue

        needed = target - current_len
        first = events[0]
        last = events[-1]
        ip = first.get("client_ip")
        ua = first.get("user_agent")
        label = first.get("label")
        ref_id = next((e.get("ref_id") for e in events if e.get("ref_id")), None)
        ref = next((e.get("ref") for e in events if e.get("ref")), None)
        user_id = next((e.get("user_id") for e in events if e.get("user_id")), None)

        if ref_id is None:
            client = random.choice(OIDC_CLIENTS)
            ref_id = client["ref_id"]
            ref = client["ref"]

        modules = {e.get("module") for e in events}
        is_saml = bool(modules & {"sp", "idp"})
        pre_templates = SAML_PRE if is_saml else OIDC_PRE

        # Parse first/last timestamps
        dt_first = _parse_ts(first["timestamp"])
        dt_last = _parse_ts(last["timestamp"])

        # Split `needed` between pre (before first) and post (after last).
        n_pre = min(len(pre_templates), needed)
        n_post = needed - n_pre

        # Pre-events: placed 800-1500ms apart, ending ~500-1000ms before first event
        pre_events = []
        for i in range(n_pre):
            offset = -(n_pre - i) * random.randint(900, 1400)
            tmpl = pre_templates[i % len(pre_templates)]
            pre_events.append(_make_filler(
                tmpl, dt_first, offset, tid, ip, ua, ref_id, ref,
                None, label))

        # Decide whether this padded trace gets a server-IP op_token_request
        # event (to match benign's trace_unique_ips ≈ 1.3). Only for OIDC.
        emit_server_event = (not is_saml) and n_post >= 1 and \
            random.random() < server_ip_probability

        # Post-events: placed 500-1500ms after last event
        post_events = []
        cur = dt_last
        for i in range(n_post):
            cur = cur + timedelta(milliseconds=random.randint(500, 1500))
            offset = int((cur - dt_last).total_seconds() * 1000)
            if emit_server_event and i == 0:
                server_ip = random.choice(SERVER_IPS) if SERVER_IPS else ip
                post_events.append(_make_filler(
                    OP_TOKEN_TMPL, dt_last, offset, tid,
                    server_ip, None, ref_id, ref, user_id, label))
            else:
                tmpl = POST_TEMPLATES[i % len(POST_TEMPLATES)]
                post_events.append(_make_filler(
                    tmpl, dt_last, offset, tid, ip, ua, ref_id, ref,
                    user_id, label))

        out.extend(pre_events + events + post_events)

    return out


def limit_attack_by_ip(attack_logs: list[dict],
                       max_events_per_ip: int = 50,
                       window_seconds: int = 3600) -> list[dict]:
    """Enforce per-IP firewall-style cooldown: within any rolling `window_seconds`,
    an attacker IP can generate at most `max_events_per_ip` events before further
    traces from that IP are dropped. Approximates rate limiting + IP cooldown.

    Drops entire traces (not partial) so protocol structure stays intact."""
    from collections import defaultdict, OrderedDict
    # Group by trace_id preserving first-seen order
    groups: "OrderedDict[str, list[dict]]" = OrderedDict()
    for log in attack_logs:
        groups.setdefault(log["trace_id"], []).append(log)

    # Sort traces by earliest timestamp
    sorted_traces = sorted(groups.items(), key=lambda kv: kv[1][0]["timestamp"])

    ip_window: dict = defaultdict(list)  # ip -> list of (epoch_seconds, events_in_trace)
    keep_tids: set = set()
    for tid, events in sorted_traces:
        ip = events[0].get("client_ip")
        ts = events[0]["timestamp"]
        # Parse timestamp to epoch (rough)
        try:
            from datetime import datetime as _dt
            t = _dt.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").timestamp()
        except Exception:
            t = 0
        # Prune old entries outside the window
        ip_window[ip] = [(tt, n) for (tt, n) in ip_window[ip] if t - tt < window_seconds]
        used = sum(n for _, n in ip_window[ip])
        if used + len(events) <= max_events_per_ip:
            keep_tids.add(tid)
            ip_window[ip].append((t, len(events)))
        # else: drop this trace (firewall blocked)

    return [l for l in attack_logs if l["trace_id"] in keep_tids]


def build_normal_metadata_pool(normal_logs: list[dict]) -> dict:
    """Build {(event_type, http_method): [(http_status, duration_ms), ...]}.

    Used by HTTP metadata obfuscation (exp03): replaces attack records'
    HTTP fields with samples drawn from the matching normal distribution
    so the per-record HTTP signal carries no attack/normal information.
    """
    pool: dict = {}
    for log in normal_logs:
        key = (log.get("event_type"), log.get("http_method"))
        pool.setdefault(key, []).append((log.get("http_status"), log.get("duration_ms")))
    return pool


def obfuscate_http_metadata(logs: list[dict], pool: dict) -> tuple[int, int]:
    """In-place: for each log whose (event_type, http_method) exists in pool,
    overwrite http_status and duration_ms with a uniform random sample from
    the normal-flow distribution. Returns (obfuscated, skipped) counts."""
    obfuscated = 0
    skipped = 0
    for log in logs:
        key = (log.get("event_type"), log.get("http_method"))
        if key in pool:
            status, duration = random.choice(pool[key])
            log["http_status"] = status
            log["duration_ms"] = duration
            obfuscated += 1
        else:
            skipped += 1
    return obfuscated, skipped


def main():
    parser = argparse.ArgumentParser(description="Federated IAM SSO Synthetic Log Data Generator")
    parser.add_argument("--n-normal", type=int, default=10000,
                        help="Number of normal flows (default: 10000)")
    parser.add_argument("--n-attack", type=int, default=500,
                        help="Number of attack flows (default: 500)")
    parser.add_argument("--n-evasive", type=int, default=0,
                        help="Number of evasive/novel attack flows (default: 0)")
    parser.add_argument("--output", type=str, default="data/iam_anomaly_dataset.jsonl",
                        help="Output file path (default: data/iam_anomaly_dataset.jsonl)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Random seed (reproducibility)")
    parser.add_argument("--http-obfuscate", action="store_true",
                        help="Resample attack/evasive HTTP metadata "
                             "(http_status, duration_ms) from normal-flow "
                             "distribution, keyed by (event_type, http_method). "
                             "Used by exp03 difficulty experiment.")
    parser.add_argument("--stealth-rewrite", action="store_true",
                        help="Replace every attack/evasive trace with a "
                             "normal OIDC/SAML failed login flow (5 events). "
                             "Eliminates attack-only event_types and "
                             "equalizes trace_event_count. Then subsample "
                             "attack traces to maintain ~30%% attack ratio. "
                             "Used by exp06 difficulty experiment.")
    parser.add_argument("--attack-ratio", type=float, default=0.30,
                        help="Target attack record ratio for --stealth-rewrite "
                             "(default: 0.30)")
    parser.add_argument("--shorten-attacks", action="store_true", default=True,
                        help="v6: split attack traces >7 events into multiple "
                             "traces (simulates firewall blocking after few "
                             "attempts). On by default; use --no-shorten-attacks "
                             "to disable.")
    parser.add_argument("--no-shorten-attacks", action="store_false",
                        dest="shorten_attacks")
    parser.add_argument("--attack-ip-cooldown", action="store_true", default=True,
                        help="v6: drop traces from an IP once it exceeds "
                             "~50 events within 1h window (firewall rate-limit). "
                             "On by default.")
    parser.add_argument("--no-attack-ip-cooldown", action="store_false",
                        dest="attack_ip_cooldown")
    parser.add_argument("--max-events-per-trace", type=int, default=7,
                        help="v6: max events per attack trace before splitting "
                             "(default 7, matching normal flow range 2-7)")
    parser.add_argument("--max-events-per-ip", type=int, default=50,
                        help="v6: max attacker events per IP per 1h window "
                             "(default 50 — ~5-10 short traces)")
    parser.add_argument("--pad-short-traces", action="store_true", default=True,
                        help="v6: pad traces with <4 events by wrapping them "
                             "with OIDC/SAML protocol framing events. Equalizes "
                             "trace_event_count across benign/anomaly/attack so "
                             "that trace structure is not a trivial signal. "
                             "On by default.")
    parser.add_argument("--no-pad-short-traces", action="store_false",
                        dest="pad_short_traces")
    parser.add_argument("--min-events-per-trace", type=int, default=4,
                        help="v6: minimum events per trace after padding (default 4)")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    print(f"Generating {args.n_normal} normal flows...")
    normal_logs = generate_normal_flows(args.n_normal)
    print(f"  -> {len(normal_logs)} normal log records")

    print(f"Generating {args.n_attack} attack flows...")
    attack_logs = generate_attack_flows(args.n_attack)
    print(f"  -> {len(attack_logs)} attack log records")

    if args.n_evasive > 0:
        print(f"Generating {args.n_evasive} evasive/novel flows...")
        evasive_logs = generate_evasive_flows(args.n_evasive)
        print(f"  -> {len(evasive_logs)} evasive log records")
    else:
        evasive_logs = []

    # ── v6: Shorten attack traces + per-IP cooldown (firewall realism) ──
    if args.shorten_attacks:
        before_attack = len(attack_logs)
        before_evasive = len(evasive_logs)
        attack_logs = shorten_attack_traces(attack_logs, args.max_events_per_trace)
        evasive_logs = shorten_attack_traces(evasive_logs, args.max_events_per_trace)
        print(f"Shortened attack traces: attack {before_attack}→{len(attack_logs)} "
              f"evasive {before_evasive}→{len(evasive_logs)} "
              f"(max {args.max_events_per_trace} events/trace)")

    if args.attack_ip_cooldown:
        before_attack = len(attack_logs)
        before_evasive = len(evasive_logs)
        attack_logs = limit_attack_by_ip(attack_logs, args.max_events_per_ip)
        evasive_logs = limit_attack_by_ip(evasive_logs, args.max_events_per_ip)
        print(f"Per-IP firewall cooldown: attack {before_attack}→{len(attack_logs)} "
              f"evasive {before_evasive}→{len(evasive_logs)} "
              f"(≤{args.max_events_per_ip} events/IP/1h)")

    # ── HTTP metadata obfuscation (exp03) ──
    if args.http_obfuscate:
        print("Applying HTTP metadata obfuscation "
              "(resample http_status/duration_ms from normal distribution)...")
        pool = build_normal_metadata_pool(normal_logs)
        n_attack_obf, n_attack_skip = obfuscate_http_metadata(attack_logs, pool)
        n_evasive_obf, n_evasive_skip = obfuscate_http_metadata(evasive_logs, pool)
        print(f"  pool keys: {len(pool)} unique (event_type, http_method) tuples")
        print(f"  attack:   {n_attack_obf} obfuscated, {n_attack_skip} skipped (key not in pool)")
        print(f"  evasive:  {n_evasive_obf} obfuscated, {n_evasive_skip} skipped (key not in pool)")

    # ── Stealth rewrite (exp06) ──
    if args.stealth_rewrite:
        normal_event_types = {log["event_type"] for log in normal_logs}
        print(f"Applying stealth rewrite (replacing attack traces with normal flows)...")
        print(f"  Normal event_types: {len(normal_event_types)}")

        # Rewrite all attack and evasive traces
        all_attack = attack_logs + evasive_logs
        rewritten = stealth_rewrite_traces(all_attack, normal_event_types)
        print(f"  Rewritten: {len(all_attack)} -> {len(rewritten)} records")

        # Subsample to maintain target attack ratio
        n_normal_total = len(normal_logs)
        target_attack = int(n_normal_total * args.attack_ratio / (1 - args.attack_ratio))
        if len(rewritten) > target_attack:
            # Group by trace_id and subsample traces
            trace_ids = list(dict.fromkeys(r["trace_id"] for r in rewritten))
            events_per_trace = 5  # stealth rewrite generates exactly 5 per trace
            n_traces_keep = target_attack // events_per_trace
            kept_tids = set(random.sample(trace_ids, min(n_traces_keep, len(trace_ids))))
            rewritten = [r for r in rewritten if r["trace_id"] in kept_tids]
            print(f"  Subsampled to {len(rewritten)} records ({len(kept_tids)} traces) "
                  f"for {args.attack_ratio:.0%} attack ratio")

        attack_logs = rewritten
        evasive_logs = []

    all_logs = normal_logs + attack_logs + evasive_logs

    # ── v6: Pad short traces so all classes have overlapping event_count ──
    if args.pad_short_traces:
        before = len(all_logs)
        all_logs = pad_short_traces(all_logs, args.min_events_per_trace)
        print(f"Padded short traces (<{args.min_events_per_trace} events): "
              f"{before} → {len(all_logs)} records")

    # Merge and sort by timestamp
    all_logs.sort(key=lambda x: x["timestamp"])

    # ── Apply 3-tier label mapping ──
    apply_label_mapping(all_logs)

    # ── Normalize HTTP status codes & back-channel semantics ──
    fixed_status, fixed_ua = normalize_log_realism(all_logs)
    print(f"Log realism normalization: {fixed_status} HTTP status codes fixed, "
          f"{fixed_ua} back-channel user_agents nullified")

    # Output
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        for log in all_logs:
            f.write(json.dumps(log, ensure_ascii=False) + "\n")

    # Statistics
    from collections import Counter
    label_counts = Counter()
    cat_counts = Counter()
    for log in all_logs:
        label_counts[log["label"]] += 1
        cat_counts[(log["label"], log["category"])] += 1

    print(f"\nTotal {len(all_logs)} records -> {output_path}")
    print(f"\n{'label':<10} {'category':<20} {'records':>8} {'ratio':>6}")
    print("-" * 50)
    for (lbl, cat), cnt in sorted(cat_counts.items()):
        print(f"  {lbl:<10} {cat:<20} {cnt:>8,} {cnt/len(all_logs)*100:>5.1f}%")
    print("-" * 50)
    for lbl in ['benign', 'anomaly', 'attack']:
        cnt = label_counts[lbl]
        print(f"  {lbl:<10} {'TOTAL':<20} {cnt:>8,} {cnt/len(all_logs)*100:>5.1f}%")


if __name__ == "__main__":
    main()
