"""Evasive and novel attack patterns for Federated IAM SSO anomaly detection.

These patterns are designed to evade the 5 detection models (IF, AE, Semi-supervised, GBM, RF)
by mimicking normal flow structure while retaining subtle attack characteristics.

Evasion strategy codes:
  T = Threshold evasion (stay under count/rate thresholds)
  D = IP distribution (spread across legitimate user IPs)
  C = Context camouflage (department-appropriate services, business hours)
  V = Velocity disguise (normal inter-event timing)
  F = Flow conformance (include all steps of normal flows)
"""

import random
from datetime import datetime, timedelta

from .config import (
    USERS, ADMIN_USERS, OIDC_CLIENTS, SAML_SPS,
    NORMAL_IPS, ATTACK_IPS, SERVER_IPS,
    DEPARTMENTS, FEDERATIONS, IDP_ENTITYID,
    IP_UA_MAP, _UA_OFFICE_DESKTOP,
    pick_oidc_client_for_user, pick_saml_sp_for_user, pick_user_ip_and_ua,
)
from .utils import gen_trace_id, gen_user_id, gen_ref_id, make_log, random_timestamp, random_base_time


def _pick_user():
    return random.choice(USERS)


def _base(hour_range=None):
    return random_base_time(datetime(2026, 1, 1), datetime(2026, 3, 30), hour_range)


# ═══════════════════════════════════════════════════════════════
# Evasive Patterns (prefix: evasive_)
# ═══════════════════════════════════════════════════════════════


def evasive_brute_force() -> list[dict]:
    """Evasive brute force: stays under 5-failure threshold per window by spacing
    attempts over hours with long gaps between each try. Uses victim's own IP/UA.

    Evades: brute_force (IF 97.8%, AE 100%)
    Bypassed signals: failure count threshold, IP anomaly, timing density
    Strategy: T+D+V+F
    """
    label = "evasive_brute_force"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Only 3-4 failures (under typical threshold of 5), spread over hours
    n_failures = random.randint(3, 4)
    for i in range(n_failures):
        trace = gen_trace_id()
        # Space attempts 20-60 minutes apart (normal retry pattern)
        offset = i * random.randint(1200000, 3600000)

        # Full flow: rp_login -> authorize -> attempt -> failure -> audit_log
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message=f"OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}, scope=openid profile email",
            payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user rejected: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 5100)),
            trace_id=trace, module="auth", event_type="auth_access_log_failed", level="LOG",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login failed",
            payload={"action": "failed"}, label=label,
        ))

    return logs


def evasive_credential_stuffing() -> list[dict]:
    """Evasive credential stuffing: uses few accounts, distributes across multiple
    legitimate IPs with proper UA binding, includes full OIDC flows.

    Evades: credential_stuffing (IF 96%, AE 100%)
    Bypassed signals: single-IP many-users pattern, bot UA, high velocity
    Strategy: T+D+V+F
    """
    label = "evasive_credential_stuffing"
    base = _base((9, 18))
    logs = []

    # Only 5-8 accounts (vs original 20-50), each from different legitimate user's IP
    n_attempts = random.randint(5, 8)
    donors = random.sample(USERS, n_attempts)

    for i, donor in enumerate(donors):
        trace = gen_trace_id()
        ip, ua = pick_user_ip_and_ua(donor)
        client = pick_oidc_client_for_user(donor)
        # 5-15 minutes between attempts (normal login pace)
        offset = i * random.randint(300000, 900000)
        username = donor["username"]

        # Full OIDC flow up to failure
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={username}",
            payload={"username": username}, label=label,
        ))

        if random.random() < 0.15:  # 15% success rate (more realistic)
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
                trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
                user_id=donor["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login successful: user_id={donor['user_id']}",
                payload={"username": username}, label=label,
            ))
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(5000, 5050)),
                trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
                user_id=donor["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(30, 60),
                message=f"User {donor['user_id']} login successful",
                payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
                label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
                trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
                user_id=donor["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login failed: user rejected: user_id={donor['user_id']}",
                payload={"username": username}, label=label,
            ))

    return logs


def evasive_password_spraying() -> list[dict]:
    """Evasive password spraying: one attempt per user per day, uses each user's
    own IP/UA, department-appropriate clients, during active hours.

    Evades: password_spraying (IF 98%, AE 100%)
    Bypassed signals: distributed failures from same campaign, timing density
    Strategy: T+D+C+V+F
    """
    label = "evasive_password_spraying"
    base = _base()
    logs = []

    targets = random.sample(USERS, min(len(USERS), random.randint(5, 8)))

    for i, user in enumerate(targets):
        trace = gen_trace_id()
        ip, ua = pick_user_ip_and_ua(user)
        client = pick_oidc_client_for_user(user)
        hours = user.get("active_hours", (9, 18))
        # Hours apart, within active hours
        offset = i * random.randint(3600000, 7200000)

        # Full flow with single failure - looks like a genuine typo
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user rejected: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 5100)),
            trace_id=trace, module="auth", event_type="auth_access_log_failed", level="LOG",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login failed",
            payload={"action": "failed"}, label=label,
        ))

    return logs


def evasive_session_hijack() -> list[dict]:
    """Evasive session hijack: IP change within the user's own assigned IPs
    (office -> home transition), maintaining complete OIDC flow structure.

    Evades: session_hijack (IF 90%, AE 100%)
    Bypassed signals: IP not in user's pool, UA mismatch, incomplete flow
    Strategy: D+C+F

    Subtle difference from normal: mid-flow IP change is still anomalous even
    between the user's own IPs (a real user wouldn't switch mid-auth).
    """
    label = "evasive_session_hijack"
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)

    # Use two of the user's own IPs
    user_ips = user.get("ips", [])
    if len(user_ips) >= 2:
        entry1, entry2 = random.sample(user_ips, 2)
        ip1, ip2 = entry1["ip"], entry2["ip"]
    else:
        ip1 = user_ips[0]["ip"] if user_ips else random.choice(NORMAL_IPS)
        ip2 = random.choice(NORMAL_IPS)
    ua1 = IP_UA_MAP.get(ip1, random.choice(_UA_OFFICE_DESKTOP))
    ua2 = IP_UA_MAP.get(ip2, random.choice(_UA_OFFICE_DESKTOP))

    logs = []

    # Start from ip1 (normal beginning)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip1, user_agent=ua1,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip1, user_agent=ua1,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip1, user_agent=ua1,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))

    # Switch to ip2 mid-flow (hijack point)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua2,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5050)),
        trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua2,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
        label=label,
    ))
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5100, 5500)),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5500, 6000)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua2,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"}, label=label,
    ))

    return logs


def evasive_account_takeover() -> list[dict]:
    """Evasive account takeover: single failure (typo-like) then success, password
    change hours later. Full flows, user's own IP, department-appropriate service.

    Evades: account_takeover (IF 84.8%, AE 100%)
    Bypassed signals: multiple failures, rapid password change, foreign IP
    Strategy: T+C+V+F
    """
    label = "evasive_account_takeover"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Single failure (looks like a typo)
    trace1 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace1, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace1, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace1, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login failed: user rejected: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # Successful login shortly after (user retries after typo)
    trace2 = gen_trace_id()
    offset2 = random.randint(30000, 60000)  # 30-60 seconds later
    logs.append(make_log(
        timestamp=random_timestamp(base, offset2),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, offset2 + random.randint(200, 400)),
        trace_id=trace2, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, offset2 + random.randint(2000, 4000)),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, offset2 + random.randint(4000, 5000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, offset2 + random.randint(5000, 5050)),
        trace_id=trace2, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
        label=label,
    ))

    # Password change 2-4 hours later (not immediately suspicious)
    trace3 = gen_trace_id()
    pw_offset = offset2 + random.randint(7200000, 14400000)
    logs.append(make_log(
        timestamp=random_timestamp(base, pw_offset),
        trace_id=trace3, module="auth", event_type="auth_password_change_request", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"Password change request: user_id={user['user_id']}",
        payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, pw_offset + random.randint(200, 500)),
        trace_id=trace3, module="auth", event_type="auth_password_change_success", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"Password change successful: user_id={user['user_id']}",
        payload={}, label=label,
    ))

    return logs


def evasive_dormant_account() -> list[dict]:
    """Evasive dormant account activity: accesses only 2-3 department-appropriate
    services at normal pace after login (vs 8-15 random services rapidly).

    Evades: dormant_account_activity (IF 94.3%, AE 100%)
    Bypassed signals: high service count, random service selection, rapid access
    Strategy: T+C+V+F
    """
    label = "evasive_dormant_account"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Normal-looking login via SAML
    trace = gen_trace_id()
    sp = pick_saml_sp_for_user(user)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}, federation={random.choice(FEDERATIONS)}, entityid={IDP_ENTITYID}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received", payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6000, 6050)),
        trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success", "idp": sp["ref_id"], "sp": sp["ref_id"]},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6100, 6500)),
        trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"SAML IdP SSO response: Successfully created SAMLResponse for entityID={sp['ref']}, user_id={user['user_id']}",
        payload={"entityID": sp["ref"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6500, 7000)),
        trace_id=trace, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}, ref={sp['ref']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]}, label=label,
    ))

    # Only 2-3 additional service accesses at normal intervals (30-90 min apart)
    for i in range(random.randint(2, 3)):
        trace_extra = gen_trace_id()
        extra_sp = pick_saml_sp_for_user(user)
        offset = 7000 + (i + 1) * random.randint(1800000, 5400000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace_extra, module="sp", event_type="sp_login_by_idp", level="INFO",
            user_id=user["user_id"],
            ref_id=extra_sp["ref_id"], ref=extra_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
            duration_ms=random.randint(40, 100),
            message=f"SAML SP ACS: Processing login_by_idp: ref_id={extra_sp['ref_id']}, ref={extra_sp['ref']}",
            payload={"ref_id": extra_sp["ref_id"], "ref": extra_sp["ref"]}, label=label,
        ))

    return logs


def evasive_abnormal_sp_access() -> list[dict]:
    """Evasive abnormal SP access: accesses 6-8 department-weighted services over
    a full work day instead of 10-16 services in minutes.

    Evades: abnormal_sp_access (IF 93.4%, AE 100%)
    Bypassed signals: high unique ref_id count in short window, random services
    Strategy: T+C+V
    """
    label = "evasive_abnormal_sp_access"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # 6-8 services (elevated but not extreme), department-appropriate
    n_services = random.randint(6, 8)
    for i in range(n_services):
        trace = gen_trace_id()
        if random.random() < 0.5:
            sp = pick_saml_sp_for_user(user)
            evt = "sp_login_by_idp"
            mod = "sp"
            uri = "/Shibboleth.sso/SAML2/POST"
        else:
            sp = pick_oidc_client_for_user(user)
            evt = "rp_oidc_finalize_success"
            mod = "rp"
            uri = "/callback"

        # 1-2 hours between accesses (normal work day pattern)
        offset = i * random.randint(3600000, 7200000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module=mod, event_type=evt, level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET" if mod == "rp" else "POST", uri=uri,
            http_status=302, duration_ms=random.randint(10, 50),
            message=f"{'OIDC finalize successful' if mod == 'rp' else 'SAML SP ACS: Processing login_by_idp'}: ref_id={sp['ref_id']}",
            payload={}, label=label,
        ))

    return logs


def evasive_ip_hopping() -> list[dict]:
    """Evasive IP hopping: switches only between user's assigned IPs (office/home/mobile)
    with proper UA binding, at realistic session intervals.

    Evades: ip_hopping (IF 85.8%, AE 100%)
    Bypassed signals: random IPs, UA mismatch, unrealistic timing
    Strategy: D+C+V+F
    """
    label = "evasive_ip_hopping"
    user = _pick_user()
    user_ips = user.get("ips", [])
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Use all user's assigned IPs (typically 2-4)
    ips_to_use = user_ips if len(user_ips) >= 3 else user_ips + [{"ip": random.choice(NORMAL_IPS), "type": "other"}]
    ips_to_use = ips_to_use[:4]

    for i, entry in enumerate(ips_to_use):
        ip = entry["ip"]
        ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
        trace = gen_trace_id()
        client = pick_oidc_client_for_user(user)
        # 1-3 hours between logins (realistic multi-device usage)
        offset = i * random.randint(3600000, 10800000)

        # Complete OIDC login flow from each IP
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 5050)),
            trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login successful",
            payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
            label=label,
        ))

    return logs


def evasive_concurrent_sessions() -> list[dict]:
    """Evasive concurrent sessions: 2 simultaneous sessions from user's own IPs
    with proper UA binding and complete SAML flows.

    Evades: concurrent_sessions (IF 74.2%, AE 100%)
    Bypassed signals: random IPs, missing flow context, >2 sessions
    Strategy: T+D+C+F
    """
    label = "evasive_concurrent_sessions"
    user = _pick_user()
    user_ips = user.get("ips", [])
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    entries = random.sample(user_ips, min(2, len(user_ips)))
    if len(entries) < 2:
        entries.append({"ip": random.choice(NORMAL_IPS), "type": "other"})

    for i, entry in enumerate(entries):
        ip = entry["ip"]
        ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
        trace = gen_trace_id()
        sp = pick_saml_sp_for_user(user)
        offset = i * random.randint(60000, 300000)  # 1-5 min apart

        # Full SAML flow
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/secure/dashboard", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"SAML login request: ref_id={sp['ref_id']}, federation={random.choice(FEDERATIONS)}, entityid={IDP_ENTITYID}",
            payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(30, 80),
            message="SAML SSO request received", payload={}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(3000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 6000)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(6000, 6050)),
            trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login successful",
            payload={"action": "success", "idp": sp["ref_id"], "sp": sp["ref_id"]},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(6100, 6500)),
            trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(15, 40),
            message=f"SAML IdP SSO response: Successfully created SAMLResponse for entityID={sp['ref']}, user_id={user['user_id']}",
            payload={"entityID": sp["ref"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(6500, 7000)),
            trace_id=trace, module="sp", event_type="sp_login_by_idp", level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
            duration_ms=random.randint(40, 100),
            message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}, ref={sp['ref']}",
            payload={"ref_id": sp["ref_id"], "ref": sp["ref"]}, label=label,
        ))

    return logs


def evasive_password_change_abuse() -> list[dict]:
    """Evasive password change abuse: only 2 failed changes spread over hours,
    from user's own IP, preceded by normal login.

    Evades: password_change_abuse (IF 94.4%, AE 100%)
    Bypassed signals: high attempt count, rapid succession, foreign IP
    Strategy: T+C+V+F
    """
    label = "evasive_password_change_abuse"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Normal login first
    trace1 = gen_trace_id()
    client = pick_oidc_client_for_user(user)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 500)),
        trace_id=trace1, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # 2 password change failures spread over 1-3 hours
    for i in range(2):
        trace = gen_trace_id()
        offset = (i + 1) * random.randint(3600000, 5400000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_password_change_request", level="INFO",
            user_id=user["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
            duration_ms=random.randint(50, 200),
            message=f"Password change request: user_id={user['user_id']}",
            payload={}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="auth", event_type="auth_password_change_failed", level="WARNING",
            user_id=user["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
            duration_ms=random.randint(5, 15),
            message=f"Password change failed: invalid key: user_id={user['user_id']}",
            payload={}, label=label,
        ))

    return logs


def evasive_account_enumeration() -> list[dict]:
    """Evasive account enumeration: probes only 5-8 usernames with full login flows
    from different legitimate IPs, normal timing.

    Evades: account_enumeration (IF 97%, AE 100%)
    Bypassed signals: sequential usernames, single IP, bot UA, high count
    Strategy: T+D+V+F
    """
    label = "evasive_account_enumeration"
    base = _base((9, 18))
    logs = []

    # Realistic-looking usernames (not sequential)
    target_users = random.sample(USERS, random.randint(5, 8))

    for i, target in enumerate(target_users):
        trace = gen_trace_id()
        # Use a different legitimate IP for each probe
        donor = random.choice(USERS)
        ip, ua = pick_user_ip_and_ua(donor)
        client = pick_oidc_client_for_user(donor)
        offset = i * random.randint(600000, 1800000)  # 10-30 min apart

        # Full login flow ending in user_not_found
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
            label=label,
        ))
        # Try a modified username that won't exist
        fake_username = target["username"] + str(random.randint(10, 99))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={fake_username}",
            payload={"username": fake_username}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_failed_user_not_found", level="WARNING",
            client_ip=ip, user_agent=ua,
            ref_id=client["ref_id"], ref=client["ref"],
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user not found: username={fake_username}",
            payload={"username": fake_username}, label=label,
        ))

    return logs


def evasive_impossible_travel() -> list[dict]:
    """Evasive impossible travel: uses two of user's assigned IPs from different
    network types (office -> home), with a plausible but tight gap (45-90 min).

    Evades: impossible_travel (IF 42%, AE 100%)
    Bypassed signals: completely foreign IPs, very short gap
    Strategy: D+C+V+F

    Subtle: even with user's own IPs, 45 min office-to-home is suspicious
    if those IPs represent distant networks.
    """
    label = "evasive_impossible_travel"
    user = _pick_user()
    user_ips = user.get("ips", [])
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Pick two IPs of different types
    if len(user_ips) >= 2:
        entries = random.sample(user_ips, 2)
    else:
        entries = [user_ips[0] if user_ips else {"ip": random.choice(NORMAL_IPS), "type": "office"},
                   {"ip": random.choice(NORMAL_IPS), "type": "home"}]

    for i, entry in enumerate(entries):
        ip = entry["ip"]
        ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
        trace = gen_trace_id()
        client = pick_oidc_client_for_user(user)
        # 45-90 minutes apart (tight but not impossible for nearby locations)
        offset = i * random.randint(2700000, 5400000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 500)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(500, 600)),
            trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login successful",
            payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
            label=label,
        ))

    return logs


def evasive_registration_abuse() -> list[dict]:
    """Evasive registration abuse: only 3-4 registrations from different IPs,
    with normal browser UAs, realistic usernames.

    Evades: registration_abuse (IF 69.6%, AE 98.4%)
    Bypassed signals: bot UA, single IP, high count, obvious fake names
    Strategy: T+D+C+V
    """
    label = "evasive_registration_abuse"
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(3, 4)):
        trace = gen_trace_id()
        donor = random.choice(USERS)
        ip, ua = pick_user_ip_and_ua(donor)
        username = f"new_{random.choice(['kim','lee','park','choi','jung'])}{random.randint(100,999)}"
        offset = i * random.randint(1800000, 3600000)  # 30-60 min apart

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"User registration attempt: username={username}, email={username}@example.com, link=direct",
            payload={"username": username, "email": f"{username}@example.com", "link": "direct"},
            label=label,
        ))
        fail_type = random.choice(["auth_registration_failed_captcha", "auth_registration_failed_duplicate"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="auth", event_type=fail_type, level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Registration failed: {'captcha not matched' if 'captcha' in fail_type else 'already registered'}",
            payload={"username": username}, label=label,
        ))

    return logs


def evasive_token_abuse() -> list[dict]:
    """Evasive token abuse: token requests at normal rate but from a compromised
    client, mixed with legitimate-looking token operations.

    Evades: token_abuse (IF 56.6%, AE 100%)
    Bypassed signals: high request volume in short window
    Strategy: T+V+C
    """
    label = "evasive_token_abuse"
    client = random.choice(OIDC_CLIENTS)
    server_ip = random.choice(SERVER_IPS)
    base = _base((9, 18))
    logs = []

    # 8-12 token operations over hours (not dozens in minutes)
    for i in range(random.randint(8, 12)):
        trace = gen_trace_id()
        offset = i * random.randint(600000, 1800000)  # 10-30 min apart
        evt = random.choice(["op_token_request", "op_token_revocation"])

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type=evt, level="INFO",
            user_id=random.choice(USERS)["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=server_ip, user_agent=None,
            http_method="POST", uri="/token" if "request" in evt else "/revoke",
            http_status=200, duration_ms=random.randint(100, 300),
            message=f"{'Token request' if 'request' in evt else 'Token revocation requested'}: client_id={client['ref']}, grant_type={'authorization_code' if 'request' in evt else 'n/a'}",
            payload={"client_id": client["ref"], "grant_type": "authorization_code" if "request" in evt else "n/a"},
            label=label,
        ))

    return logs


def evasive_forced_logout() -> list[dict]:
    """Evasive forced logout: single SLO-all request from user's own IP,
    preceded by a legitimate SAML logout flow to camouflage.

    Evades: forced_logout (IF 77.7%, AE 100%)
    Bypassed signals: bot UA, foreign IP, multiple SLO-all requests
    Strategy: T+C+D+F
    """
    label = "evasive_forced_logout"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    sp = pick_saml_sp_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Legitimate-looking SAML logout first
    trace1 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="sp", event_type="sp_saml_logout", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout", http_status=302,
        duration_ms=random.randint(3, 10),
        message="SAML logout requested: returnTo=/",
        payload={"returnTo": "/"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 300)),
        trace_id=trace1, module="idp", event_type="idp_slo_request", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message="SAML SLO (Single Logout) request received",
        payload={}, label=label,
    ))

    # The malicious part: SLO-all to force-logout all SP sessions
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(500, 1000)),
        trace_id=trace1, module="idp", event_type="idp_slo_all", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message=f"SAML IdP SLO all: user_id={user['user_id']}",
        payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1000, 1500)),
        trace_id=trace1, module="idp", event_type="idp_slo_all_sent", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"SAML IdP SLO all: Sending logout to {random.randint(3, 8)} SPs",
        payload={"sp_count": random.randint(3, 8)}, label=label,
    ))

    return logs


def evasive_privilege_escalation() -> list[dict]:
    """Evasive privilege escalation: admin action during business hours from
    legitimate admin IP, preceded by normal admin login flow.

    Evades: privilege_escalation (IF 100%, AE 100%)
    Bypassed signals: off-peak hours, attack IP, no preceding login
    Strategy: C+V+F

    Subtle: the admin deletes a user they wouldn't normally manage (cross-dept).
    """
    label = "evasive_privilege_escalation"
    admin = random.choice(ADMIN_USERS)
    # Target from a different department
    target = random.choice([u for u in USERS[5:] if u["department"] != admin["department"]])
    ip, ua = pick_user_ip_and_ua(admin)
    hours = admin.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Normal admin login
    trace1 = gen_trace_id()
    client = pick_oidc_client_for_user(admin)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={admin['username']}",
        payload={"username": admin["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 500)),
        trace_id=trace1, module="auth", event_type="auth_login_success", level="INFO",
        user_id=admin["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={admin['user_id']}",
        payload={"username": admin["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(500, 600)),
        trace_id=trace1, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=admin["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {admin['user_id']} login successful",
        payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
        label=label,
    ))

    # Cross-department user deletion (the actual attack)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300000, 600000)),
        trace_id=trace2, module="auth", event_type="auth_user_deletion_request", level="INFO",
        user_id=target["user_id"], action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
        duration_ms=100,
        message=f"User deletion request: user_id={target['user_id']}, action_by={admin['user_id']}",
        payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(600500, 601000)),
        trace_id=trace2, module="auth", event_type="auth_user_deletion_success", level="INFO",
        user_id=target["user_id"], action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
        duration_ms=10,
        message=f"User deletion successful: user_id={target['user_id']}, action_by={admin['user_id']}",
        payload={"status": "deleted/force"}, label=label,
    ))

    return logs


def evasive_mass_account_creation() -> list[dict]:
    """Evasive mass account creation: only 4-6 registrations from different IPs
    with normal UAs and realistic usernames, spread over hours.

    Evades: mass_account_creation (IF 49.6%, AE 97.8%)
    Bypassed signals: bot UA, single IP, sequential names, high count
    Strategy: T+D+C+V
    """
    label = "evasive_mass_account_creation"
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(4, 6)):
        trace = gen_trace_id()
        donor = random.choice(USERS)
        ip, ua = pick_user_ip_and_ua(donor)
        last = random.choice(["kim", "lee", "park", "choi", "jung", "kang", "yoon"])
        first = "".join(random.choices("abcdefghijklmnopqrstuvwxyz", k=random.randint(2, 4)))
        username = f"{last}{first}"
        offset = i * random.randint(3600000, 7200000)  # 1-2 hours apart

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"User registration attempt: username={username}, email={username}@example.com, link=direct",
            payload={"username": username, "email": f"{username}@example.com", "link": "direct"},
            label=label,
        ))
        new_uid = gen_user_id()
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 600)),
            trace_id=trace, module="auth", event_type="auth_registration_success", level="INFO",
            user_id=new_uid,
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(10, 30),
            message=f"User registration successful: user_id={new_uid}, username={username}",
            payload={"username": username}, label=label,
        ))

    return logs


def evasive_federation_harvest() -> list[dict]:
    """Evasive federation metadata harvesting: few fetch requests from a legitimate
    server IP, interspersed with normal SP operations.

    Evades: federation_metadata_harvesting (IF 43%, AE 100%)
    Bypassed signals: attack IP, bot UA, high volume
    Strategy: T+D+C+V
    """
    label = "evasive_federation_harvest"
    server_ip = random.choice(SERVER_IPS)
    ua = random.choice(_UA_OFFICE_DESKTOP)
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(4, 6)):
        trace = gen_trace_id()
        offset = i * random.randint(1800000, 3600000)
        evt = random.choice(["sp_federation_fetch", "sp_federation_fetch_all"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type=evt, level="INFO",
            client_ip=server_ip, user_agent=ua,
            http_method="GET", uri="/federation/fetch" if "all" not in evt else "/federation/fetch_all",
            http_status=200, duration_ms=random.randint(50, 300),
            message=f"Federation {'fetch' if 'all' not in evt else 'fetch_all'} requested",
            payload={}, label=label,
        ))

    return logs


def evasive_login_flood() -> list[dict]:
    """Evasive login flood: moderate request rate from multiple legitimate IPs
    with proper UA binding, targeting real usernames.

    Evades: login_flood (IF 50.2%, AE 100%)
    Bypassed signals: single IP, bot UA, extremely high rate
    Strategy: T+D+C+V
    """
    label = "evasive_login_flood"
    base = _base((9, 18))
    logs = []

    donors = random.sample(USERS, random.randint(10, 15))
    for i, donor in enumerate(donors):
        trace = gen_trace_id()
        ip, ua = pick_user_ip_and_ua(donor)
        offset = i * random.randint(30000, 60000)  # 30-60 seconds apart

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={donor['username']}",
            payload={"username": donor["username"]}, label=label,
        ))

    return logs


def evasive_user_agent_anomaly() -> list[dict]:
    """Evasive UA anomaly: uses a slightly modified but valid-looking browser UA
    instead of obvious bot strings. Includes full login flow.

    Evades: user_agent_anomaly (IF 12%, AE 100%)
    Bypassed signals: known bot UA strings
    Strategy: C+F

    Subtle: UA includes an unusual but not obviously bot-like version string.
    """
    label = "evasive_user_agent_anomaly"
    user = _pick_user()
    ip = user["ips"][0]["ip"] if user.get("ips") else random.choice(NORMAL_IPS)
    # Modified UA: valid Chrome format but with unusual version
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.0 Safari/537.36"
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    for i in range(random.randint(3, 5)):
        trace = gen_trace_id()
        offset = i * random.randint(600000, 1800000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
            payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
            label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(4000, 5000)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 5050)),
            trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login successful",
            payload={"action": "success"}, label=label,
        ))

    return logs


def evasive_bulk_config_change() -> list[dict]:
    """Evasive bulk config change: only 3-4 config changes spread over a day,
    from admin's legitimate IP, during business hours.

    Evades: bulk_config_change (IF 28.7%, AE 100%)
    Bypassed signals: rapid succession, high count
    Strategy: T+C+V
    """
    label = "evasive_bulk_config_change"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    hours = admin.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    for i in range(random.randint(3, 4)):
        offset = i * random.randint(7200000, 14400000)  # 2-4 hours apart
        evt = random.choice(["admin_oidc_op_create", "admin_oidc_op_delete", "admin_saml_idp_create"])
        ref = gen_ref_id()
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type=evt, level="LOG",
            ref_id=ref, action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/admin/config", http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"{evt}: ref_id={ref}",
            payload={"action": evt}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Novel Patterns (prefix: novel_)
# ═══════════════════════════════════════════════════════════════


def novel_device_flow_abuse() -> list[dict]:
    """Novel: OAuth Device Flow abuse. Attacker initiates many device authorization
    requests to exhaust device code pool or phish users into approving rogue devices.

    Not in original 43: device flow (op_device_auth_request) was not covered.
    Uses: op_device_auth_request, op_user_verification, op_user_verification_error
    """
    label = "novel_device_flow_abuse"
    ip, ua = pick_user_ip_and_ua(random.choice(USERS))
    client = random.choice(OIDC_CLIENTS)
    base = _base((9, 18))
    logs = []

    # Multiple device auth requests
    for i in range(random.randint(5, 10)):
        trace = gen_trace_id()
        offset = i * random.randint(30000, 120000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_device_auth_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/device/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Device authorization request: client_id={client['ref']}, scope=openid profile",
            payload={"client_id": client["ref"], "scope": "openid profile"},
            label=label,
        ))

        # Some get user verification attempts (phishing success)
        if random.random() < 0.3:
            user = random.choice(USERS)
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(60000, 300000)),
                trace_id=trace, module="op", event_type="op_user_verification", level="INFO",
                user_id=user["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=pick_user_ip_and_ua(user)[0], user_agent=pick_user_ip_and_ua(user)[1],
                http_method="POST", uri="/device/verify", http_status=200,
                duration_ms=random.randint(50, 150),
                message=f"User verification: user_id={user['user_id']}",
                payload={"user_id": user["user_id"]}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300000, 600000)),
                trace_id=trace, module="op", event_type="op_user_verification_error", level="ERROR",
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/device/verify", http_status=400,
                duration_ms=random.randint(5, 15),
                message="User verification error: device code expired",
                payload={"error": "expired_token"}, label=label,
            ))

    return logs


def novel_oidc_token_introspection_leak() -> list[dict]:
    """Novel: Token introspection information leakage. Attacker uses token
    introspection endpoint to probe validity of stolen/guessed tokens.

    Not in original 43: token introspection was unused in attack_flows.
    Uses: op_token_request (introspection variant), op_token_revocation
    """
    label = "novel_oidc_token_introspection_leak"
    server_ip = random.choice(SERVER_IPS)
    base = _base((9, 18))
    logs = []

    clients = random.sample(OIDC_CLIENTS, min(5, len(OIDC_CLIENTS)))
    for i, client in enumerate(clients):
        trace = gen_trace_id()
        offset = i * random.randint(60000, 180000)

        # Introspect with guessed token
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_token_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=server_ip, user_agent=None,
            http_method="POST", uri="/token/introspect", http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"Token request: client_id={client['ref']}, grant_type=introspection",
            payload={"client_id": client["ref"], "grant_type": "introspection"},
            label=label,
        ))

        # Follow up with revocation on active tokens found
        if random.random() < 0.4:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(5000, 15000)),
                trace_id=trace, module="op", event_type="op_token_revocation", level="INFO",
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=server_ip, user_agent=None,
                http_method="POST", uri="/revoke", http_status=200,
                duration_ms=random.randint(10, 30),
                message=f"Token revocation requested: client_id={client['ref']}",
                payload={"client_id": client["ref"]}, label=label,
            ))

    return logs


def novel_saml_assertion_replay() -> list[dict]:
    """Novel: SAML Assertion replay attack. Attacker captures a valid SAMLResponse
    and replays it to multiple SPs, causing ACS processing with stale sessions.

    Not in original 43: replay of valid assertions wasn't modeled.
    Uses: sp_saml_acs, sp_saml_acs_success, sp_session_key_error
    """
    label = "novel_saml_assertion_replay"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base()
    logs = []

    # Initial legitimate SAML login
    sp = pick_saml_sp_for_user(user)
    trace1 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}, federation={random.choice(FEDERATIONS)}, entityid={IDP_ENTITYID}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6500, 7000)),
        trace_id=trace1, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}, ref={sp['ref']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]}, label=label,
    ))

    # Replay the assertion to other SPs (session key errors expected)
    target_sps = random.sample(SAML_SPS, random.randint(3, 5))
    for i, target_sp in enumerate(target_sps):
        trace = gen_trace_id()
        offset = 10000 + i * random.randint(5000, 15000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_acs", level="DEBUG",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=200,
            duration_ms=random.randint(10, 30),
            message="SAML ACS endpoint called",
            payload={}, label=label,
        ))
        # Replay causes session key error (assertion doesn't match current session)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(100, 300)),
            trace_id=trace, module="sp", event_type="sp_session_key_error", level="ERROR",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=400,
            duration_ms=random.randint(5, 15),
            message="SAML SP ACS: Not found SAML session, session_key error",
            payload={}, label=label,
        ))

    return logs


def novel_agreement_bypass() -> list[dict]:
    """Novel: Terms of service acceptance manipulation. Attacker accepts agreements
    for multiple users to bypass TOS requirements, enabling access to restricted services.

    Not in original 43: auth_agreement_accepted was unused.
    Uses: auth_agreement_accepted, auth_login_success
    """
    label = "novel_agreement_bypass"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base((9, 18))
    logs = []

    # Admin login
    trace1 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="auth", event_type="auth_login_success", level="INFO",
        user_id=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={admin['user_id']}",
        payload={"username": admin["username"]}, label=label,
    ))

    # Mass agreement acceptance on behalf of other users
    targets = random.sample(USERS[5:], random.randint(5, 10))
    for i, target in enumerate(targets):
        trace = gen_trace_id()
        offset = (i + 1) * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_agreement_accepted", level="INFO",
            user_id=target["user_id"], action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/agreement", http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"User {target['user_id']} accepted agreement terms_v2",
            payload={"agreement": "terms_v2", "version": "2.0"},
            label=label,
        ))

    return logs


def novel_ldap_sync_exploitation() -> list[dict]:
    """Novel: LDAP synchronization timing exploitation. Attacker triggers
    rapid LDAP syncs to create race conditions or overload directory.

    Not in original 43: ldap_sync events were unused.
    Uses: ldap_sync, ldap_link_attributes_update
    """
    label = "novel_ldap_sync_exploitation"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(6, 10)):
        trace = gen_trace_id()
        offset = i * random.randint(10000, 30000)
        action = random.choice(["sync_start", "sync_complete", "sync_error"])

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="ldap", event_type="ldap_sync", level="LOG",
            action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/ldap/api/sync", http_status=200,
            duration_ms=random.randint(500, 5000),
            message=f"LDAP sync: action={action}",
            payload={"action": action}, label=label,
        ))

        if random.random() < 0.5:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(1000, 3000)),
                trace_id=trace, module="ldap", event_type="ldap_link_attributes_update", level="LOG",
                action_by=admin["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/ldap/api/attributes", http_status=200,
                duration_ms=random.randint(50, 200),
                message="LDAP attribute link/attributes/update",
                payload={"action": "link/attributes/update"}, label=label,
            ))

    return logs


def novel_request_approval_manipulation() -> list[dict]:
    """Novel: Request module approval process manipulation. Attacker creates
    requests and immediately approves them, bypassing normal approval workflow.

    Not in original 43: request module events were unused.
    Uses: request_create, request_update, request_response
    """
    label = "novel_request_approval_manipulation"
    user = _pick_user()
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(user)
    admin_ip, admin_ua = pick_user_ip_and_ua(admin)
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(3, 6)):
        trace = gen_trace_id()
        offset = i * random.randint(60000, 300000)
        req_type = random.choice(["role_change", "access_grant", "privilege_request"])

        # Create request
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="request", event_type="request_create", level="LOG",
            user_id=user["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/request/api/create", http_status=200,
            duration_ms=random.randint(50, 150),
            message=f"Request create: type={req_type}, user_id={user['user_id']}",
            payload={"action": req_type, "msg": f"create: {req_type}"},
            label=label,
        ))

        # Suspiciously fast approval (same session)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 15000)),
            trace_id=trace, module="request", event_type="request_response", level="LOG",
            user_id=user["user_id"], action_by=admin["user_id"],
            client_ip=admin_ip, user_agent=admin_ua,
            http_method="POST", uri="/modules/request/api/response", http_status=200,
            duration_ms=random.randint(30, 100),
            message=f"Request response: type={req_type}, status=approved",
            payload={"action": req_type, "msg": "response: approved"},
            label=label,
        ))

    return logs


def novel_logout_cascade_dos() -> list[dict]:
    """Novel: Logout cascade DoS. Attacker triggers SLO-all for multiple users
    to force mass session termination across all SPs.

    Not in original 43: idp_slo_all_sent and cascade pattern not modeled.
    Uses: idp_slo_all, idp_slo_all_sent, idp_slo_request
    """
    label = "novel_logout_cascade_dos"
    ip, ua = pick_user_ip_and_ua(random.choice(USERS))
    base = _base()
    logs = []

    victims = random.sample(USERS, random.randint(4, 8))
    for i, victim in enumerate(victims):
        trace = gen_trace_id()
        offset = i * random.randint(5000, 15000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="idp", event_type="idp_slo_all", level="INFO",
            user_id=victim["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
            duration_ms=random.randint(10, 30),
            message=f"SAML IdP SLO all: user_id={victim['user_id']}",
            payload={}, label=label,
        ))
        n_sps = random.randint(3, 10)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(500, 1500)),
            trace_id=trace, module="idp", event_type="idp_slo_all_sent", level="INFO",
            user_id=victim["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
            duration_ms=random.randint(100, 500),
            message=f"SAML IdP SLO all: Sending logout to {n_sps} SPs",
            payload={"sp_count": n_sps}, label=label,
        ))

    return logs


def novel_cross_protocol_attack() -> list[dict]:
    """Novel: Cross-protocol attack. Same user authenticates via OIDC and SAML
    simultaneously within seconds, exploiting potential session confusion.

    Not in original 43: simultaneous multi-protocol login wasn't modeled.
    Uses: rp_oidc_login, sp_saml_login, auth_login_success (x2), rp_oidc_finalize_success, sp_login_by_idp
    """
    label = "novel_cross_protocol_attack"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # OIDC flow start
    oidc_trace = gen_trace_id()
    client = pick_oidc_client_for_user(user)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=oidc_trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=oidc_trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
        label=label,
    ))

    # Concurrent SAML flow start (within seconds)
    saml_trace = gen_trace_id()
    sp = pick_saml_sp_for_user(user)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(500, 1500)),
        trace_id=saml_trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}, federation={random.choice(FEDERATIONS)}, entityid={IDP_ENTITYID}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1500, 2000)),
        trace_id=saml_trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received", payload={}, label=label,
    ))

    # Both auth successes nearly simultaneously
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 4000)),
        trace_id=oidc_trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3500, 4500)),
        trace_id=saml_trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # Both finalize
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5500)),
        trace_id=oidc_trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5500, 6000)),
        trace_id=oidc_trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5500)),
        trace_id=saml_trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"SAML IdP SSO response: Successfully created SAMLResponse for entityID={sp['ref']}, user_id={user['user_id']}",
        payload={"entityID": sp["ref"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6000, 6500)),
        trace_id=saml_trace, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}, ref={sp['ref']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]}, label=label,
    ))

    return logs


def novel_token_refresh_timing() -> list[dict]:
    """Novel: Token refresh timing attack. Mass token renewal requests just before
    expiry across multiple clients, indicating stolen refresh tokens.

    Not in original 43: coordinated refresh timing pattern not modeled.
    Uses: op_token_request with refresh_token grant
    """
    label = "novel_token_refresh_timing"
    server_ip = random.choice(SERVER_IPS)
    base = _base((9, 18))
    logs = []

    # Tokens from multiple clients refreshed in a burst
    clients = random.sample(OIDC_CLIENTS, random.randint(5, 8))
    for i, client in enumerate(clients):
        trace = gen_trace_id()
        offset = i * random.randint(2000, 8000)  # Rapid succession

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_token_request", level="INFO",
            user_id=random.choice(USERS)["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=server_ip, user_agent=None,
            http_method="POST", uri="/token", http_status=200,
            duration_ms=random.randint(50, 200),
            message=f"Token request: client_id={client['ref']}, grant_type=refresh_token",
            payload={"client_id": client["ref"], "grant_type": "refresh_token"},
            label=label,
        ))

    return logs


def novel_post_registration_escalation() -> list[dict]:
    """Novel: Post-registration privilege escalation chain. New account is registered
    and immediately attempts admin-level operations.

    Not in original 43: register-then-escalate chain not modeled.
    Uses: auth_registration_attempt, auth_registration_success, auth_login_success,
          auth_user_deletion_request, auth_user_deletion_failed_admin
    """
    label = "novel_post_registration_escalation"
    ip, ua = pick_user_ip_and_ua(random.choice(USERS))
    base = _base((9, 18))
    logs = []

    # Register new account
    trace1 = gen_trace_id()
    username = f"newadmin_{random.randint(100, 999)}"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="auth", event_type="auth_registration_attempt", level="INFO",
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"User registration attempt: username={username}, email={username}@example.com, link=direct",
        payload={"username": username, "email": f"{username}@example.com", "link": "direct"},
        label=label,
    ))
    new_uid = gen_user_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 600)),
        trace_id=trace1, module="auth", event_type="auth_registration_success", level="INFO",
        user_id=new_uid,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"User registration successful: user_id={new_uid}, username={username}",
        payload={"username": username}, label=label,
    ))

    # Immediate login
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 10000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=new_uid,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={new_uid}",
        payload={"username": username}, label=label,
    ))

    # Try to delete admin accounts
    for i, admin in enumerate(random.sample(ADMIN_USERS, min(2, len(ADMIN_USERS)))):
        trace3 = gen_trace_id()
        offset = 15000 + i * random.randint(5000, 10000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace3, module="auth", event_type="auth_user_deletion_request", level="INFO",
            user_id=admin["user_id"], action_by=new_uid,
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
            duration_ms=random.randint(50, 100),
            message=f"User deletion request: user_id={admin['user_id']}, action_by={new_uid}",
            payload={}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace3, module="auth", event_type="auth_user_deletion_failed_admin", level="WARNING",
            user_id=admin["user_id"], action_by=new_uid,
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"User deletion failed: admin cannot be deleted: user_id={admin['user_id']}",
            payload={}, label=label,
        ))

    return logs


def novel_federation_idp_injection() -> list[dict]:
    """Novel: Federation IdP metadata manipulation. Attacker registers a rogue
    federation IdP and attempts SSO through it.

    Not in original 43: sp_federation_idp_registered + SSO chain not modeled.
    Uses: sp_federation_idp_registered, sp_saml_login, idp_sso_request, auth_login_by_idp_failed_unique_value
    """
    label = "novel_federation_idp_injection"
    ip, ua = pick_user_ip_and_ua(random.choice(USERS))
    base = _base((9, 18))
    logs = []

    # Register rogue federation IdP
    trace1 = gen_trace_id()
    rogue_ref_id = gen_ref_id()
    rogue_entityid = f"https://rogue-idp-{random.randint(100,999)}.evil.com/idp/shibboleth"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="sp", event_type="sp_federation_idp_registered", level="INFO",
        ref_id=rogue_ref_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/federation/register", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"SAML SP: Registered federation IdP: id={rogue_ref_id}, client_name=Rogue IdP",
        payload={"id": rogue_ref_id, "entityid": rogue_entityid, "client_name": "Rogue IdP"},
        label=label,
    ))

    # Attempt SSO through the rogue IdP
    for i in range(random.randint(3, 5)):
        trace = gen_trace_id()
        user = random.choice(USERS)
        offset = (i + 1) * random.randint(30000, 120000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
            ref_id=rogue_ref_id, ref=rogue_entityid,
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/secure/dashboard", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"SAML login request: ref_id={rogue_ref_id}, federation=external, entityid={rogue_entityid}",
            payload={"federation": "external", "entityid": rogue_entityid},
            label=label,
        ))
        # Login by IdP fails because unique_value from rogue IdP doesn't match
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 10000)),
            trace_id=trace, module="auth", event_type="auth_login_by_idp_failed_unique_value", level="ERROR",
            ref_id=rogue_ref_id, ref=rogue_entityid,
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=400,
            duration_ms=random.randint(10, 30),
            message=f"login_by_idp failed: unique_value not found: entityid={rogue_entityid}",
            payload={"entityid": rogue_entityid}, label=label,
        ))

    return logs


def novel_rp_callback_hijack() -> list[dict]:
    """Novel: OIDC RP callback interception. Attacker exploits the callback
    endpoint to intercept authorization codes by manipulating redirect flow.

    Not in original 43: rp_oidc_callback event was unused.
    Uses: rp_oidc_callback, rp_oidc_finalize_error, rp_state_missing
    """
    label = "novel_rp_callback_hijack"
    ip, ua = pick_user_ip_and_ua(random.choice(USERS))
    base = _base((9, 18))
    logs = []

    for i in range(random.randint(4, 8)):
        trace = gen_trace_id()
        client = random.choice(OIDC_CLIENTS)
        offset = i * random.randint(60000, 300000)

        # Callback with manipulated parameters
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_callback", level="DEBUG",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=200,
            duration_ms=random.randint(5, 15),
            message="OIDC callback endpoint requested",
            payload={}, label=label,
        ))

        # Results in either state mismatch or finalize error
        if random.random() < 0.5:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="rp", event_type="rp_state_missing", level="ERROR",
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/callback", http_status=400,
                duration_ms=random.randint(3, 10),
                message="Missing state parameter",
                payload={}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="rp", event_type="rp_oidc_finalize_error", level="ERROR",
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/callback", http_status=400,
                duration_ms=random.randint(3, 10),
                message="OIDC finalize error: invalid authorization code",
                payload={"error": "invalid_grant"}, label=label,
            ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Execution 2: Unused event_type coverage patterns
# ═══════════════════════════════════════════════════════════════


def novel_silent_auth_probe() -> list[dict]:
    """Silent auth probing via prompt=none to map active sessions without user interaction.
    Attacker sends authorization requests with prompt=none to check which users have active sessions.

    Novel: Exploits OIDC prompt=none semantics for session reconnaissance.
    event_types: op_login_required, op_session_created, op_session_clear_prompt
    """
    label = "novel_silent_auth_probe"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Phase 1: Establish a session (looks normal)
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}, scope=openid profile email",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code", "prompt": "none"},
        label=label,
    ))
    # Session is created
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(400, 600)),
        trace_id=trace, module="op", event_type="op_session_created", level="DEBUG",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Session created: client_id={client['ref']}",
        payload={"client_id": client["ref"], "session_id": f"sess_{gen_trace_id()[-8:]}"},
        label=label,
    ))

    # Phase 2: Probe multiple clients with prompt=none (the attack)
    n_probes = random.randint(5, 10)
    for i in range(n_probes):
        probe_trace = gen_trace_id()
        probe_client = random.choice(OIDC_CLIENTS)
        offset = random.randint(60000, 300000) * (i + 1)  # 1-5 min between probes

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=probe_trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=probe_client["ref_id"], ref=probe_client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={probe_client['ref']}, scope=openid, prompt=none",
            payload={"client_id": probe_client["ref"], "scope": "openid", "response_type": "code", "prompt": "none"},
            label=label,
        ))

        if random.random() < 0.7:  # Most probes fail (no active session for that client)
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(50, 200)),
                trace_id=probe_trace, module="op", event_type="op_login_required", level="WARNING",
                ref_id=probe_client["ref_id"], ref=probe_client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/authorize", http_status=302,
                duration_ms=random.randint(3, 10),
                message="Login required but no session found",
                payload={"prompt": "none", "client_id": probe_client["ref"]},
                label=label,
            ))
        else:
            # Session exists — attacker learns user has active session for this client
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(50, 200)),
                trace_id=probe_trace, module="op", event_type="op_session_clear_prompt", level="INFO",
                ref_id=probe_client["ref_id"], ref=probe_client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/authorize", http_status=200,
                duration_ms=random.randint(3, 10),
                message="Session cleared due to prompt=login",
                payload={"client_id": probe_client["ref"]},
                label=label,
            ))

    return logs


def novel_session_lifecycle_attack() -> list[dict]:
    """Session fixation via OIDC session lifecycle manipulation.
    Create session → force clear → recreate with attacker-controlled state.

    Novel: Exploits op_session_created → op_session_logout → op_session_clear_prompt cycle.
    event_types: op_session_created, op_session_logout, op_session_clear_prompt
    """
    label = "novel_session_lifecycle_attack"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Step 1: Normal login to create session
    trace = gen_trace_id()
    sess_id = f"sess_{gen_trace_id()[-8:]}"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_session_created", level="DEBUG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Session created: client_id={client['ref']}, session_id={sess_id}",
        payload={"session_id": sess_id}, label=label,
    ))

    # Step 2: Force session logout via session ID
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(10000, 30000)),
        trace_id=gen_trace_id(), module="op", event_type="op_session_logout", level="DEBUG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/session/logout", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Session logout: session_id={sess_id}",
        payload={"session_id": sess_id}, label=label,
    ))

    # Step 3: Force re-auth with prompt=login to get new session
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(30000, 60000)),
        trace_id=trace2, module="op", event_type="op_session_clear_prompt", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message="Session cleared due to prompt=login",
        payload={"prompt": "login"}, label=label,
    ))
    # New session created with potentially fixated state
    new_sess = f"sess_{gen_trace_id()[-8:]}"
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(60000, 90000)),
        trace_id=trace2, module="op", event_type="op_session_created", level="DEBUG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Session created: client_id={client['ref']}, session_id={new_sess}",
        payload={"session_id": new_sess}, label=label,
    ))

    # Step 4: Use new session for token
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(90000, 120000)),
        trace_id=trace2, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=random.choice(SERVER_IPS), user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"}, label=label,
    ))

    return logs


def novel_rp_registration_abuse() -> list[dict]:
    """Dynamic RP registration abuse — register many RPs to exhaust resources,
    then attempt unregistration of legitimate RPs.

    Novel: Exploits OIDC Dynamic Client Registration (RFC 7591).
    event_types: rp_registration, rp_registration_error, rp_unregistration, rp_unregistration_failed
    """
    label = "novel_rp_registration_abuse"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base(admin.get("active_hours", (9, 18)))
    logs = []

    # Phase 1: Register many RPs rapidly
    n_registrations = random.randint(8, 15)
    for i in range(n_registrations):
        trace = gen_trace_id()
        fake_name = f"rogue_client_{random.randint(1000, 9999)}"
        offset = i * random.randint(3000, 10000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_registration", level="INFO",
            user_id=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/oidc/register", http_status=200,
            duration_ms=random.randint(50, 200),
            message=f"OIDC RP registration: client_name={fake_name}",
            payload={"client_name": fake_name, "redirect_uris": [f"https://{fake_name}.evil.com/callback"]},
            label=label,
        ))

        if random.random() < 0.3:  # Some fail
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(200, 500)),
                trace_id=trace, module="rp", event_type="rp_registration_error", level="ERROR",
                user_id=admin["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/oidc/register", http_status=400,
                duration_ms=random.randint(3, 10),
                message=f"OIDC RP registration error: invalid redirect_uri",
                payload={"error": "invalid_redirect_uri"}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(200, 500)),
                trace_id=trace, module="rp", event_type="rp_registration_success", level="INFO",
                user_id=admin["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/oidc/register", http_status=201,
                duration_ms=random.randint(3, 10),
                message=f"OIDC RP registration successful: client_id={fake_name}",
                payload={"client_id": fake_name}, label=label,
            ))

    # Phase 2: Attempt to unregister legitimate RPs
    n_unreg = random.randint(2, 4)
    for i in range(n_unreg):
        trace = gen_trace_id()
        target_client = random.choice(OIDC_CLIENTS)
        offset = n_registrations * 10000 + i * random.randint(5000, 15000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_unregistration", level="INFO",
            user_id=admin["user_id"],
            ref_id=target_client["ref_id"], ref=target_client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="DELETE", uri=f"/oidc/register/{target_client['ref']}",
            http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"OIDC RP unregistration: client_id={target_client['ref']}",
            payload={"client_id": target_client["ref"]}, label=label,
        ))

        if random.random() < 0.6:  # Most fail (protection)
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 300)),
                trace_id=trace, module="rp", event_type="rp_unregistration_failed", level="WARNING",
                user_id=admin["user_id"],
                ref_id=target_client["ref_id"], ref=target_client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="DELETE", uri=f"/oidc/register/{target_client['ref']}",
                http_status=403,
                duration_ms=random.randint(3, 10),
                message=f"OIDC RP unregistration failed: protected client",
                payload={"error": "protected_client"}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 300)),
                trace_id=trace, module="rp", event_type="rp_unregistration_success", level="INFO",
                user_id=admin["user_id"],
                ref_id=target_client["ref_id"], ref=target_client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="DELETE", uri=f"/oidc/register/{target_client['ref']}",
                http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"OIDC RP unregistration successful: client_id={target_client['ref']}",
                payload={"client_id": target_client["ref"]}, label=label,
            ))

    return logs


def novel_oidc_logout_manipulation() -> list[dict]:
    """OIDC logout CSRF / manipulation: force logout other users and exploit
    the redirect to phishing sites.

    Novel: Combines logout redirect with login error exploitation.
    event_types: rp_oidc_logout_redirect, rp_oidc_login_error
    """
    label = "novel_oidc_logout_manipulation"
    logs = []
    base = _base((9, 18))

    # Attack: Force logout multiple users via CSRF, redirect to phishing
    n_victims = random.randint(3, 6)
    victims = random.sample(USERS, n_victims)

    for i, victim in enumerate(victims):
        ip, ua = pick_user_ip_and_ua(victim)
        client = pick_oidc_client_for_user(victim)
        trace = gen_trace_id()
        offset = i * random.randint(10000, 30000)

        # Forced logout via CSRF
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_logout", level="INFO",
            user_id=victim["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/logout", http_status=302,
            duration_ms=random.randint(3, 10),
            message="OIDC logout requested",
            payload={}, label=label,
        ))

        # Redirect to malicious post_logout_redirect_uri
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(100, 300)),
            trace_id=trace, module="rp", event_type="rp_oidc_logout_redirect", level="INFO",
            user_id=victim["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/logout/redirect", http_status=302,
            duration_ms=random.randint(3, 10),
            message=f"OIDC RP logout: redirecting to https://{client['ref']}/post-logout",
            payload={"redirect_uri": f"https://{client['ref']}/post-logout"}, label=label,
        ))

        # Victim tries to re-login, hits error (session invalidated)
        trace2 = gen_trace_id()
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 15000)),
            trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com",
            payload={"issuer": "op.keycloud.example.com"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(15000, 20000)),
            trace_id=trace2, module="rp", event_type="rp_oidc_login_error", level="ERROR",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=500,
            duration_ms=random.randint(3, 10),
            message="OIDC RP login error: session state mismatch",
            payload={"error": "session_state_mismatch"}, label=label,
        ))

    return logs


def novel_saml_authn_injection() -> list[dict]:
    """SAML AuthnRequest parameter manipulation — craft AuthnRequests with
    malicious parameters to manipulate IdP behavior.

    Novel: Exploits IdP's AuthnRequest parsing and response creation.
    event_types: idp_authn_request_parsed, idp_sso_redirect_auth, idp_sso_response_start,
                 idp_samlresponse_sent, sp_saml_acs_success
    """
    label = "novel_saml_authn_injection"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    sp = pick_saml_sp_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Multiple AuthnRequest injection attempts
    n_attempts = random.randint(3, 6)
    for i in range(n_attempts):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        offset = i * random.randint(30000, 120000)

        # SP initiates login
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/secure/dashboard", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"SAML login request: ref_id={target_sp['ref_id']}",
            payload={"entityid": IDP_ENTITYID}, label=label,
        ))

        # IdP receives SSO request
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(30, 80),
            message="SAML SSO request received",
            payload={}, label=label,
        ))

        # IdP redirects to auth (new event_type)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(500, 1000)),
            trace_id=trace, module="idp", event_type="idp_sso_redirect_auth", level="DEBUG",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=302,
            duration_ms=random.randint(5, 15),
            message=f"SAML IdP SSO: Redirecting to authenticate: entityID={target_sp['ref']}",
            payload={"entityID": target_sp["ref"]}, label=label,
        ))

        # IdP parses AuthnRequest (manipulated parameters)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 8000)),
            trace_id=trace, module="idp", event_type="idp_authn_request_parsed", level="DEBUG",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(10, 30),
            message=f"SAML IdP SSO response: Parsed authn request: entityID={target_sp['ref']}, ForceAuthn=true, IsPassive=false",
            payload={"entityID": target_sp["ref"], "ForceAuthn": True, "NameIDPolicy": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
            label=label,
        ))

        # SSO response processing starts
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(8000, 9000)),
            trace_id=trace, module="idp", event_type="idp_sso_response_start", level="DEBUG",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(5, 15),
            message="SAML IdP SSO response processing started",
            payload={}, label=label,
        ))

        # Response created and sent
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(9000, 10000)),
            trace_id=trace, module="idp", event_type="idp_samlresponse_sent", level="DEBUG",
            user_id=user["user_id"],
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(10, 30),
            message="SAML IdP SSO response: SAMLResponse sent",
            payload={"entityID": target_sp["ref"]}, label=label,
        ))

        # SP ACS success (with injected attributes)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(10000, 11000)),
            trace_id=trace, module="sp", event_type="sp_saml_acs_success", level="DEBUG",
            user_id=user["user_id"],
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=200,
            duration_ms=random.randint(20, 50),
            message="SAML SP ACS: Authn response parsed successfully",
            payload={"entityID": target_sp["ref"]}, label=label,
        ))

    return logs


def novel_saml_slo_disruption() -> list[dict]:
    """SAML SLO bombing — send malformed/forged SLO requests to disrupt
    SP and IdP logout processing across multiple SPs.

    Novel: Exploits SLO error handling paths.
    event_types: sp_saml_sls, idp_slo_decode_error, idp_slo_entityid_not_found,
                 idp_slo_response_error, sp_slo_endpoint_not_found, sp_slo_request_error,
                 idp_slo_invalid_request
    """
    label = "novel_saml_slo_disruption"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base(user.get("active_hours", (9, 18)))
    logs = []

    n_attacks = random.randint(5, 10)
    # Ensure all error types appear at least once
    required_types = ["decode_error", "entityid_not_found", "invalid_request", "response_error", "sp_slo_fail"]
    attack_types = required_types + [random.choice(required_types) for _ in range(max(0, n_attacks - len(required_types)))]
    random.shuffle(attack_types)

    for i in range(n_attacks):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        offset = i * random.randint(5000, 20000)
        attack_type = attack_types[i] if i < len(attack_types) else random.choice(required_types)

        # SP SLS endpoint called
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_sls", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/Shibboleth.sso/SLO/Redirect", http_status=200,
            duration_ms=random.randint(10, 30),
            message="SAML SP SLS processing started",
            payload={}, label=label,
        ))

        if attack_type == "decode_error":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="idp", event_type="idp_slo_decode_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=400,
                duration_ms=random.randint(3, 10),
                message="SAML IdP SLO: Failed to decode SAMLRequest",
                payload={"error": "decode_error"}, label=label,
            ))
        elif attack_type == "entityid_not_found":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="idp", event_type="idp_slo_entityid_not_found", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=400,
                duration_ms=random.randint(3, 10),
                message=f"SAML IdP SLO: Not found entityID: https://fake-sp-{random.randint(1,99)}.evil.com",
                payload={"entityID": f"https://fake-sp-{random.randint(1,99)}.evil.com"}, label=label,
            ))
        elif attack_type == "invalid_request":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="idp", event_type="idp_slo_invalid_request", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=400,
                duration_ms=random.randint(3, 10),
                message="SAML IdP SLO: SAMLRequest is not valid",
                payload={"error": "invalid_samlrequest"}, label=label,
            ))
        elif attack_type == "response_error":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="idp", event_type="idp_slo_response_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=500,
                duration_ms=random.randint(3, 10),
                message="SAML IdP SLO: Error creating logout response",
                payload={"error": "response_creation_error"}, label=label,
            ))
        else:  # sp_slo_fail — emit both SP SLO error types
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 300)),
                trace_id=trace, module="sp", event_type="sp_slo_endpoint_not_found", level="WARNING",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/Shibboleth.sso/SLO/Redirect", http_status=404,
                duration_ms=random.randint(3, 10),
                message="SAML SP SLS: IdP의 SingleLogoutService endpoint를 찾을 수 없습니다.",
                payload={}, label=label,
            ))
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 500)),
                trace_id=trace, module="sp", event_type="sp_slo_request_error", level="WARNING",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/Shibboleth.sso/SLO/Redirect", http_status=500,
                duration_ms=random.randint(3, 10),
                message="IdP로 로그아웃 요청 생성 오류: signature_error",
                payload={"error": "signature_error"}, label=label,
            ))

    return logs


def novel_saml_request_fuzzing() -> list[dict]:
    """SAMLRequest fuzzing — send malformed SAMLRequests to SP to trigger
    decode errors and discover implementation details.

    Novel: Exploits SP-side SAMLRequest parsing.
    event_types: sp_samlrequest_decode_error, sp_state_error
    """
    label = "novel_saml_request_fuzzing"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base(user.get("active_hours", (9, 18)))
    logs = []

    n_fuzz = random.randint(5, 12)
    for i in range(n_fuzz):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        offset = i * random.randint(10000, 60000)

        # SP receives malformed request
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/secure/dashboard", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"SAML login request: ref_id={target_sp['ref_id']}",
            payload={"entityid": IDP_ENTITYID}, label=label,
        ))

        error_type = random.choice(["decode", "state"])
        if error_type == "decode":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(200, 500)),
                trace_id=trace, module="sp", event_type="sp_samlrequest_decode_error", level="WARNING",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=400,
                duration_ms=random.randint(3, 10),
                message="SAMLRequest 디코딩 오류: invalid base64 encoding",
                payload={"error": "decode_error"}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(200, 500)),
                trace_id=trace, module="sp", event_type="sp_state_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=400,
                duration_ms=random.randint(3, 10),
                message="SAML SP ACS: Not found SAML session, state error",
                payload={"error": "state_mismatch"}, label=label,
            ))

    return logs


def novel_rogue_idp_single() -> list[dict]:
    """Rogue single IdP registration — register a malicious IdP as the single
    IdP for an SP, redirecting all auth traffic to attacker-controlled IdP.

    Novel: Exploits sp_single_idp_registered to hijack auth flow.
    event_types: sp_single_idp_registered
    """
    label = "novel_rogue_idp_single"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base(admin.get("active_hours", (9, 18)))
    logs = []

    # Phase 1: Federation fetch to discover existing IdPs
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_federation_fetch", level="INFO",
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/federation/metadata", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"Federation fetch: federation={random.choice(FEDERATIONS)}",
        payload={"federation": random.choice(FEDERATIONS)}, label=label,
    ))

    # Phase 2: Register rogue IdP as single IdP
    n_registrations = random.randint(2, 4)
    for i in range(n_registrations):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        rogue_entity = f"https://evil-idp-{random.randint(1, 99)}.attacker.com/idp/shibboleth"
        offset = (i + 1) * random.randint(30000, 120000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_single_idp_registered", level="INFO",
            user_id=admin["user_id"],
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/admin/saml/idp/register", http_status=200,
            duration_ms=random.randint(30, 100),
            message=f"SAML SP: Registered single IdP: {rogue_entity}",
            payload={"entityID": rogue_entity, "target_sp": target_sp["ref"]}, label=label,
        ))

        # Attempt SSO via rogue IdP
        trace2 = gen_trace_id()
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 15000)),
            trace_id=trace2, module="sp", event_type="sp_saml_login", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/secure/dashboard", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"SAML login request: ref_id={target_sp['ref_id']}, entityid={rogue_entity}",
            payload={"entityid": rogue_entity}, label=label,
        ))

    return logs


def novel_external_idp_abuse() -> list[dict]:
    """External IdP login abuse — exploit login_by_idp flow to authenticate
    with stolen/inactive external IdP credentials.

    Novel: Exploits RP/SP login_by_idp path.
    event_types: rp_login_by_idp, auth_login_by_idp_success, auth_login_by_idp_failed_inactive
    """
    label = "novel_external_idp_abuse"
    base = _base((9, 18))
    logs = []

    n_attempts = random.randint(5, 10)
    for i in range(n_attempts):
        user = _pick_user()
        ip, ua = pick_user_ip_and_ua(user)
        client = pick_oidc_client_for_user(user)
        trace = gen_trace_id()
        offset = i * random.randint(60000, 300000)

        # RP login via external IdP
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=external-idp.example.com",
            payload={"issuer": "external-idp.example.com"}, label=label,
        ))

        # RP processes login_by_idp callback
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(3000, 8000)),
            trace_id=trace, module="rp", event_type="rp_login_by_idp", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/callback", http_status=200,
            duration_ms=random.randint(20, 50),
            message=f"Processing login_by_idp: ref={client['ref']}, issuer=external-idp.example.com",
            payload={"issuer": "external-idp.example.com"}, label=label,
        ))

        if random.random() < 0.4:  # Some succeed
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(8000, 10000)),
                trace_id=trace, module="auth", event_type="auth_login_by_idp_success", level="INFO",
                user_id=user["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login_by_idp", http_status=200,
                duration_ms=random.randint(100, 300),
                message=f"login_by_idp successful (external-idp.example.com): user_id={user['user_id']}",
                payload={"issuer": "external-idp.example.com"}, label=label,
            ))
        else:  # Most fail — inactive users
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(8000, 10000)),
                trace_id=trace, module="auth", event_type="auth_login_by_idp_failed_inactive", level="WARNING",
                user_id=user["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login_by_idp", http_status=200,
                duration_ms=random.randint(100, 300),
                message=f"login_by_idp failed: user not active: user_id={user['user_id']}",
                payload={"issuer": "external-idp.example.com"}, label=label,
            ))

    return logs


def novel_request_probing() -> list[dict]:
    """Request module probing — manipulate request IDs and updates to
    discover and tamper with pending approval requests.

    Novel: Exploits request module for unauthorized request manipulation.
    event_types: request_update, request_not_found
    """
    label = "novel_request_probing"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base(user.get("active_hours", (9, 18)))
    logs = []

    # Phase 1: Probe for valid request IDs
    n_probes = random.randint(8, 15)
    # Ensure at least first 2 probes are: one miss, one hit (for request_update coverage)
    for i in range(n_probes):
        trace = gen_trace_id()
        fake_request_id = f"req_{random.randint(100000, 999999)}"
        offset = i * random.randint(3000, 10000)

        if i == 0 or (i > 1 and random.random() < 0.7):  # Most probes miss, but i==1 hits
            logs.append(make_log(
                timestamp=random_timestamp(base, offset),
                trace_id=trace, module="request", event_type="request_not_found", level="ERROR",
                user_id=user["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri=f"/modules/request/api/{fake_request_id}",
                http_status=404,
                duration_ms=random.randint(3, 10),
                message=f"request_id {fake_request_id} not found",
                payload={"request_id": fake_request_id}, label=label,
            ))
        else:  # Found a valid request — attempt update
            logs.append(make_log(
                timestamp=random_timestamp(base, offset),
                trace_id=trace, module="request", event_type="request_update", level="LOG",
                user_id=user["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri=f"/modules/request/api/{fake_request_id}",
                http_status=200,
                duration_ms=random.randint(10, 30),
                message=f"purpose update: request_id={fake_request_id}, status=approved",
                payload={"request_id": fake_request_id, "action": "role_change", "status": "approved"},
                label=label,
            ))

    return logs


def novel_ldap_mapping_abuse() -> list[dict]:
    """LDAP attribute mapping manipulation — modify attribute mappings to
    inject attacker-controlled attributes during LDAP sync.

    Novel: Exploits LDAP attribute mapping update to inject attributes.
    event_types: ldap_attribute_mapping_update
    """
    label = "novel_ldap_mapping_abuse"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base(admin.get("active_hours", (9, 18)))
    logs = []

    # Modify attribute mappings
    n_changes = random.randint(3, 6)
    for i in range(n_changes):
        trace = gen_trace_id()
        offset = i * random.randint(5000, 20000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="ldap", event_type="ldap_attribute_mapping_update", level="LOG",
            user_id=admin["user_id"],
            action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/ldap/api/attribute-mapping",
            http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"Saved {random.randint(3, 12)} attribute mappings",
            payload={"action": "update", "mappings_count": random.randint(3, 12)},
            label=label,
        ))

    # Follow up with LDAP sync to apply malicious mappings
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, n_changes * 20000 + random.randint(5000, 15000)),
        trace_id=trace, module="ldap", event_type="ldap_sync", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/ldap/api/sync",
        http_status=200,
        duration_ms=random.randint(500, 3000),
        message="LDAP sync completed",
        payload={"action": "sync", "synced_users": random.randint(50, 500)},
        label=label,
    ))

    return logs


def novel_user_status_probing() -> list[dict]:
    """User status probing — systematically test login with various usernames
    to map blocked, pending, and valid accounts based on error messages.

    Novel: Exploits distinct error messages to enumerate account states.
    event_types: auth_login_failed_blocked, auth_login_failed_pending,
                 auth_registration_failed_field, auth_access_log_failed_clear
    """
    label = "novel_user_status_probing"
    base = _base((9, 18))
    logs = []

    # Probe multiple accounts
    n_probes = random.randint(8, 15)
    targets = random.sample(USERS, min(n_probes, len(USERS)))

    for i, target in enumerate(targets):
        ip = random.choice(NORMAL_IPS)
        ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
        trace = gen_trace_id()
        offset = i * random.randint(60000, 300000)  # 1-5 min gaps (evasive)

        # Login attempt
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={target['username']}",
            payload={"username": target["username"]}, label=label,
        ))

        # Different failure types reveal account status — ensure all types appear
        required_statuses = ["blocked", "pending", "failed_clear"]
        status = required_statuses[i % len(required_statuses)] if i < len(required_statuses) else random.choice(required_statuses)
        if status == "blocked":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 600)),
                trace_id=trace, module="auth", event_type="auth_login_failed_blocked", level="WARNING",
                user_id=target["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login failed: user blocked: user_id={target['user_id']}",
                payload={"username": target["username"]}, label=label,
            ))
        elif status == "pending":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 600)),
                trace_id=trace, module="auth", event_type="auth_login_failed_pending", level="WARNING",
                user_id=target["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login failed: user pending: user_id={target['user_id']}",
                payload={"username": target["username"]}, label=label,
            ))
        else:
            # Failed clear — attacker triggers clear of failed attempts
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 600)),
                trace_id=trace, module="auth", event_type="auth_access_log_failed_clear", level="LOG",
                user_id=target["user_id"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(30, 60),
                message=f"User {target['user_id']} failed attempts cleared",
                payload={"action": "failed_clear"}, label=label,
            ))

    # Also attempt registration with missing fields to probe registration requirements
    for i in range(random.randint(2, 4)):
        trace = gen_trace_id()
        offset = n_probes * 300000 + i * random.randint(60000, 180000)
        ip = random.choice(NORMAL_IPS)
        ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"User registration attempt: username=probe_{random.randint(1000,9999)}",
            payload={"username": f"probe_{random.randint(1000,9999)}"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="auth", event_type="auth_registration_failed_field", level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(3, 10),
            message="Registration failed: missing required field: email",
            payload={"missing_field": "email"}, label=label,
        ))

    return logs


def novel_idp_session_state_attack() -> list[dict]:
    """IdP session state manipulation — trigger session key and state errors
    at IdP to disrupt SAML SSO processing.

    Novel: Exploits IdP session handling weaknesses.
    event_types: idp_session_key_error, idp_state_error, idp_samlresponse_error
    """
    label = "novel_idp_session_state_attack"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base(user.get("active_hours", (9, 18)))
    logs = []

    n_attempts = random.randint(4, 8)
    for i in range(n_attempts):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        offset = i * random.randint(30000, 120000)

        # Normal SSO request
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
            duration_ms=random.randint(30, 80),
            message="SAML SSO request received",
            payload={}, label=label,
        ))

        error_type = random.choice(["session_key", "state", "response"])
        if error_type == "session_key":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(1000, 3000)),
                trace_id=trace, module="idp", event_type="idp_session_key_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=500,
                duration_ms=random.randint(3, 10),
                message="SAML IdP SSO response: Not found SAML session, session_key error",
                payload={"error": "session_key_missing"}, label=label,
            ))
        elif error_type == "state":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(1000, 3000)),
                trace_id=trace, module="idp", event_type="idp_state_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=500,
                duration_ms=random.randint(3, 10),
                message="SAML IdP SSO response: Not found SAML session, state error",
                payload={"error": "state_mismatch"}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(1000, 3000)),
                trace_id=trace, module="idp", event_type="idp_samlresponse_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=400,
                duration_ms=random.randint(3, 10),
                message=f"SAML IdP SSO response: Error creating response: invalid session state for entityID={target_sp['ref']}",
                payload={"error": "response_creation_error", "entityID": target_sp["ref"]}, label=label,
            ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Execution 3: Multi-stage / composite attacks
# ═══════════════════════════════════════════════════════════════


def novel_recon_to_lateral_movement() -> list[dict]:
    """Multi-stage attack: reconnaissance → credential theft → lateral movement.
    Stage 1: Probe endpoints for info disclosure.
    Stage 2: Use discovered info for credential stuffing.
    Stage 3: Access multiple services with stolen creds.

    Novel: Chains op_route_not_found + op_endpoint_error with successful lateral access.
    event_types: op_route_not_found, op_endpoint_error
    """
    label = "novel_recon_to_lateral_movement"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Stage 1: Endpoint discovery / fuzzing
    fuzz_paths = [
        "/admin", "/.well-known/openid-configuration", "/debug", "/actuator/health",
        "/api/v1/users", "/internal/metrics", "/.env", "/backup",
    ]
    for i, path in enumerate(random.sample(fuzz_paths, min(5, len(fuzz_paths)))):
        trace = gen_trace_id()
        offset = i * random.randint(3000, 10000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_route_not_found", level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri=path, http_status=404,
            duration_ms=random.randint(3, 10),
            message=f"Route not found: {path}",
            payload={"path": path}, label=label,
        ))

    # Also trigger endpoint errors
    error_endpoints = ["/token", "/authorize", "/userinfo", "/introspect"]
    for i, ep in enumerate(random.sample(error_endpoints, 2)):
        trace = gen_trace_id()
        offset = 50000 + i * random.randint(5000, 15000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_endpoint_error", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri=ep, http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"[{ep}] error: invalid request parameters",
            payload={"endpoint": ep, "error": "invalid_request"}, label=label,
        ))

    # Stage 2: Credential stuffing (from recon-gathered usernames)
    trace = gen_trace_id()
    client = pick_oidc_client_for_user(user)
    logs.append(make_log(
        timestamp=random_timestamp(base, 100000),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 105000),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # Stage 3: Lateral movement — access multiple services
    for i in range(random.randint(3, 5)):
        trace = gen_trace_id()
        svc = random.choice(OIDC_CLIENTS)
        offset = 200000 + i * random.randint(30000, 120000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=svc["ref_id"], ref=svc["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com",
            payload={"issuer": "op.keycloud.example.com"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 8000)),
            trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
            user_id=user["user_id"],
            ref_id=svc["ref_id"], ref=svc["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=302,
            duration_ms=random.randint(10, 30),
            message="OIDC finalize successful: issuer=op.keycloud.example.com",
            payload={"issuer": "op.keycloud.example.com"}, label=label,
        ))

    return logs


def novel_registration_to_admin_takeover() -> list[dict]:
    """Multi-stage: Register new account → request role upgrade → LDAP sync
    to amplify privileges → access admin services.

    Novel: Chains auth registration → request module → ldap sync → admin actions.
    event_types: (uses many already-covered types in a multi-stage chain)
    """
    label = "novel_registration_to_admin_takeover"
    ip = random.choice(NORMAL_IPS)
    ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
    base = _base((9, 18))
    logs = []
    trace = gen_trace_id()
    new_username = f"newadmin_{random.randint(1000, 9999)}"
    new_user_id = gen_user_id()

    # Stage 1: Register
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"User registration attempt: username={new_username}",
        payload={"username": new_username, "email": f"{new_username}@example.com"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 600)),
        trace_id=trace, module="auth", event_type="auth_registration_success", level="INFO",
        user_id=new_user_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"User registration successful: user_id={new_user_id}",
        payload={"username": new_username}, label=label,
    ))

    # Stage 2: Submit role change request
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 10000)),
        trace_id=trace2, module="request", event_type="request_create", level="LOG",
        user_id=new_user_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/request/api/create", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"create: type=role_change, user_id={new_user_id}",
        payload={"action": "role_change", "requested_role": "admin"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(10000, 15000)),
        trace_id=trace2, module="request", event_type="request_response", level="LOG",
        user_id=new_user_id,
        action_by=random.choice(ADMIN_USERS)["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/request/api/response", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"response: type=role_change, status=approved",
        payload={"action": "role_change", "status": "approved"}, label=label,
    ))

    # Stage 3: Admin operations with new account
    trace3 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(30000, 60000)),
        trace_id=trace3, module="ldap", event_type="ldap_sync", level="LOG",
        user_id=new_user_id,
        action_by=new_user_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/ldap/api/sync", http_status=200,
        duration_ms=random.randint(500, 3000),
        message="LDAP sync completed",
        payload={"action": "sync"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(60000, 90000)),
        trace_id=trace3, module="ldap", event_type="ldap_link_attributes_update", level="LOG",
        user_id=new_user_id,
        action_by=new_user_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/ldap/api/link", http_status=200,
        duration_ms=random.randint(20, 60),
        message="LDAP link/attributes update",
        payload={"action": "link/attributes/update"}, label=label,
    ))

    return logs


def novel_saml_oidc_cross_protocol_chain() -> list[dict]:
    """Multi-stage cross-protocol: SAML login → use session for OIDC access
    → token abuse → cross-service data access.

    Novel: Exploits session sharing between SAML and OIDC protocols.
    """
    label = "novel_saml_oidc_cross_protocol_chain"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    sp = pick_saml_sp_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    # Phase 1: SAML login (establish session)
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"entityid": IDP_ENTITYID}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6000, 7000)),
        trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"Successfully created SAMLResponse for entityID={sp['ref']}",
        payload={"entityID": sp["ref"]}, label=label,
    ))

    # Phase 2: Immediately use session for OIDC (cross-protocol)
    for i in range(random.randint(2, 4)):
        trace2 = gen_trace_id()
        client = random.choice(OIDC_CLIENTS)
        offset = 15000 + i * random.randint(10000, 30000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com",
            payload={"issuer": "op.keycloud.example.com"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace2, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}, prompt=none",
            payload={"client_id": client["ref"], "prompt": "none"}, label=label,
        ))
        # Token obtained without re-authentication (session reuse)
        server_ip = random.choice(SERVER_IPS)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 8000)),
            trace_id=trace2, module="op", event_type="op_token_request", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=server_ip, user_agent=None,
            http_method="POST", uri="/token", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
            payload={"client_id": client["ref"], "grant_type": "authorization_code"}, label=label,
        ))

    return logs


def novel_slo_cascade_then_phishing() -> list[dict]:
    """Multi-stage: Mass SLO cascade to log out users → redirect to phishing
    login pages via manipulated end_session redirect.

    Novel: Chains SLO cascade → end_session_error → phishing redirect.
    event_types: op_end_session_error
    """
    label = "novel_slo_cascade_then_phishing"
    base = _base((9, 18))
    logs = []

    # Phase 1: SLO cascade — log out multiple users
    attacker = _pick_user()
    attacker_ip, attacker_ua = pick_user_ip_and_ua(attacker)

    victims = random.sample(USERS, random.randint(3, 6))
    for i, victim in enumerate(victims):
        trace = gen_trace_id()
        sp = pick_saml_sp_for_user(victim)
        ip, ua = pick_user_ip_and_ua(victim)
        offset = i * random.randint(2000, 5000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="idp", event_type="idp_slo_all", level="INFO",
            user_id=victim["user_id"],
            client_ip=attacker_ip, user_agent=attacker_ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
            duration_ms=random.randint(10, 30),
            message=f"SAML IdP SLO all: user_id={victim['user_id']}",
            payload={"user_id": victim["user_id"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="idp", event_type="idp_slo_all_sent", level="INFO",
            user_id=victim["user_id"],
            client_ip=attacker_ip, user_agent=attacker_ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
            duration_ms=random.randint(10, 30),
            message=f"SAML IdP SLO all: Sending logout to {random.randint(2, 5)} SPs",
            payload={"sp_count": random.randint(2, 5)}, label=label,
        ))

    # Phase 2: Manipulate end_session to cause errors
    for i, victim in enumerate(victims[:3]):
        trace = gen_trace_id()
        client = pick_oidc_client_for_user(victim)
        ip, ua = pick_user_ip_and_ua(victim)
        offset = len(victims) * 5000 + i * random.randint(5000, 15000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_end_session", level="INFO",
            user_id=victim["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/end_session", http_status=302,
            duration_ms=random.randint(5, 20),
            message=f"End session requested: redirect_uri=https://evil-login.attacker.com/login",
            payload={"redirect_uri": "https://evil-login.attacker.com/login"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(100, 300)),
            trace_id=trace, module="op", event_type="op_end_session_error", level="ERROR",
            user_id=victim["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/end_session", http_status=400,
            duration_ms=random.randint(3, 10),
            message="End session error: invalid post_logout_redirect_uri",
            payload={"error": "invalid_redirect_uri"}, label=label,
        ))

    return logs


def novel_oidc_client_enumeration() -> list[dict]:
    """Evasive client_id enumeration — slowly probe client_ids using
    distributed IPs with proper UA binding. Uses op_unknown_client
    but at evasive velocity.

    Evades: Fast client_id scanning detection.
    Strategy: T+D+V
    event_types: op_unknown_client (used more evasively)
    """
    label = "evasive_client_enumeration"
    base = _base((9, 18))
    logs = []

    # Slow distributed probing
    n_probes = random.randint(6, 12)
    donors = random.sample(USERS, n_probes)
    for i, donor in enumerate(donors):
        trace = gen_trace_id()
        ip, ua = pick_user_ip_and_ua(donor)
        fake_client = f"client_{random.choice(['admin','internal','dev','test','staging'])}_{random.randint(1, 99)}"
        offset = i * random.randint(300000, 900000)  # 5-15 min between probes

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={fake_client}",
            payload={"client_id": fake_client, "response_type": "code"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(50, 200)),
            trace_id=trace, module="op", event_type="op_authorize_error", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"Authorization error: unknown client_id={fake_client}",
            payload={"error": "invalid_client", "client_id": fake_client}, label=label,
        ))

    return logs


def novel_sp_session_manipulation() -> list[dict]:
    """SP-side session manipulation — trigger session key errors and state
    errors at SP to disrupt SAML ACS processing.

    Novel: Exploits SP session handling.
    event_types: sp_session_key_error, sp_saml_acs_error
    """
    label = "novel_sp_session_manipulation"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = _base(user.get("active_hours", (9, 18)))
    logs = []

    n_attempts = random.randint(4, 8)
    for i in range(n_attempts):
        trace = gen_trace_id()
        target_sp = random.choice(SAML_SPS)
        offset = i * random.randint(20000, 60000)

        # SP ACS called with manipulated data
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="sp", event_type="sp_saml_acs", level="DEBUG",
            ref_id=target_sp["ref_id"], ref=target_sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=200,
            duration_ms=random.randint(10, 30),
            message="SAML SP ACS processing started",
            payload={}, label=label,
        ))

        error_type = random.choice(["session_key", "acs_error"])
        if error_type == "session_key":
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="sp", event_type="sp_session_key_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=500,
                duration_ms=random.randint(3, 10),
                message="SAML SP ACS: Not found SAML session, session_key error",
                payload={"error": "session_key_missing"}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(100, 500)),
                trace_id=trace, module="sp", event_type="sp_saml_acs_error", level="ERROR",
                ref_id=target_sp["ref_id"], ref=target_sp["ref"],
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=500,
                duration_ms=random.randint(3, 10),
                message="SAML SP ACS: Failed to parse authn response: invalid signature",
                payload={"error": "invalid_signature"}, label=label,
            ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Execution 5: Edge cases and refinement
# ═══════════════════════════════════════════════════════════════


def evasive_scope_escalation() -> list[dict]:
    """Evasive OIDC scope/response_type parameter manipulation.
    Gradually escalate scope in successive authorization requests.

    Evades: parameter anomaly detection via gradual escalation.
    Strategy: V+C+F
    event_types: op_authorize_error (scope manipulation)
    """
    label = "evasive_scope_escalation"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    scopes = [
        "openid",
        "openid profile",
        "openid profile email",
        "openid profile email phone",
        "openid profile email phone address offline_access",
    ]

    for i, scope in enumerate(scopes):
        trace = gen_trace_id()
        offset = i * random.randint(600000, 1800000)  # 10-30 min between escalations

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message=f"OIDC login request: scope={scope}",
            payload={"scope": scope}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"Authorization request: client_id={client['ref']}, scope={scope}",
            payload={"client_id": client["ref"], "scope": scope, "response_type": "code"}, label=label,
        ))

        # Last 2 overly broad scopes get rejected
        if i >= 3:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(400, 600)),
                trace_id=trace, module="op", event_type="op_authorize_error", level="ERROR",
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=ip, user_agent=ua,
                http_method="GET", uri="/authorize", http_status=400,
                duration_ms=random.randint(3, 10),
                message=f"Authorization error: invalid_scope for client_id={client['ref']}",
                payload={"error": "invalid_scope", "requested_scope": scope}, label=label,
            ))
        else:
            # Successful — get token
            server_ip = random.choice(SERVER_IPS)
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(5000, 8000)),
                trace_id=trace, module="op", event_type="op_token_request", level="INFO",
                user_id=user["user_id"],
                ref_id=client["ref_id"], ref=client["ref"],
                client_ip=server_ip, user_agent=None,
                http_method="POST", uri="/token", http_status=200,
                duration_ms=random.randint(100, 300),
                message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
                payload={"client_id": client["ref"], "grant_type": "authorization_code"}, label=label,
            ))

    return logs


def evasive_oidc_callback_manipulation() -> list[dict]:
    """Evasive OIDC callback parameter manipulation — strip/modify required
    keys in callback responses to probe RP error handling.

    Evades: Direct error injection detection via gradual parameter removal.
    Strategy: V+C
    event_types: rp_oidc_callback, rp_required_key_missing
    """
    label = "evasive_oidc_callback_manipulation"
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    client = pick_oidc_client_for_user(user)
    hours = user.get("active_hours", (9, 18))
    base = _base(hours)
    logs = []

    missing_keys = ["code", "state", "id_token", "access_token", "token_type"]
    for i, key in enumerate(random.sample(missing_keys, min(4, len(missing_keys)))):
        trace = gen_trace_id()
        offset = i * random.randint(120000, 600000)  # 2-10 min gaps

        # Normal-looking login
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message="OIDC login request: issuer=op.keycloud.example.com",
            payload={"issuer": "op.keycloud.example.com"}, label=label,
        ))
        # Callback with missing key
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 10000)),
            trace_id=trace, module="rp", event_type="rp_oidc_callback", level="DEBUG",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=200,
            duration_ms=random.randint(5, 15),
            message="OIDC callback endpoint requested",
            payload={}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(10000, 12000)),
            trace_id=trace, module="rp", event_type="rp_required_key_missing", level="ERROR",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"Missing required key in response: {key}",
            payload={"missing_key": key}, label=label,
        ))

    return logs


def evasive_issuer_injection() -> list[dict]:
    """Evasive issuer scanning — slowly inject unknown issuers to map
    trusted issuer list and discover misconfigured RPs.

    Strategy: T+D+V
    event_types: rp_unknown_issuer
    """
    label = "evasive_issuer_injection"
    base = _base((9, 18))
    logs = []

    fake_issuers = [
        "https://accounts.google.com", "https://login.microsoftonline.com",
        "https://evil-op.attacker.com", "https://op.internal.example.com",
        "https://staging-op.keycloud.example.com", "https://dev-op.keycloud.example.com",
    ]

    donors = random.sample(USERS, len(fake_issuers))
    for i, (donor, issuer) in enumerate(zip(donors, fake_issuers)):
        trace = gen_trace_id()
        ip, ua = pick_user_ip_and_ua(donor)
        client = pick_oidc_client_for_user(donor)
        offset = i * random.randint(600000, 1800000)  # 10-30 min gaps

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message=f"OIDC login request: issuer={issuer}",
            payload={"issuer": issuer}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 500)),
            trace_id=trace, module="rp", event_type="rp_unknown_issuer", level="ERROR",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"Unknown issuer: {issuer}",
            payload={"issuer": issuer}, label=label,
        ))

    return logs


def novel_admin_oidc_op_manipulation() -> list[dict]:
    """Admin OIDC OP manipulation — create rogue OPs and delete legitimate ones.

    Novel: Exploits admin OIDC OP management for infrastructure sabotage.
    event_types: admin_oidc_op_create, admin_oidc_op_delete, admin_saml_idp_create
    """
    label = "novel_admin_oidc_op_manipulation"
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = _base(admin.get("active_hours", (9, 18)))
    logs = []

    # Create rogue OIDC OPs
    for i in range(random.randint(2, 4)):
        trace = gen_trace_id()
        rogue_name = f"rogue_op_{random.randint(100, 999)}"
        offset = i * random.randint(10000, 30000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="ldap", event_type="admin_oidc_op_create", level="LOG",
            user_id=admin["user_id"],
            action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/admin/oidc/op/create", http_status=200,
            duration_ms=random.randint(50, 200),
            message=f"OIDC OP created: {rogue_name}",
            payload={"action": "create", "op_name": rogue_name, "issuer": f"https://{rogue_name}.evil.com"},
            label=label,
        ))

    # Delete legitimate OPs
    for i in range(random.randint(1, 2)):
        trace = gen_trace_id()
        target = random.choice(OIDC_CLIENTS)
        offset = 100000 + i * random.randint(15000, 30000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="ldap", event_type="admin_oidc_op_delete", level="LOG",
            user_id=admin["user_id"],
            action_by=admin["user_id"],
            ref_id=target["ref_id"], ref=target["ref"],
            client_ip=ip, user_agent=ua,
            http_method="DELETE", uri=f"/admin/oidc/op/{target['ref']}", http_status=200,
            duration_ms=random.randint(20, 60),
            message=f"OIDC OP deleted: {target['ref']}",
            payload={"action": "delete", "client_id": target["ref"]}, label=label,
        ))

    # Create rogue SAML IdP
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 150000),
        trace_id=trace, module="ldap", event_type="admin_saml_idp_create", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/admin/saml/idp/create", http_status=200,
        duration_ms=random.randint(50, 200),
        message="SAML IdP created: evil-idp.attacker.com",
        payload={"action": "create", "entityID": "https://evil-idp.attacker.com/idp/shibboleth"},
        label=label,
    ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Generator list
# ═══════════════════════════════════════════════════════════════

EVASIVE_FLOW_GENERATORS = [
    # Evasive patterns (21) — Execution 1
    evasive_brute_force,
    evasive_credential_stuffing,
    evasive_password_spraying,
    evasive_session_hijack,
    evasive_account_takeover,
    evasive_dormant_account,
    evasive_abnormal_sp_access,
    evasive_ip_hopping,
    evasive_concurrent_sessions,
    evasive_password_change_abuse,
    evasive_account_enumeration,
    evasive_impossible_travel,
    evasive_registration_abuse,
    evasive_token_abuse,
    evasive_forced_logout,
    evasive_privilege_escalation,
    evasive_mass_account_creation,
    evasive_federation_harvest,
    evasive_login_flood,
    evasive_user_agent_anomaly,
    evasive_bulk_config_change,
    # Novel patterns (12) — Execution 1
    novel_device_flow_abuse,
    novel_oidc_token_introspection_leak,
    novel_saml_assertion_replay,
    novel_agreement_bypass,
    novel_ldap_sync_exploitation,
    novel_request_approval_manipulation,
    novel_logout_cascade_dos,
    novel_cross_protocol_attack,
    novel_token_refresh_timing,
    novel_post_registration_escalation,
    novel_federation_idp_injection,
    novel_rp_callback_hijack,
    # Execution 2: Unused event_type coverage (12)
    novel_silent_auth_probe,
    novel_session_lifecycle_attack,
    novel_rp_registration_abuse,
    novel_oidc_logout_manipulation,
    novel_saml_authn_injection,
    novel_saml_slo_disruption,
    novel_saml_request_fuzzing,
    novel_rogue_idp_single,
    novel_external_idp_abuse,
    novel_request_probing,
    novel_ldap_mapping_abuse,
    novel_user_status_probing,
    # Execution 2+3: Session/state attacks (2)
    novel_idp_session_state_attack,
    novel_sp_session_manipulation,
    # Execution 3: Multi-stage composite attacks (4)
    novel_recon_to_lateral_movement,
    novel_registration_to_admin_takeover,
    novel_saml_oidc_cross_protocol_chain,
    novel_slo_cascade_then_phishing,
    # Execution 5: Edge cases + evasive variants (4)
    novel_oidc_client_enumeration,
    evasive_scope_escalation,
    evasive_oidc_callback_manipulation,
    evasive_issuer_injection,
    novel_admin_oidc_op_manipulation,
]
