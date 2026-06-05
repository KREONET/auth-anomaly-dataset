"""Attack scenario templates. Each function returns a list of log records for one anomaly scenario.
All log records have the corresponding anomaly name set in the label field."""

import random
from datetime import datetime, timedelta

from .config import (
    USERS, ADMIN_USERS, OIDC_CLIENTS, SAML_SPS,
    NORMAL_IPS, ATTACK_IPS, SERVER_IPS,
    BOT_USER_AGENTS, IP_UA_MAP, _UA_OFFICE_DESKTOP,
    FEDERATIONS, IDP_ENTITYID, OFFPEAK_HOURS,
)
from .utils import gen_trace_id, gen_user_id, gen_ref_id, make_log, random_timestamp, random_base_time


def _attack_ip():
    """Pick an IP for attack scenarios.
    60% from normal IP pool (insider/compromised), 40% from known-bad IPs.
    This prevents ML from trivially learning IP-based rules."""
    if random.random() < 0.6:
        return random.choice(NORMAL_IPS)
    return random.choice(ATTACK_IPS)


def _normal_ip():
    return random.choice(NORMAL_IPS)


def _normal_ua():
    return random.choice(_UA_OFFICE_DESKTOP)


def _ua_for_ip(ip: str) -> str:
    """Get the fixed UA for a given IP, or fallback to random desktop UA."""
    return IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))


def _bot_ua():
    return random.choice(BOT_USER_AGENTS)


def _base(hour_range=None):
    return random_base_time(datetime(2026, 1, 1), datetime(2026, 3, 30), hour_range)


# ═══════════════════════════════════════════════════════════════
# 1. Authentication Attacks
# ═══════════════════════════════════════════════════════════════

def brute_force() -> list[dict]:
    """1.1 Repeated login failures against the same user."""
    label = "brute_force"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    n_failures = random.randint(5, 15)
    for i in range(n_failures):
        trace = gen_trace_id()
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=random.choice(OIDC_CLIENTS)["ref_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        fail_types = ["auth_login_failed_user_not_found", "auth_login_failed_blocked",
                      "auth_login_failed_rejected"]
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 600)),
            trace_id=trace, module="auth",
            event_type=random.choice(fail_types) if i < n_failures - 2 else "auth_login_failed_over_attempts",
            level="WARNING",
            user_id=user["user_id"] if random.random() > 0.3 else None,
            ref_id=random.choice(OIDC_CLIENTS)["ref_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(600, 800)),
            trace_id=trace, module="auth", event_type="auth_access_log_failed", level="LOG",
            user_id=user["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(30, 60),
            message=f"User {user['user_id']} login failed",
            payload={"action": "failed"}, label=label,
        ))

    return logs


def credential_stuffing() -> list[dict]:
    """1.2 Login attempts with many different accounts from the same IP."""
    label = "credential_stuffing"
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    n_attempts = random.randint(20, 50)
    for i in range(n_attempts):
        trace = gen_trace_id()
        username = f"user_{random.randint(1000, 99999)}"
        offset = i * random.randint(2000, 8000)
        success = random.random() < 0.05  # 5% success rate

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={username}",
            payload={"username": username}, label=label,
        ))

        if success:
            uid = gen_user_id()
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 500)),
                trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
                user_id=uid, client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login successful: user_id={uid}",
                payload={"username": username}, label=label,
            ))
        else:
            logs.append(make_log(
                timestamp=random_timestamp(base, offset + random.randint(300, 500)),
                trace_id=trace, module="auth", event_type="auth_login_failed_user_not_found", level="WARNING",
                client_ip=ip, user_agent=ua,
                http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
                duration_ms=random.randint(3, 10),
                message=f"Login failed: user not found: username={username}",
                payload={"username": username}, label=label,
            ))

    return logs


def password_spraying() -> list[dict]:
    """1.3 Same password pattern against many accounts, distributed IPs."""
    label = "password_spraying"
    base = _base()
    logs = []

    targets = random.sample(USERS, min(len(USERS), random.randint(10, 20)))
    ips = random.sample(ATTACK_IPS + NORMAL_IPS, min(8, len(ATTACK_IPS + NORMAL_IPS)))

    for i, user in enumerate(targets):
        trace = gen_trace_id()
        ip = ips[i % len(ips)]
        offset = i * random.randint(10000, 30000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=_normal_ua(),
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 600)),
            trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
            user_id=user["user_id"], client_ip=ip, user_agent=_normal_ua(),
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user rejected: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))

    return logs


def login_flood() -> list[dict]:
    """1.4 Mass login requests from a specific IP."""
    label = "login_flood"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    n = random.randint(50, 100)
    for i in range(n):
        trace = gen_trace_id()
        offset = i * random.randint(500, 2000)
        username = f"flood_{random.randint(1, 9999)}"

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"Login attempt: username={username}",
            payload={"username": username}, label=label,
        ))

    return logs


def account_lockout_trigger() -> list[dict]:
    """1.5 Intentionally triggering account lockout for a specific user."""
    label = "account_lockout_trigger"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(5):
        trace = gen_trace_id()
        offset = i * random.randint(3000, 8000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        evt = "auth_login_failed_over_attempts" if i == 4 else "auth_login_failed_rejected"
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 500)),
            trace_id=trace, module="auth", event_type=evt, level="WARNING",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: {'over attempts' if i == 4 else 'user rejected'}: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 2. Session & Flow Attacks
# ═══════════════════════════════════════════════════════════════

def session_hijack() -> list[dict]:
    """2.1 IP/UA change within the same trace_id."""
    label = "session_hijack"
    user = random.choice(USERS)
    client = random.choice(OIDC_CLIENTS)
    ip1, ip2 = random.sample(NORMAL_IPS + ATTACK_IPS, 2)
    ua1, ua2 = random.sample(_UA_OFFICE_DESKTOP, 2)
    trace = gen_trace_id()
    base = _base()
    logs = []

    # Normal start (ip1, ua1)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip1, user_agent=ua1,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=5, message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com"}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 300),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip1, user_agent=ua1,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=30, message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"]}, label=label,
    ))

    # IP/UA changed (hijack)
    logs.append(make_log(
        timestamp=random_timestamp(base, 3000),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua2,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 4000),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua2,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=15, message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={}, label=label,
    ))

    return logs


def flow_step_skip() -> list[dict]:
    """2.2 Required step missing from authentication flow."""
    label = "flow_step_skip"
    user = random.choice(USERS)
    client = random.choice(OIDC_CLIENTS)
    ip = _attack_ip()
    ua = _normal_ua()
    trace = gen_trace_id()
    base = _base()

    # login_success without login_attempt
    return [
        make_log(
            timestamp=random_timestamp(base, 0),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=30, message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"]}, label=label,
        ),
        make_log(
            timestamp=random_timestamp(base, 500),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ),
        make_log(
            timestamp=random_timestamp(base, 1000),
            trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=302,
            duration_ms=15, message="OIDC finalize successful",
            payload={}, label=label,
        ),
    ]


def flow_step_reversal() -> list[dict]:
    """2.3 Authentication flow steps in reverse order."""
    label = "flow_step_reversal"
    user = random.choice(USERS)
    client = random.choice(OIDC_CLIENTS)
    ip = _attack_ip()
    ua = _normal_ua()
    trace = gen_trace_id()
    base = _base()

    # finalize before authorize
    return [
        make_log(
            timestamp=random_timestamp(base, 0),
            trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=302,
            duration_ms=15, message="OIDC finalize successful",
            payload={}, label=label,
        ),
        make_log(
            timestamp=random_timestamp(base, 1000),
            trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=200,
            duration_ms=30, message=f"Authorization request: client_id={client['ref']}",
            payload={"client_id": client["ref"]}, label=label,
        ),
    ]


def concurrent_sessions() -> list[dict]:
    """2.4 Same user logged in from multiple IPs simultaneously."""
    label = "concurrent_sessions"
    user = random.choice(USERS)
    base = _base()
    logs = []

    ips = random.sample(NORMAL_IPS + ATTACK_IPS, 3)
    for i, ip in enumerate(ips):
        trace = gen_trace_id()
        client = random.choice(OIDC_CLIENTS)
        offset = i * random.randint(1000, 5000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=_normal_ua(),
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 3. Account Attacks
# ═══════════════════════════════════════════════════════════════

def account_takeover() -> list[dict]:
    """3.1 Multiple failures then success, followed by immediate password change."""
    label = "account_takeover"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    # 3 failures
    for i in range(3):
        trace = gen_trace_id()
        offset = i * 10000
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=300, message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + 400),
            trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=5, message=f"Login failed: user rejected: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))

    # success
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 35000),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"], client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # immediate password change
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 40000),
        trace_id=trace2, module="auth", event_type="auth_password_change_request", level="INFO",
        user_id=user["user_id"], client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=100, message=f"Password change request: user_id={user['user_id']}",
        payload={}, label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 41000),
        trace_id=trace2, module="auth", event_type="auth_password_change_success", level="INFO",
        user_id=user["user_id"], client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=10, message=f"Password change successful: user_id={user['user_id']}",
        payload={}, label=label,
    ))

    return logs


def dormant_account_activity() -> list[dict]:
    """3.2 Sudden activity from a long-dormant account."""
    label = "dormant_account_activity"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    # login success
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"], client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # rapid access to multiple SPs
    for i in range(random.randint(8, 15)):
        trace = gen_trace_id()
        sp = random.choice(SAML_SPS + OIDC_CLIENTS)
        offset = (i + 1) * random.randint(30000, 120000)
        evt = random.choice(["rp_oidc_finalize_success", "sp_login_by_idp"])
        mod = "rp" if "rp_" in evt else "sp"

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module=mod, event_type=evt, level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback" if mod == "rp" else "/Shibboleth.sso/SAML2/POST",
            http_status=302, duration_ms=random.randint(10, 50),
            message=f"{'OIDC finalize' if mod == 'rp' else 'SAML SP ACS: Processing login_by_idp'}: ref_id={sp['ref_id']}",
            payload={}, label=label,
        ))

    return logs


def mass_account_creation() -> list[dict]:
    """3.3 Mass user registration from the same IP."""
    label = "mass_account_creation"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(15, 30)):
        trace = gen_trace_id()
        username = f"bot_user_{random.randint(10000, 99999)}"
        offset = i * random.randint(3000, 10000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"User registration attempt: username={username}, email={username}@tempmail.com, link=direct",
            payload={"username": username, "email": f"{username}@tempmail.com"}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(300, 500)),
            trace_id=trace, module="auth", event_type="auth_registration_success", level="INFO",
            user_id=gen_user_id(), client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(10, 30),
            message=f"User registration successful: username={username}",
            payload={"username": username}, label=label,
        ))

    return logs


def account_enumeration() -> list[dict]:
    """3.4 Systematic probing for valid account names."""
    label = "account_enumeration"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(30, 60)):
        trace = gen_trace_id()
        username = f"user{i:04d}"
        offset = i * random.randint(1000, 3000)

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={username}",
            payload={"username": username}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(200, 400)),
            trace_id=trace, module="auth", event_type="auth_login_failed_user_not_found", level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user not found: username={username}",
            payload={"username": username}, label=label,
        ))

    return logs


def registration_abuse() -> list[dict]:
    """3.5 Registration abuse (captcha bypass attempts, duplicate registration)."""
    label = "registration_abuse"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 20)):
        trace = gen_trace_id()
        username = f"spammer_{random.randint(100, 999)}"
        offset = i * random.randint(2000, 5000)
        fail_type = random.choice(["auth_registration_failed_captcha", "auth_registration_failed_duplicate"])

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
            duration_ms=random.randint(100, 300),
            message=f"User registration attempt: username={username}",
            payload={"username": username}, label=label,
        ))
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


# ═══════════════════════════════════════════════════════════════
# 4. Privilege & Admin Attacks
# ═══════════════════════════════════════════════════════════════

def privilege_escalation() -> list[dict]:
    """4.1 Admin operations at abnormal hours."""
    label = "privilege_escalation"
    admin = random.choice(ADMIN_USERS)
    target = random.choice(USERS[2:])
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base(OFFPEAK_HOURS)

    return [
        make_log(
            timestamp=random_timestamp(base, 0),
            trace_id=gen_trace_id(), module="auth", event_type="auth_user_deletion_request", level="INFO",
            user_id=target["user_id"], action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
            duration_ms=100, message=f"User deletion request: user_id={target['user_id']}, action_by={admin['user_id']}",
            payload={}, label=label,
        ),
        make_log(
            timestamp=random_timestamp(base, 500),
            trace_id=gen_trace_id(), module="auth", event_type="auth_user_deletion_success", level="INFO",
            user_id=target["user_id"], action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
            duration_ms=10, message=f"User deletion successful: user_id={target['user_id']}, action_by={admin['user_id']}",
            payload={"status": "deleted/force"}, label=label,
        ),
    ]


def admin_abuse() -> list[dict]:
    """4.2 Mass user deletion by admin."""
    label = "admin_abuse"
    admin = random.choice(ADMIN_USERS)
    ip = _normal_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    targets = random.sample(USERS[2:], min(len(USERS) - 2, random.randint(5, 10)))
    for i, target in enumerate(targets):
        offset = i * random.randint(2000, 5000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type="auth_user_deletion_success", level="INFO",
            user_id=target["user_id"], action_by=admin["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
            duration_ms=10, message=f"User deletion successful: user_id={target['user_id']}, action_by={admin['user_id']}",
            payload={"status": "deleted/force"}, label=label,
        ))

    return logs


def admin_deletion_blocked() -> list[dict]:
    """4.3 Attempt to delete admin account."""
    label = "admin_deletion_blocked"
    admin = random.choice(ADMIN_USERS)
    attacker = random.choice(USERS[2:])
    ip = _attack_ip()
    base = _base()

    return [make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=gen_trace_id(), module="auth", event_type="auth_user_deletion_failed_admin", level="WARNING",
        user_id=admin["user_id"], action_by=attacker["user_id"],
        client_ip=ip, user_agent=_normal_ua(),
        http_method="POST", uri="/modules/core/auth/api/user/delete", http_status=200,
        duration_ms=5, message=f"User deletion failed: admin cannot be deleted: user_id={admin['user_id']}",
        payload={}, label=label,
    )]


def bulk_config_change() -> list[dict]:
    """4.4 Mass OP/IdP registration/deletion in short time."""
    label = "bulk_config_change"
    ip = _normal_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(8, 15)):
        offset = i * random.randint(3000, 8000)
        evt = random.choice(["admin_oidc_op_create", "admin_oidc_op_delete", "admin_saml_idp_create"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type=evt, level="LOG",
            ref_id=gen_ref_id(), client_ip=ip, user_agent=ua,
            http_method="POST", uri="/admin/config", http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"{evt}: ref_id={gen_ref_id()}",
            payload={"action": evt}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 5. OIDC Protocol Attacks
# ═══════════════════════════════════════════════════════════════

def unknown_client_scan() -> list[dict]:
    """5.1 Repeated attempts with unregistered client_id."""
    label = "unknown_client_scan"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 25)):
        fake_client = f"fake_client_{random.randint(1000, 9999)}"
        offset = i * random.randint(2000, 5000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="op", event_type="op_unknown_client", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"Unknown client: {fake_client}",
            payload={"client_id": fake_client}, label=label,
        ))

    return logs


def token_abuse() -> list[dict]:
    """5.2 Abnormal token request/revocation volume."""
    label = "token_abuse"
    client = random.choice(OIDC_CLIENTS)
    ip = random.choice(SERVER_IPS)
    base = _base()
    logs = []

    for i in range(random.randint(20, 40)):
        offset = i * random.randint(1000, 3000)
        evt = random.choice(["op_token_request", "op_token_revocation"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="op", event_type=evt, level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=None,
            http_method="POST", uri="/token" if "request" in evt else "/revoke",
            http_status=200, duration_ms=random.randint(50, 200),
            message=f"{'Token request' if 'request' in evt else 'Token revocation requested'}: client_id={client['ref']}",
            payload={"client_id": client["ref"]}, label=label,
        ))

    return logs


def authorization_error_flood() -> list[dict]:
    """5.3 Repeated authorization endpoint errors."""
    label = "authorization_error_flood"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(15, 30)):
        offset = i * random.randint(1000, 3000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="op", event_type="op_authorize_error", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/authorize", http_status=400,
            duration_ms=random.randint(3, 15),
            message=f"Authorization error: invalid_request",
            payload={"error": "invalid_request"}, label=label,
        ))

    return logs


def issuer_scanning() -> list[dict]:
    """5.4 Repeated attempts with unregistered Issuer."""
    label = "issuer_scanning"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 20)):
        fake_issuer = f"https://fake-issuer-{random.randint(100,999)}.example.com"
        offset = i * random.randint(2000, 5000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="rp", event_type="rp_unknown_issuer", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"Unknown issuer: {fake_issuer}",
            payload={"issuer": fake_issuer}, label=label,
        ))

    return logs


def oidc_callback_manipulation() -> list[dict]:
    """5.5 OIDC callback manipulation (missing State/key)."""
    label = "oidc_callback_manipulation"
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(8, 15)):
        offset = i * random.randint(3000, 8000)
        evt = random.choice(["rp_state_missing", "rp_required_key_missing"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="rp", event_type=evt, level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback", http_status=400,
            duration_ms=random.randint(3, 10),
            message="Missing state parameter" if "state" in evt else "Missing required key in response: id_token",
            payload={}, label=label,
        ))

    return logs


def rp_registration_abuse() -> list[dict]:
    """5.6 Repeated RP registration/unregistration."""
    label = "rp_registration_abuse"
    ip = _normal_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 20)):
        offset = i * random.randint(5000, 15000)
        ref = gen_ref_id()
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="rp", event_type="rp_registration_success", level="INFO",
            ref_id=ref, client_ip=ip, user_agent=ua,
            http_method="POST", uri="/rp/register", http_status=200,
            duration_ms=random.randint(50, 200),
            message=f"OIDC RP registration successful: id={ref}",
            payload={"id": ref}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(5000, 10000)),
            trace_id=gen_trace_id(), module="rp", event_type="rp_unregistration_success", level="INFO",
            ref_id=ref, client_ip=ip, user_agent=ua,
            http_method="POST", uri="/rp/unregister", http_status=200,
            duration_ms=random.randint(10, 50),
            message=f"OIDC RP unregistration successful: id={ref}",
            payload={"id": ref}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 6. SAML Protocol Attacks
# ═══════════════════════════════════════════════════════════════

def saml_response_forgery() -> list[dict]:
    """6.1 Repeated submission of forged SAML Response."""
    label = "saml_response_forgery"
    sp = random.choice(SAML_SPS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(5, 15)):
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="sp", event_type="sp_saml_acs_error", level="ERROR",
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=400,
            duration_ms=random.randint(10, 50),
            message=f"SAML SP ACS: Failed to parse authn response: signature verification failed",
            payload={"error": "signature_verification_failed"}, label=label,
        ))

    return logs


def saml_request_injection() -> list[dict]:
    """6.2 Sending crafted SAMLRequest."""
    label = "saml_request_injection"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(8, 20)):
        offset = i * random.randint(3000, 8000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="idp", event_type="idp_samlrequest_decode_error", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=400,
            duration_ms=random.randint(3, 15),
            message="SAML IdP SSO: Failed to decode SAMLRequest",
            payload={}, label=label,
        ))

    return logs


def entityid_scanning() -> list[dict]:
    """6.3 Repeated probing for unregistered EntityID."""
    label = "entityid_scanning"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 25)):
        fake_entity = f"https://fake-sp-{random.randint(100,999)}.example.com/shibboleth"
        offset = i * random.randint(2000, 5000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="idp", event_type="idp_entityid_not_found", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=400,
            duration_ms=random.randint(3, 10),
            message=f"SAML IdP SSO: Not found entityID: {fake_entity}",
            payload={"entityID": fake_entity}, label=label,
        ))

    return logs


def saml_session_attack() -> list[dict]:
    """6.4 SAML session state manipulation."""
    label = "saml_session_attack"
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    errors = ["sp_session_key_error", "sp_state_error", "idp_session_key_error", "idp_state_error"]
    for i in range(random.randint(8, 15)):
        evt = random.choice(errors)
        mod = "sp" if evt.startswith("sp_") else "idp"
        offset = i * random.randint(3000, 8000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module=mod, event_type=evt, level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="POST",
            uri="/Shibboleth.sso/SAML2/POST" if mod == "sp" else "/idp/profile/SAML2/Redirect/SSO",
            http_status=400, duration_ms=random.randint(3, 15),
            message=f"{'SAML SP ACS' if mod == 'sp' else 'SAML IdP SSO response'}: Not found SAML session",
            payload={}, label=label,
        ))

    return logs


def slo_abuse() -> list[dict]:
    """6.5 Single Logout abuse."""
    label = "slo_abuse"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(5, 12)):
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="idp", event_type="idp_slo_invalid_request", level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=400,
            duration_ms=random.randint(3, 10),
            message="SAML IdP SLO: SAMLRequest is not valid",
            payload={}, label=label,
        ))

    return logs


def saml_response_creation_error_flood() -> list[dict]:
    """6.6 Repeated SAMLResponse creation errors."""
    label = "saml_response_creation_error_flood"
    sp = random.choice(SAML_SPS)
    ip = _normal_ip()
    base = _base()
    logs = []

    for i in range(random.randint(8, 15)):
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="idp", event_type="idp_samlresponse_error", level="ERROR",
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=_normal_ua(),
            http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=500,
            duration_ms=random.randint(10, 50),
            message=f"SAML IdP SSO response: Error creating response: internal error",
            payload={"entityID": sp["ref"]}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 7. Federation Attacks
# ═══════════════════════════════════════════════════════════════

def unauthorized_federation_fetch() -> list[dict]:
    """7.1 Federation fetch from unauthorized IP."""
    label = "unauthorized_federation_fetch"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(5, 15)):
        offset = i * random.randint(5000, 15000)
        evt = random.choice(["sp_federation_fetch_unauthorized", "sp_federation_fetch_all_unauthorized"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="sp", event_type=evt, level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/federation/fetch" if "all" not in evt else "/federation/fetch_all",
            http_status=403, duration_ms=random.randint(3, 10),
            message=f"Unauthorized federation {'fetch' if 'all' not in evt else 'fetch_all'} attempt from IP: {ip}",
            payload={"ip": ip}, label=label,
        ))

    return logs


def federation_metadata_harvesting() -> list[dict]:
    """7.2 Mass federation metadata harvesting."""
    label = "federation_metadata_harvesting"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(15, 30)):
        offset = i * random.randint(2000, 5000)
        evt = random.choice(["sp_federation_fetch", "sp_federation_fetch_all"])
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="sp", event_type=evt, level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/federation/fetch" if "all" not in evt else "/federation/fetch_all",
            http_status=200, duration_ms=random.randint(50, 300),
            message=f"Federation {'fetch' if 'all' not in evt else 'fetch_all'} requested",
            payload={}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 8. Network & Behavioral Anomalies
# ═══════════════════════════════════════════════════════════════

def impossible_travel() -> list[dict]:
    """8.1 Login after physically impossible location change."""
    label = "impossible_travel"
    user = random.choice(USERS)
    ip1 = "203.0.113.42"   # Seoul
    ip2 = "198.51.100.99"  # US
    ua = _normal_ua()
    base = _base()
    logs = []

    # First login (Seoul)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=gen_trace_id(), module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"], client_ip=ip1, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    # Login from US 30 min later - impossible travel
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1800000, 3600000)),
        trace_id=gen_trace_id(), module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"], client_ip=ip2, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    ))

    return logs


def abnormal_sp_access() -> list[dict]:
    """8.2 Abnormally many SP accesses in short time."""
    label = "abnormal_sp_access"
    user = random.choice(USERS)
    ip = _normal_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    all_sps = SAML_SPS + OIDC_CLIENTS
    for i in range(min(len(all_sps), random.randint(10, 16))):
        sp = all_sps[i % len(all_sps)]
        offset = i * random.randint(10000, 30000)
        evt = "sp_login_by_idp" if "shibboleth" in sp.get("ref", "") else "rp_oidc_finalize_success"
        mod = "sp" if "sp_" in evt else "rp"

        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module=mod, event_type=evt, level="INFO",
            user_id=user["user_id"],
            ref_id=sp["ref_id"], ref=sp["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/callback" if mod == "rp" else "/Shibboleth.sso/SAML2/POST",
            http_status=302, duration_ms=random.randint(10, 50),
            message=f"Access to {sp['name']}",
            payload={}, label=label,
        ))

    return logs


def unusual_time_access() -> list[dict]:
    """8.3 Access at abnormal hours."""
    label = "unusual_time_access"
    user = random.choice(USERS)
    ip = _normal_ip()
    ua = _normal_ua()
    base = _base(OFFPEAK_HOURS)

    return [make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=gen_trace_id(), module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"], client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]}, label=label,
    )]


def user_agent_anomaly() -> list[dict]:
    """8.4 Bot/scanner User-Agent detected."""
    label = "user_agent_anomaly"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(5, 15)):
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type="auth_login_attempt", level="INFO",
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={random.choice(USERS)['username']}",
            payload={}, label=label,
        ))

    return logs


def ip_hopping() -> list[dict]:
    """8.5 Same user accessing from multiple IPs in short time."""
    label = "ip_hopping"
    user = random.choice(USERS)
    ua = _normal_ua()
    base = _base()
    logs = []

    ips = random.sample(NORMAL_IPS + ATTACK_IPS, random.randint(4, 7))
    for i, ip in enumerate(ips):
        offset = i * random.randint(60000, 300000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=5, message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]}, label=label,
        ))

    return logs


def endpoint_scanning() -> list[dict]:
    """8.6 Systematic probing of non-existent routes."""
    label = "endpoint_scanning"
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    routes = ["/admin", "/api/v1/users", "/.env", "/wp-admin", "/phpmyadmin",
              "/config", "/debug", "/actuator", "/graphql", "/api/internal"]
    for i, route in enumerate(routes):
        offset = i * random.randint(1000, 3000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="op", event_type="op_route_not_found", level="WARNING",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri=route, http_status=404,
            duration_ms=random.randint(1, 5),
            message=f"Route not found: {route}",
            payload={"route": route}, label=label,
        ))

    return logs


def error_rate_spike() -> list[dict]:
    """8.7 Sudden error rate spike in specific module."""
    label = "error_rate_spike"
    base = _base()
    logs = []

    error_events = [
        ("op", "op_endpoint_error", "/authorize"),
        ("op", "op_authorize_error", "/authorize"),
        ("rp", "rp_oidc_finalize_error", "/callback"),
        ("idp", "idp_samlresponse_error", "/idp/profile/SAML2/Redirect/SSO"),
    ]

    for i in range(random.randint(15, 30)):
        mod, evt, uri = random.choice(error_events)
        offset = i * random.randint(1000, 5000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module=mod, event_type=evt, level="ERROR",
            client_ip=_normal_ip(), user_agent=_normal_ua(),
            http_method="GET", uri=uri, http_status=500,
            duration_ms=random.randint(10, 100),
            message=f"Error in {mod}: internal server error",
            payload={"error": "internal_server_error"}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 9. Password Attacks
# ═══════════════════════════════════════════════════════════════

def password_change_abuse() -> list[dict]:
    """9.1 Repeated password change attempts."""
    label = "password_change_abuse"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(5, 10)):
        offset = i * random.randint(5000, 15000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type="auth_password_change_request", level="INFO",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
            duration_ms=100, message=f"Password change request: user_id={user['user_id']}",
            payload={}, label=label,
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + 500),
            trace_id=gen_trace_id(), module="auth", event_type="auth_password_change_failed", level="WARNING",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
            duration_ms=5, message=f"Password change failed: invalid key: user_id={user['user_id']}",
            payload={}, label=label,
        ))

    return logs


def forced_password_reset() -> list[dict]:
    """9.2 Forced password reset attempt on another user."""
    label = "forced_password_reset"
    target = random.choice(USERS[2:])
    attacker = random.choice(USERS[2:])
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(3, 8)):
        offset = i * random.randint(10000, 30000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="auth", event_type="auth_password_change_failed", level="WARNING",
            user_id=target["user_id"], action_by=attacker["user_id"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
            duration_ms=5, message=f"Password change failed: invalid key: user_id={target['user_id']}",
            payload={}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# 10. Logout Attacks
# ═══════════════════════════════════════════════════════════════

def forced_logout() -> list[dict]:
    """10.1 Forced logout of another user session."""
    label = "forced_logout"
    user = random.choice(USERS)
    ip = _attack_ip()
    ua = _bot_ua()
    base = _base()
    logs = []

    for i in range(random.randint(3, 8)):
        offset = i * random.randint(10000, 30000)
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module="idp", event_type="idp_slo_all", level="INFO",
            user_id=user["user_id"], client_ip=ip, user_agent=ua,
            http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
            duration_ms=random.randint(10, 30),
            message=f"SAML IdP SLO all: user_id={user['user_id']}",
            payload={}, label=label,
        ))

    return logs


def logout_error_flood() -> list[dict]:
    """10.2 Repeated logout process errors."""
    label = "logout_error_flood"
    ip = _attack_ip()
    ua = _normal_ua()
    base = _base()
    logs = []

    for i in range(random.randint(10, 20)):
        offset = i * random.randint(2000, 5000)
        evt = random.choice(["op_end_session_error", "rp_oidc_logout_error"])
        mod = "op" if evt.startswith("op_") else "rp"
        logs.append(make_log(
            timestamp=random_timestamp(base, offset),
            trace_id=gen_trace_id(), module=mod, event_type=evt, level="ERROR",
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/end_session" if mod == "op" else "/auth/logout",
            http_status=500, duration_ms=random.randint(10, 50),
            message=f"{'End session' if mod == 'op' else 'OIDC RP logout'} error: session not found",
            payload={"error": "session_not_found"}, label=label,
        ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Attack flow generators (43 patterns, equal weight)
# ═══════════════════════════════════════════════════════════════

ATTACK_FLOW_GENERATORS = [
    # 1. Authentication Attacks
    brute_force,
    credential_stuffing,
    password_spraying,
    login_flood,
    account_lockout_trigger,
    # 2. Session/Flow Attacks
    session_hijack,
    flow_step_skip,
    flow_step_reversal,
    concurrent_sessions,
    # 3. Account Attacks
    account_takeover,
    dormant_account_activity,
    mass_account_creation,
    account_enumeration,
    registration_abuse,
    # 4. Privilege/Admin Attacks
    privilege_escalation,
    admin_abuse,
    admin_deletion_blocked,
    bulk_config_change,
    # 5. OIDC Attacks
    unknown_client_scan,
    token_abuse,
    authorization_error_flood,
    issuer_scanning,
    oidc_callback_manipulation,
    rp_registration_abuse,
    # 6. SAML Attacks
    saml_response_forgery,
    saml_request_injection,
    entityid_scanning,
    saml_session_attack,
    slo_abuse,
    saml_response_creation_error_flood,
    # 7. Federation Attacks
    unauthorized_federation_fetch,
    federation_metadata_harvesting,
    # 8. Network/Behavioral Anomalies
    impossible_travel,
    abnormal_sp_access,
    unusual_time_access,
    user_agent_anomaly,
    ip_hopping,
    endpoint_scanning,
    error_rate_spike,
    # 9. Password Attacks
    password_change_abuse,
    forced_password_reset,
    # 10. Logout Attacks
    forced_logout,
    logout_error_flood,
]
