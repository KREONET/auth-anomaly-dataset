"""Normal flow templates. Each function returns a list of log records for one authentication flow."""

import random
import re
from datetime import datetime, timedelta

from .config import (
    USERS, OIDC_CLIENTS, SAML_SPS, NORMAL_IPS, SERVER_IPS,
    IP_UA_MAP, _UA_MOBILE, _UA_OFFICE_DESKTOP, _UA_HOME_DESKTOP,
    FEDERATIONS, IDP_ENTITYID,
    pick_oidc_client_for_user, pick_saml_sp_for_user, pick_user_ip_and_ua,
)
from .utils import gen_trace_id, make_log, random_timestamp, random_base_time


def _pick_user():
    return random.choice(USERS)


def oidc_login_flow(base_time: datetime = None) -> list[dict]:
    """OIDC Authorization Code Flow login success (7 records)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    logs = []

    # 1. RP - OIDC login request
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message=f"OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
    ))

    # 2. OP - authorize request received
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}, scope=openid profile email, state=st_{random.randint(100000,999999)}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
    ))

    # 3. Auth - login attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))

    # 4. Auth - login success
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))

    # 5. Auth - audit log
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5050)),
        trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success", "idp": client["ref_id"], "sp": client["ref_id"]},
    ))

    # 6. OP - token request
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
    ))

    # 7. RP - OIDC finalize
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5500, 6000)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message=f"OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
    ))

    return logs


def saml_login_flow(base_time: datetime = None) -> list[dict]:
    """SAML SP-Initiated SSO login success (7 records)."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    logs = []

    # 1. SP - SAML login request
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}, federation={random.choice(FEDERATIONS)}, entityid={IDP_ENTITYID}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
    ))

    # 2. IdP - SSO request received
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={},
    ))

    # 3. Auth - login attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))

    # 4. Auth - login success
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))

    # 5. Auth - audit log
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
    ))

    # 6. IdP - SAMLResponse created
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6100, 6500)),
        trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"SAML IdP SSO response: Successfully created SAMLResponse for entityID={sp['ref']}, user_id={user['user_id']}",
        payload={"entityID": sp["ref"]},
    ))

    # 7. SP - login_by_idp
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6500, 7000)),
        trace_id=trace, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}, ref={sp['ref']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]},
    ))

    return logs


def oidc_logout_flow(base_time: datetime = None) -> list[dict]:
    """OIDC logout flow (3 records)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))

    logs = []

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_logout", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout", http_status=302,
        duration_ms=random.randint(3, 10),
        message="OIDC logout requested",
        payload={},
    ))

    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 300)),
        trace_id=trace, module="op", event_type="op_end_session", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/end_session", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"End session requested: redirect_uri=https://{client['ref']}/logout/callback",
        payload={"redirect_uri": f"https://{client['ref']}/logout/callback"},
    ))

    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 500)),
        trace_id=trace, module="op", event_type="op_session_cleared", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/end_session", http_status=200,
        duration_ms=random.randint(3, 10),
        message="Session cleared",
        payload={},
    ))

    return logs


def saml_logout_flow(base_time: datetime = None) -> list[dict]:
    """SAML Single Logout flow (3 records)."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))

    logs = []

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_logout", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout", http_status=302,
        duration_ms=random.randint(3, 10),
        message=f"SAML logout requested: returnTo=/",
        payload={"returnTo": "/"},
    ))

    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 300)),
        trace_id=trace, module="idp", event_type="idp_slo_request", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message="SAML SLO (Single Logout) request received",
        payload={},
    ))

    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 600)),
        trace_id=trace, module="idp", event_type="idp_slo_redirect", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message=f"SAML IdP SLO: Logout response created, redirecting to: {sp['ref']}",
        payload={"location": sp["ref"]},
    ))

    return logs


def password_change_flow(base_time: datetime = None) -> list[dict]:
    """Password change success flow (2 records)."""
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))

    logs = []

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_password_change_request", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"Password change request: user_id={user['user_id']}",
        payload={},
    ))

    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="auth", event_type="auth_password_change_success", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"Password change successful: user_id={user['user_id']}",
        payload={},
    ))

    return logs


def user_registration_flow(base_time: datetime = None) -> list[dict]:
    """User registration success flow (2 records)."""
    username = f"newuser_{random.randint(1000, 9999)}"
    ip = random.choice(NORMAL_IPS)
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    trace = gen_trace_id()
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), (8, 22))

    logs = []

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_registration_attempt", level="INFO",
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"User registration attempt: username={username}, email={username}@example.com, link=direct",
        payload={"username": username, "email": f"{username}@example.com", "link": "direct"},
    ))

    new_user_id = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=32))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 600)),
        trace_id=trace, module="auth", event_type="auth_registration_success", level="INFO",
        user_id=new_user_id,
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/register", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"User registration successful: user_id={new_user_id}, username={username}",
        payload={"username": username},
    ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Execution 4: Normal flow diversity
# ═══════════════════════════════════════════════════════════════


def oidc_login_failure_retry_flow(base_time: datetime = None) -> list[dict]:
    """OIDC login with initial typo failure, then successful retry."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    trace = gen_trace_id()

    # RP login
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com, scope=openid profile email",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
    ))
    # Failed attempt (typo)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login failed: user rejected: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5100)),
        trace_id=trace, module="auth", event_type="auth_access_log_failed", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login failed",
        payload={"action": "failed"},
    ))

    # Retry — success (5-15 seconds later)
    trace2 = gen_trace_id()
    retry_offset = random.randint(5000, 15000)
    logs.append(make_log(
        timestamp=random_timestamp(base, 5100 + retry_offset),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 5100 + retry_offset + random.randint(2000, 3000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 5100 + retry_offset + random.randint(3000, 3100)),
        trace_id=trace2, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success"},
    ))
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, 5100 + retry_offset + random.randint(3100, 4000)),
        trace_id=trace2, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 5100 + retry_offset + random.randint(4000, 5000)),
        trace_id=trace2, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
    ))

    return logs


def saml_login_failure_retry_flow(base_time: datetime = None) -> list[dict]:
    """SAML login with initial failure, then successful retry."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={},
    ))
    # Failed attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login failed: user rejected: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    # Retry — success
    trace2 = gen_trace_id()
    retry_offset = random.randint(8000, 20000)
    logs.append(make_log(
        timestamp=random_timestamp(base, 6000 + retry_offset),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 6000 + retry_offset + random.randint(2000, 3000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 6000 + retry_offset + random.randint(3000, 4000)),
        trace_id=trace2, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"Successfully created SAMLResponse for entityID={sp['ref']}",
        payload={"entityID": sp["ref"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 6000 + retry_offset + random.randint(4000, 5000)),
        trace_id=trace2, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]},
    ))

    return logs


def oidc_login_with_agreement_flow(base_time: datetime = None) -> list[dict]:
    """OIDC login with terms-of-service agreement acceptance."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    # Agreement acceptance
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 8000)),
        trace_id=trace, module="auth", event_type="auth_agreement_accepted", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/agreement", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"User {user['user_id']} accepted agreement terms_of_service_v2",
        payload={"agreement": "terms_of_service_v2"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(8000, 8500)),
        trace_id=trace, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success"},
    ))
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(8500, 9000)),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(9000, 9500)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
    ))

    return logs


def saml_federation_discovery_login_flow(base_time: datetime = None) -> list[dict]:
    """SAML login initiated from Federation Discovery."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Federation fetch
    trace = gen_trace_id()
    federation = random.choice(FEDERATIONS)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_federation_fetch", level="INFO",
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/federation/metadata", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"Federation fetch: federation={federation}",
        payload={"federation": federation},
    ))
    # Then SAML login
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 5000)),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}, federation={federation}",
        payload={"federation": federation, "entityid": IDP_ENTITYID},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(8000, 10000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(10000, 11000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(11000, 12000)),
        trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"Successfully created SAMLResponse for entityID={sp['ref']}",
        payload={"entityID": sp["ref"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(12000, 13000)),
        trace_id=trace, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}",
        payload={"ref_id": sp["ref_id"]},
    ))

    return logs


def multi_service_access_flow(base_time: datetime = None) -> list[dict]:
    """User accessing multiple services in sequence (OIDC then SAML)."""
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # First: OIDC login
    client = pick_oidc_client_for_user(user)
    trace = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 400)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email", "response_type": "code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6000, 7000)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
    ))

    # Then: SAML login (10-30 min later — SSO session already active)
    sp = pick_saml_sp_for_user(user)
    trace2 = gen_trace_id()
    gap = random.randint(600000, 1800000)
    logs.append(make_log(
        timestamp=random_timestamp(base, gap),
        trace_id=trace2, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"entityid": IDP_ENTITYID},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, gap + random.randint(200, 500)),
        trace_id=trace2, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={},
    ))
    # Session already active, skips login — direct response
    logs.append(make_log(
        timestamp=random_timestamp(base, gap + random.randint(500, 1500)),
        trace_id=trace2, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"Successfully created SAMLResponse for entityID={sp['ref']}",
        payload={"entityID": sp["ref"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, gap + random.randint(1500, 2500)),
        trace_id=trace2, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}",
        payload={"ref_id": sp["ref_id"]},
    ))

    return logs


def device_flow_normal(base_time: datetime = None) -> list[dict]:
    """Normal OAuth Device Flow usage."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    trace = gen_trace_id()

    # Device auth request
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_device_auth_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/device/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Device authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid"},
    ))

    # User verification (on separate device)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(30000, 120000)),
        trace_id=trace, module="op", event_type="op_user_verification", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/device/verify", http_status=200,
        duration_ms=random.randint(50, 150),
        message=f"User verification: user_id={user['user_id']}, client_id={client['ref']}",
        payload={"user_code": "ABCD-EFGH"},
    ))

    # Token issued
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(120000, 180000)),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=urn:ietf:params:oauth:grant-type:device_code",
        payload={"client_id": client["ref"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
    ))

    return logs


def oidc_session_refresh_flow(base_time: datetime = None) -> list[dict]:
    """OIDC session refresh: existing session → prompt=login → re-auth."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    trace = gen_trace_id()

    # Session clear due to prompt=login
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_session_clear_prompt", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message="Session cleared due to prompt=login",
        payload={"prompt": "login"},
    ))
    # Re-login
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
    ))
    # New session
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6000, 6500)),
        trace_id=trace, module="op", event_type="op_session_created", level="DEBUG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Session created: client_id={client['ref']}",
        payload={"session_id": f"sess_{gen_trace_id()[-8:]}"},
    ))
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(6500, 7500)),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(7500, 8500)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
    ))

    return logs


def admin_oidc_op_create_flow(base_time: datetime = None) -> list[dict]:
    """Admin creating an OIDC OP."""
    from .config import ADMIN_USERS
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), admin.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="ldap", event_type="admin_oidc_op_create", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/admin/oidc/op/create", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"OIDC OP created: new_op_{random.randint(1, 99)}",
        payload={"action": "create", "op_name": f"new_op_{random.randint(1, 99)}"},
    ))

    return logs


def admin_saml_idp_create_flow(base_time: datetime = None) -> list[dict]:
    """Admin creating a SAML IdP."""
    from .config import ADMIN_USERS
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), admin.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="ldap", event_type="admin_saml_idp_create", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/admin/saml/idp/create", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"SAML IdP created: new_idp_{random.randint(1, 99)}",
        payload={"action": "create", "entityID": f"https://new-idp-{random.randint(1, 99)}.example.com/idp/shibboleth"},
    ))

    return logs


def ldap_sync_flow(base_time: datetime = None) -> list[dict]:
    """Admin-triggered LDAP sync with attribute update."""
    from .config import ADMIN_USERS
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), admin.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="ldap", event_type="ldap_sync", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/ldap/api/sync", http_status=200,
        duration_ms=random.randint(500, 3000),
        message="LDAP sync completed",
        payload={"action": "sync", "synced_users": random.randint(50, 500)},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 5000)),
        trace_id=trace, module="ldap", event_type="ldap_link_attributes_update", level="LOG",
        user_id=admin["user_id"],
        action_by=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/ldap/api/link", http_status=200,
        duration_ms=random.randint(20, 60),
        message="LDAP link/attributes update",
        payload={"action": "link/attributes/update"},
    ))

    return logs


def request_submission_flow(base_time: datetime = None) -> list[dict]:
    """User submitting a request (create → update → response)."""
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))
    logs = []

    trace = gen_trace_id()
    req_id = f"req_{random.randint(100000, 999999)}"
    req_type = random.choice(["role_change", "access_request", "account_unlock"])

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="request", event_type="request_create", level="LOG",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/request/api/create", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"create: type={req_type}, request_id={req_id}",
        payload={"action": req_type, "request_id": req_id},
    ))
    # Update with purpose
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 30000)),
        trace_id=trace, module="request", event_type="request_update", level="LOG",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri=f"/modules/request/api/{req_id}", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"purpose update: request_id={req_id}, purpose=routine access",
        payload={"action": req_type, "request_id": req_id, "purpose": "routine access"},
    ))
    # Admin response
    from .config import ADMIN_USERS
    admin = random.choice(ADMIN_USERS)
    admin_ip, admin_ua = pick_user_ip_and_ua(admin)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3600000, 86400000)),
        trace_id=gen_trace_id(), module="request", event_type="request_response", level="LOG",
        user_id=user["user_id"],
        action_by=admin["user_id"],
        client_ip=admin_ip, user_agent=admin_ua,
        http_method="POST", uri="/modules/request/api/response", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"response: type={req_type}, status=approved",
        payload={"action": req_type, "status": "approved"},
    ))

    return logs


def oidc_slo_cascade_flow(base_time: datetime = None) -> list[dict]:
    """Normal OIDC logout with SLO affecting RP logout redirect."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_logout", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout", http_status=302,
        duration_ms=random.randint(3, 10),
        message="OIDC logout requested",
        payload={},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 300)),
        trace_id=trace, module="rp", event_type="rp_oidc_logout_redirect", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout/redirect", http_status=302,
        duration_ms=random.randint(3, 10),
        message=f"OIDC RP logout: redirecting to https://{client['ref']}/post-logout",
        payload={"redirect_uri": f"https://{client['ref']}/post-logout"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 600)),
        trace_id=trace, module="op", event_type="op_end_session", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/end_session", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"End session requested: redirect_uri=https://{client['ref']}/post-logout",
        payload={"redirect_uri": f"https://{client['ref']}/post-logout"},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(600, 900)),
        trace_id=trace, module="op", event_type="op_session_cleared", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/end_session", http_status=200,
        duration_ms=random.randint(3, 10),
        message="Session cleared",
        payload={},
    ))

    return logs


def saml_slo_cascade_flow(base_time: datetime = None) -> list[dict]:
    """Normal SAML SLO cascade (multi-SP logout)."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), user.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()

    # SP logout
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_logout", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/logout", http_status=302,
        duration_ms=random.randint(3, 10),
        message="SAML logout requested: returnTo=/",
        payload={"returnTo": "/"},
    ))
    # IdP SLO
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 300)),
        trace_id=trace, module="idp", event_type="idp_slo_request", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message="SAML SLO (Single Logout) request received",
        payload={},
    ))
    # SLO All — cascade to all SPs
    n_sps = random.randint(2, 4)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(300, 500)),
        trace_id=trace, module="idp", event_type="idp_slo_all", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"SAML IdP SLO all: user_id={user['user_id']}",
        payload={"user_id": user["user_id"]},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(500, 800)),
        trace_id=trace, module="idp", event_type="idp_slo_all_sent", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"SAML IdP SLO all: Sending logout to {n_sps} SPs",
        payload={"sp_count": n_sps},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(800, 1200)),
        trace_id=trace, module="idp", event_type="idp_slo_redirect", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SLO", http_status=302,
        duration_ms=random.randint(10, 30),
        message=f"SAML IdP SLO: Logout response created, redirecting to: {sp['ref']}",
        payload={"location": sp["ref"]},
    ))

    return logs


def oidc_userinfo_after_login_flow(base_time: datetime = None) -> list[dict]:
    """Normal OIDC login followed by UserInfo/Introspection request."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Quick login (session already active, just token request)
    trace = gen_trace_id()
    server_ip = random.choice(SERVER_IPS)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_token_request", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token", http_status=200,
        duration_ms=random.randint(100, 300),
        message=f"Token request: client_id={client['ref']}, grant_type=authorization_code",
        payload={"client_id": client["ref"], "grant_type": "authorization_code"},
    ))
    # Token revocation (normal refresh)
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3600000, 7200000)),
        trace_id=gen_trace_id(), module="op", event_type="op_token_revocation", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=server_ip, user_agent=None,
        http_method="POST", uri="/token/revoke", http_status=200,
        duration_ms=random.randint(10, 30),
        message="Token revocation requested",
        payload={"client_id": client["ref"]},
    ))

    return logs


def rp_registration_flow(base_time: datetime = None) -> list[dict]:
    """Normal admin RP registration."""
    from .config import ADMIN_USERS
    admin = random.choice(ADMIN_USERS)
    ip, ua = pick_user_ip_and_ua(admin)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), admin.get("active_hours", (9, 18)))
    logs = []
    trace = gen_trace_id()
    new_client = f"client_new_{random.randint(1, 99)}"

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_registration", level="INFO",
        user_id=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/oidc/register", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"OIDC RP registration: client_name={new_client}",
        payload={"client_name": new_client},
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(200, 500)),
        trace_id=trace, module="rp", event_type="rp_registration_success", level="INFO",
        user_id=admin["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/oidc/register", http_status=201,
        duration_ms=random.randint(3, 10),
        message=f"OIDC RP registration successful: client_id={new_client}",
        payload={"client_id": new_client},
    ))

    return logs


# ═══════════════════════════════════════════════════════════════
# Noise flows: realistic errors in normal user behavior
# label="noise_*" → treated as class 0 (normal) during ML training
# ═══════════════════════════════════════════════════════════════


def noise_login_typo(base_time: datetime = None) -> list[dict]:
    """1 login failure (wrong password) then success — same user, same IP, same UA."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Failed attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_typo",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1000, 2000)),
        trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login failed: user rejected: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_typo",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 2100)),
        trace_id=trace, module="auth", event_type="auth_access_log_failed", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login failed",
        payload={"action": "failed"},
        label="noise_login_typo",
    ))

    # Retry success (3-8 seconds later)
    retry_offset = random.randint(3000, 8000)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 2100 + retry_offset),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_typo",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 2100 + retry_offset + random.randint(1000, 2000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_typo",
    ))

    return logs


def noise_login_typo_twice(base_time: datetime = None) -> list[dict]:
    """2 login failures then success — same user, same IP, same UA."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Two failed attempts
    for i in range(2):
        offset = i * 5000
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(0, 500)),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]},
            label="noise_login_typo_twice",
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, offset + random.randint(1000, 2000)),
            trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login failed: user rejected: user_id={user['user_id']}",
            payload={"username": user["username"]},
            label="noise_login_typo_twice",
        ))

    # Success (8-15 seconds after second failure)
    retry_offset = random.randint(8000, 15000)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 10000 + retry_offset),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_typo_twice",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 10000 + retry_offset + random.randint(1000, 2000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_typo_twice",
    ))

    return logs


def noise_login_caps_lock(base_time: datetime = None) -> list[dict]:
    """1 failure with slow retry (caps lock scenario) then success."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Failed attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_caps_lock",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1000, 2000)),
        trace_id=trace, module="auth", event_type="auth_login_failed_rejected", level="WARNING",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login failed: user rejected: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_caps_lock",
    ))

    # Slow retry (15-30 seconds — user checks caps lock, retypes carefully)
    retry_offset = random.randint(15000, 30000)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 2000 + retry_offset),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_caps_lock",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, 2000 + retry_offset + random.randint(1000, 2000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_caps_lock",
    ))

    return logs


def noise_login_expired_password(base_time: datetime = None) -> list[dict]:
    """Login attempt → password change request → success."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Login attempt triggers password change
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_login_expired_password",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1000, 2000)),
        trace_id=trace, module="auth", event_type="auth_password_change_request", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(50, 200),
        message=f"Password change request: user_id={user['user_id']}",
        payload={},
        label="noise_login_expired_password",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(10000, 30000)),
        trace_id=trace, module="auth", event_type="auth_password_change_success", level="INFO",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/change_password", http_status=200,
        duration_ms=random.randint(10, 30),
        message=f"Password change successful: user_id={user['user_id']}",
        payload={},
        label="noise_login_expired_password",
    ))
    # Login success after password change
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(30000, 40000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_login_expired_password",
    ))

    return logs


def noise_session_expired(base_time: datetime = None) -> list[dict]:
    """Accessing service → op_login_required → normal re-login flow."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Session expired
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_login_required", level="WARNING",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=302,
        duration_ms=random.randint(5, 20),
        message="Login required but no session found",
        payload={"prompt": "none"},
        label="noise_session_expired",
    ))

    # Re-login
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(1000, 3000)),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_session_expired",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 5000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_session_expired",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 5500)),
        trace_id=trace2, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(30, 60),
        message=f"User {user['user_id']} login successful",
        payload={"action": "success"},
        label="noise_session_expired",
    ))

    return logs


def noise_session_refresh_timeout(base_time: datetime = None) -> list[dict]:
    """op_session_clear_prompt → retry → success."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_session_clear_prompt", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=302,
        duration_ms=random.randint(5, 15),
        message="Session cleared due to prompt=login",
        payload={"prompt": "login"},
        label="noise_session_refresh_timeout",
    ))

    # Re-login
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 5000)),
        trace_id=trace2, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_session_refresh_timeout",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 7000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_session_refresh_timeout",
    ))

    return logs


def noise_oidc_callback_retry(base_time: datetime = None) -> list[dict]:
    """OIDC callback fails once (rp_oidc_finalize_error) → retry → success."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # OIDC callback error
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_error", level="ERROR",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=502,
        duration_ms=random.randint(50, 200),
        message="OIDC finalize error: temporary network issue",
        payload={"error": "network_timeout"},
        label="noise_oidc_callback_retry",
    ))

    # Retry — full flow success
    trace2 = gen_trace_id()
    retry_offset = random.randint(3000, 8000)
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_oidc_callback_retry",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset + random.randint(5000, 6000)),
        trace_id=trace2, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
        label="noise_oidc_callback_retry",
    ))

    return logs


def noise_wrong_url(base_time: datetime = None) -> list[dict]:
    """1 op_route_not_found followed by correct URL access."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    wrong_paths = ["/authrize", "/logn", "/tokn", "/auhtorize", "/login2"]
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_route_not_found", level="WARNING",
        client_ip=ip, user_agent=ua,
        http_method="GET", uri=random.choice(wrong_paths), http_status=404,
        duration_ms=random.randint(1, 5),
        message=f"Route not found",
        payload={},
        label="noise_wrong_url",
    ))

    # Correct URL
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 5000)),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60),
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email"},
        label="noise_wrong_url",
    ))

    return logs


def noise_wrong_service(base_time: datetime = None) -> list[dict]:
    """Attempt to access unauthorized SP → redirect to correct one."""
    user = _pick_user()
    wrong_sp = random.choice(SAML_SPS)
    correct_sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Wrong service attempt
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=wrong_sp["ref_id"], ref=wrong_sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={wrong_sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label="noise_wrong_service",
    ))

    # Redirect to correct service
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 10000)),
        trace_id=trace2, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=correct_sp["ref_id"], ref=correct_sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={correct_sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label="noise_wrong_service",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(15000, 20000)),
        trace_id=trace2, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=correct_sp["ref_id"], ref=correct_sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={correct_sp['ref_id']}",
        payload={"ref_id": correct_sp["ref_id"], "ref": correct_sp["ref"]},
        label="noise_wrong_service",
    ))

    return logs


def noise_bookmark_stale(base_time: datetime = None) -> list[dict]:
    """Access old URL → 404 → navigate to correct page."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    stale_paths = ["/old/dashboard", "/v1/authorize", "/legacy/login", "/auth/sso/old"]
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_route_not_found", level="WARNING",
        user_id=user["user_id"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri=random.choice(stale_paths), http_status=404,
        duration_ms=random.randint(1, 5),
        message="Route not found",
        payload={},
        label="noise_bookmark_stale",
    ))

    # Navigate to correct page
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(3000, 8000)),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_bookmark_stale",
    ))

    return logs


def noise_saml_decode_transient(base_time: datetime = None) -> list[dict]:
    """1 SAMLRequest decode error from network glitch → retry → success."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    error_event = random.choice(["sp_samlrequest_decode_error", "idp_samlrequest_decode_error"])
    error_module = "sp" if error_event.startswith("sp_") else "idp"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module=error_module, event_type=error_event,
        level="WARNING" if error_module == "sp" else "ERROR",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO" if error_module == "idp" else "/Shibboleth.sso/SAML2/POST",
        http_status=400,
        duration_ms=random.randint(5, 20),
        message="SAMLRequest decode error: transient network issue",
        payload={"error": "decode_failed"},
        label="noise_saml_decode_transient",
    ))

    # Retry — success
    trace2 = gen_trace_id()
    retry_offset = random.randint(3000, 8000)
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset),
        trace_id=trace2, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label="noise_saml_decode_transient",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset + random.randint(6000, 8000)),
        trace_id=trace2, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]},
        label="noise_saml_decode_transient",
    ))

    return logs


def noise_saml_state_timeout(base_time: datetime = None) -> list[dict]:
    """sp_state_error or idp_state_error from slow connection → retry → success."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    error_event = random.choice(["sp_state_error", "idp_state_error"])
    error_module = "sp" if error_event.startswith("sp_") else "idp"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module=error_module, event_type=error_event, level="ERROR",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST" if error_module == "sp" else "/idp/profile/SAML2/Redirect/SSO",
        http_status=400,
        duration_ms=random.randint(5, 20),
        message="SAML session state error: timeout",
        payload={"error": "state_timeout"},
        label="noise_saml_state_timeout",
    ))

    # Retry — success
    trace2 = gen_trace_id()
    retry_offset = random.randint(3000, 10000)
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset),
        trace_id=trace2, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label="noise_saml_state_timeout",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset + random.randint(6000, 8000)),
        trace_id=trace2, module="sp", event_type="sp_login_by_idp", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/Shibboleth.sso/SAML2/POST", http_status=302,
        duration_ms=random.randint(40, 100),
        message=f"SAML SP ACS: Processing login_by_idp: ref_id={sp['ref_id']}",
        payload={"ref_id": sp["ref_id"], "ref": sp["ref"]},
        label="noise_saml_state_timeout",
    ))

    return logs


def noise_oidc_state_expired(base_time: datetime = None) -> list[dict]:
    """rp_state_missing from back-button → re-initiate login → success."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # State missing error (back-button)
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_state_missing", level="ERROR",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=400,
        duration_ms=random.randint(3, 10),
        message="Missing state parameter",
        payload={"error": "state_missing"},
        label="noise_oidc_state_expired",
    ))

    # Re-initiate login
    trace2 = gen_trace_id()
    retry_offset = random.randint(2000, 5000)
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_oidc_state_expired",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset + random.randint(5000, 6000)),
        trace_id=trace2, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
        label="noise_oidc_state_expired",
    ))

    return logs


def noise_server_error_transient(base_time: datetime = None) -> list[dict]:
    """1 op_endpoint_error → retry → success."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    error_event = random.choice(["op_endpoint_error", "idp_samlresponse_error"])
    error_module = "op" if error_event.startswith("op_") else "idp"
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module=error_module, event_type=error_event, level="ERROR",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/token" if error_module == "op" else "/idp/profile/SAML2/Redirect/SSO",
        http_status=500,
        duration_ms=random.randint(500, 2000),
        message=f"Server error: transient failure",
        payload={"error": "internal_server_error"},
        label="noise_server_error_transient",
    ))

    # Retry — success
    trace2 = gen_trace_id()
    retry_offset = random.randint(5000, 15000)
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_server_error_transient",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, retry_offset + random.randint(5000, 6000)),
        trace_id=trace2, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com"},
        label="noise_server_error_transient",
    ))

    return logs


def noise_slow_response(base_time: datetime = None) -> list[dict]:
    """Normal OIDC login flow but with unusually high duration_ms (2-5x normal)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    trace = gen_trace_id()
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    slow_factor = random.randint(2, 5)

    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15) * slow_factor,
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_slow_response",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(500, 1000) * slow_factor),
        trace_id=trace, module="op", event_type="op_authorize_request", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(20, 60) * slow_factor,
        message=f"Authorization request: client_id={client['ref']}",
        payload={"client_id": client["ref"], "scope": "openid profile email"},
        label="noise_slow_response",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(2000, 4000) * slow_factor),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500) * slow_factor,
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label="noise_slow_response",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000) * slow_factor),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10) * slow_factor,
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_slow_response",
    ))

    return logs


def noise_concurrent_tab(base_time: datetime = None) -> list[dict]:
    """Same user starts 2 login flows simultaneously (2 trace_ids, same user/IP/UA, both succeed)."""
    user = _pick_user()
    client1 = pick_oidc_client_for_user(user)
    client2 = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []

    # Tab 1
    trace1 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace1, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client1["ref_id"], ref=client1["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_concurrent_tab",
    ))

    # Tab 2 (nearly simultaneous)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(100, 500)),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        ref_id=client2["ref_id"], ref=client2["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(3, 15),
        message="OIDC login request: issuer=op.keycloud.example.com",
        payload={"issuer": "op.keycloud.example.com", "scope": "openid profile email"},
        label="noise_concurrent_tab",
    ))

    # Both succeed
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(4000, 5000)),
        trace_id=trace1, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client1["ref_id"], ref=client1["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_concurrent_tab",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, random.randint(5000, 6000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client2["ref_id"], ref=client2["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="noise_concurrent_tab",
    ))

    return logs


# ═══════════════════════════════════════════════════════════════
# v6: Anomaly Flows (legitimate user, unusual behavior)
# Each produces 2-7 records per trace — "continuous auth" gray zone.
# Labels start with "anomaly_" and are mapped to 3-tier labels
# by apply_label_mapping() in synthetic_logs.py.
# ═══════════════════════════════════════════════════════════════


def _pick_foreign_ip(user: dict) -> str:
    """Pick an IP from a subnet not used by the user (realistic business trip / cafe / VPN)."""
    user_subnets = {".".join(e["ip"].split(".")[:3]) for e in user.get("ips", [])}
    for _ in range(50):
        candidate = random.choice(NORMAL_IPS)
        if ".".join(candidate.split(".")[:3]) not in user_subnets:
            return candidate
    return random.choice(NORMAL_IPS)


def _pick_far_region_ip(user: dict) -> str:
    """Pick an IP from a different class prefix (simulate travel to another region)."""
    user_prefixes = {e["ip"].split(".")[0] for e in user.get("ips", [])}
    for _ in range(50):
        candidate = random.choice(NORMAL_IPS)
        if candidate.split(".")[0] not in user_prefixes:
            return candidate
    return random.choice(NORMAL_IPS)


def _bump_ua_version(ua: str) -> str:
    """Bump Chrome/Firefox/Safari version in UA (browser auto-update)."""
    m = re.search(r'(Chrome/)(\d+)(\.\d+\.\d+\.\d+)', ua)
    if m:
        return ua.replace(m.group(0), f"{m.group(1)}{int(m.group(2)) + random.choice([1, 2, 3])}{m.group(3)}")
    m = re.search(r'(Firefox/)(\d+)(\.\d+)', ua)
    if m:
        return ua.replace(m.group(0), f"{m.group(1)}{int(m.group(2)) + random.choice([1, 2, 3])}{m.group(3)}")
    m = re.search(r'(Version/)(\d+)(\.\d+)', ua)
    if m:
        return ua.replace(m.group(0), f"{m.group(1)}{int(m.group(2)) + random.choice([1, 2])}{m.group(3)}")
    return ua


def _bump_os_version(ua: str) -> str:
    """Bump OS identifier (Windows NT 10→11, Android 13→14, iPhone OS 16→17)."""
    ua2 = ua
    ua2 = re.sub(r'Windows NT 10\.0', 'Windows NT 11.0', ua2)
    ua2 = re.sub(r'Android 13', 'Android 14', ua2)
    ua2 = re.sub(r'Android 14', 'Android 15', ua2)
    ua2 = re.sub(r'iPhone OS 16_(\d+)', 'iPhone OS 17_0', ua2)
    ua2 = re.sub(r'iPhone OS 17_(\d+)', 'iPhone OS 18_0', ua2)
    ua2 = re.sub(r'Mac OS X 10_15_7', 'Mac OS X 14_2_1', ua2)
    if ua2 == ua:
        return _bump_ua_version(ua)
    return ua2


def _oidc_login_core(user, client, ip, ua, base, label, start_offset=0):
    """Generate a compact OIDC login trace (5 events). Returns logs list."""
    trace = gen_trace_id()
    logs = []
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset),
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
        timestamp=random_timestamp(base, start_offset + random.randint(200, 400)),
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
        timestamp=random_timestamp(base, start_offset + random.randint(2000, 4000)),
        trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(200, 500),
        message=f"Login attempt: username={user['username']}",
        payload={"username": user["username"]},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset + random.randint(4000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset + random.randint(5000, 6000)),
        trace_id=trace, module="rp", event_type="rp_oidc_finalize_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/callback", http_status=302,
        duration_ms=random.randint(10, 30),
        message="OIDC finalize successful",
        payload={"issuer": "op.keycloud.example.com"},
        label=label,
    ))
    return logs


def _saml_login_core(user, sp, ip, ua, base, label, start_offset=0):
    """Generate a compact SAML login trace (4 events)."""
    trace = gen_trace_id()
    logs = []
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset),
        trace_id=trace, module="sp", event_type="sp_saml_login", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/secure/dashboard", http_status=302,
        duration_ms=random.randint(5, 20),
        message=f"SAML login request: ref_id={sp['ref_id']}",
        payload={"federation": random.choice(FEDERATIONS), "entityid": IDP_ENTITYID},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset + random.randint(200, 500)),
        trace_id=trace, module="idp", event_type="idp_sso_request", level="INFO",
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(30, 80),
        message="SAML SSO request received",
        payload={},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset + random.randint(3000, 5000)),
        trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 10),
        message=f"Login successful: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label=label,
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, start_offset + random.randint(5500, 6500)),
        trace_id=trace, module="idp", event_type="idp_samlresponse_created", level="INFO",
        user_id=user["user_id"],
        ref_id=sp["ref_id"], ref=sp["ref"],
        client_ip=ip, user_agent=ua,
        http_method="POST", uri="/idp/profile/SAML2/Redirect/SSO", http_status=200,
        duration_ms=random.randint(15, 40),
        message=f"Successfully created SAMLResponse for entityID={sp['ref']}",
        payload={"entityID": sp["ref"]},
        label=label,
    ))
    return logs


# ── location_anomaly ─────────────────────────────────────────────

def anomaly_new_ip_login(base_time: datetime = None) -> list[dict]:
    """Legitimate user logs in from an unfamiliar IP (cafe, hotel WiFi).
    Same user, same UA family, new IP subnet."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    new_ip = _pick_foreign_ip(user)
    ua = IP_UA_MAP.get(new_ip, random.choice(_UA_HOME_DESKTOP))
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    return _oidc_login_core(user, client, new_ip, ua, base, "anomaly_new_ip_login")


def anomaly_vpn_ip_change(base_time: datetime = None) -> list[dict]:
    """User's IP changes mid-session due to VPN reconnect.
    Two traces — same user/UA, two IPs within 5-15 minutes."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip1, ua = pick_user_ip_and_ua(user)
    vpn_ip = _pick_foreign_ip(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    logs = _oidc_login_core(user, client, ip1, ua, base, "anomaly_vpn_ip_change")
    # 5-15 min later: session continues from VPN IP (different subnet, same UA)
    gap = random.randint(300000, 900000)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, gap),
        trace_id=trace2, module="op", event_type="op_session_refresh", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=vpn_ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=200,
        duration_ms=random.randint(10, 40),
        message=f"Session refresh after VPN reconnect: user_id={user['user_id']}",
        payload={"prompt": "none"},
        label="anomaly_vpn_ip_change",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, gap + random.randint(500, 2000)),
        trace_id=trace2, module="auth", event_type="auth_access_log_success", level="LOG",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=vpn_ip, user_agent=ua,
        http_method="GET", uri="/userinfo", http_status=200,
        duration_ms=random.randint(30, 80),
        message=f"User {user['user_id']} session continued from new IP",
        payload={"action": "success"},
        label="anomaly_vpn_ip_change",
    ))
    return logs


def anomaly_mobile_network(base_time: datetime = None) -> list[dict]:
    """User on mobile with rotating cellular IPs across short window."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip1 = random.choice([e["ip"] for e in user.get("ips", [])
                         if e.get("type") == "mobile"] or NORMAL_IPS)
    ip2 = random.choice(NORMAL_IPS)  # different mobile carrier IP
    ua = random.choice(_UA_MOBILE)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    logs = _oidc_login_core(user, client, ip1, ua, base, "anomaly_mobile_network")
    # 2-5 min later: additional request from slightly different mobile IP
    gap = random.randint(120000, 300000)
    trace2 = gen_trace_id()
    logs.append(make_log(
        timestamp=random_timestamp(base, gap),
        trace_id=trace2, module="rp", event_type="rp_oidc_login", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua,
        http_method="GET", uri="/auth/login", http_status=302,
        duration_ms=random.randint(10, 50),
        message="OIDC login request (carrier switch)",
        payload={"issuer": "op.keycloud.example.com"},
        label="anomaly_mobile_network",
    ))
    logs.append(make_log(
        timestamp=random_timestamp(base, gap + random.randint(1500, 4000)),
        trace_id=trace2, module="auth", event_type="auth_login_success", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip2, user_agent=ua,
        http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
        duration_ms=random.randint(3, 15),
        message=f"Login successful after IP change: user_id={user['user_id']}",
        payload={"username": user["username"]},
        label="anomaly_mobile_network",
    ))
    return logs


def anomaly_travel_login(base_time: datetime = None) -> list[dict]:
    """User logs in from a different region — realistic business-trip gap.
    Previous login 8-36 hours earlier was from home IP; this login from far IP."""
    user = _pick_user()
    sp = pick_saml_sp_for_user(user)
    far_ip = _pick_far_region_ip(user)
    ua = IP_UA_MAP.get(far_ip, random.choice(_UA_HOME_DESKTOP))
    hours = user.get("active_hours", (9, 22))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    return _saml_login_core(user, sp, far_ip, ua, base, "anomaly_travel_login")


# ── temporal_anomaly ─────────────────────────────────────────────

def anomaly_offhours_access(base_time: datetime = None) -> list[dict]:
    """Login at 2-5 AM (occasional overtime / urgent work).
    Same user/IP/UA as normal, only the time is unusual."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), (2, 6))
    return _oidc_login_core(user, client, ip, ua, base, "anomaly_offhours_access")


def anomaly_weekend_login(base_time: datetime = None) -> list[dict]:
    """Weekend access (rare but legitimate — fixing a deploy, prepping for Monday)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    # Pick a Saturday or Sunday in the window
    if base_time is None:
        start = datetime(2026, 1, 3)  # first Saturday
        n_weeks = random.randint(0, 12)
        offset_days = random.choice([0, 1])  # Sat or Sun
        base = start + timedelta(weeks=n_weeks, days=offset_days,
                                 hours=random.randint(9, 20),
                                 minutes=random.randint(0, 59))
    else:
        base = base_time
    return _oidc_login_core(user, client, ip, ua, base, "anomaly_weekend_login")


def anomaly_post_vacation(base_time: datetime = None) -> list[dict]:
    """First login after 14+ days dormancy — user returns from vacation.
    Includes an op_session_clear_prompt (stale session cleared) + fresh login."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    trace = gen_trace_id()
    logs = []
    # Stale session cleared
    logs.append(make_log(
        timestamp=random_timestamp(base, 0),
        trace_id=trace, module="op", event_type="op_session_clear_prompt", level="WARNING",
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/authorize", http_status=302,
        duration_ms=random.randint(5, 20),
        message="Session stale — prompt=login forced",
        payload={"prompt": "login", "dormancy_days": random.randint(14, 45)},
        label="anomaly_post_vacation",
    ))
    # Fresh login after
    logs.extend(_oidc_login_core(
        user, client, ip, ua, base, "anomaly_post_vacation", start_offset=random.randint(2000, 6000)))
    return logs


def anomaly_frequency_spike(base_time: datetime = None) -> list[dict]:
    """User logs in 3-4 times in 10-20 minutes (much more than usual)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    n_logins = random.randint(3, 4)
    step = random.randint(180000, 420000)  # 3-7 minutes between logins
    for i in range(n_logins):
        # short sub-trace (3 events) per login
        trace = gen_trace_id()
        off = i * step
        logs.append(make_log(
            timestamp=random_timestamp(base, off),
            trace_id=trace, module="auth", event_type="auth_login_attempt", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(200, 500),
            message=f"Login attempt: username={user['username']}",
            payload={"username": user["username"]},
            label="anomaly_frequency_spike",
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, off + random.randint(1500, 3000)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]},
            label="anomaly_frequency_spike",
        ))
    return logs


# ── device_anomaly ────────────────────────────────────────────────

def anomaly_new_browser(base_time: datetime = None) -> list[dict]:
    """Same IP, same user — but UA string reflects a browser update."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    new_ua = _bump_ua_version(ua)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    return _oidc_login_core(user, client, ip, new_ua, base, "anomaly_new_browser")


def anomaly_device_switch(base_time: datetime = None) -> list[dict]:
    """Two short traces — user logs in from desktop, then mobile (or reverse) within 20 min."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    desktop_ua = random.choice(_UA_OFFICE_DESKTOP)
    mobile_ua = random.choice(_UA_MOBILE)
    ip_desktop = random.choice([e["ip"] for e in user.get("ips", [])
                                if e.get("type") in ("office", "home")] or NORMAL_IPS)
    ip_mobile = random.choice([e["ip"] for e in user.get("ips", [])
                               if e.get("type") == "mobile"] or NORMAL_IPS)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    if random.random() < 0.5:
        logs = _oidc_login_core(user, client, ip_desktop, desktop_ua, base,
                                "anomaly_device_switch")
        gap = random.randint(300000, 1200000)  # 5-20 min
        logs.extend(_oidc_login_core(user, client, ip_mobile, mobile_ua, base,
                                     "anomaly_device_switch", start_offset=gap))
    else:
        logs = _oidc_login_core(user, client, ip_mobile, mobile_ua, base,
                                "anomaly_device_switch")
        gap = random.randint(300000, 1200000)
        logs.extend(_oidc_login_core(user, client, ip_desktop, desktop_ua, base,
                                     "anomaly_device_switch", start_offset=gap))
    return logs


def anomaly_os_update(base_time: datetime = None) -> list[dict]:
    """UA string changes due to OS update (Win10→Win11, Android 13→14)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, old_ua = pick_user_ip_and_ua(user)
    new_ua = _bump_os_version(old_ua)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    return _oidc_login_core(user, client, ip, new_ua, base, "anomaly_os_update")


# ── access_anomaly ────────────────────────────────────────────────

def anomaly_new_service(base_time: datetime = None) -> list[dict]:
    """User accesses a service outside their department's typical pool."""
    user = _pick_user()
    # Pick a client NOT in the user's dept preferences
    client = random.choice(OIDC_CLIENTS)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    return _oidc_login_core(user, client, ip, ua, base, "anomaly_new_service")


def anomaly_rapid_service_switch(base_time: datetime = None) -> list[dict]:
    """User accesses 3-4 services within 5-8 minutes (unusual spike)."""
    user = _pick_user()
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = []
    n_services = random.randint(3, 4)
    services = random.sample(OIDC_CLIENTS, n_services)
    step = random.randint(90000, 160000)  # ~2 min per service
    for i, client in enumerate(services):
        trace = gen_trace_id()
        off = i * step
        logs.append(make_log(
            timestamp=random_timestamp(base, off),
            trace_id=trace, module="rp", event_type="rp_oidc_login", level="INFO",
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="GET", uri="/auth/login", http_status=302,
            duration_ms=random.randint(3, 15),
            message=f"Service access: {client['ref']}",
            payload={"issuer": "op.keycloud.example.com"},
            label="anomaly_rapid_service_switch",
        ))
        logs.append(make_log(
            timestamp=random_timestamp(base, off + random.randint(2000, 4000)),
            trace_id=trace, module="auth", event_type="auth_login_success", level="INFO",
            user_id=user["user_id"],
            ref_id=client["ref_id"], ref=client["ref"],
            client_ip=ip, user_agent=ua,
            http_method="POST", uri="/modules/core/auth/api/login", http_status=200,
            duration_ms=random.randint(3, 10),
            message=f"Login successful: user_id={user['user_id']}",
            payload={"username": user["username"]},
            label="anomaly_rapid_service_switch",
        ))
    return logs


def anomaly_first_admin(base_time: datetime = None) -> list[dict]:
    """Regular user accesses an admin-like endpoint for the first time (unusual scope)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip, ua = pick_user_ip_and_ua(user)
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)
    logs = _oidc_login_core(user, client, ip, ua, base, "anomaly_first_admin")
    # Add a subsequent admin endpoint access
    trace2 = gen_trace_id()
    off = random.randint(10000, 30000)
    logs.append(make_log(
        timestamp=random_timestamp(base, off),
        trace_id=trace2, module="admin", event_type="admin_endpoint_access", level="INFO",
        user_id=user["user_id"],
        ref_id=client["ref_id"], ref=client["ref"],
        client_ip=ip, user_agent=ua,
        http_method="GET", uri="/modules/admin/api/users", http_status=200,
        duration_ms=random.randint(50, 150),
        message=f"Admin endpoint accessed by user_id={user['user_id']}",
        payload={"endpoint": "/modules/admin/api/users"},
        label="anomaly_first_admin",
    ))
    return logs


def anomaly_concurrent_legit(base_time: datetime = None) -> list[dict]:
    """Same user logged in from office + mobile simultaneously (legitimate multi-device)."""
    user = _pick_user()
    client = pick_oidc_client_for_user(user)
    ip_office = random.choice([e["ip"] for e in user.get("ips", [])
                               if e.get("type") == "office"] or NORMAL_IPS)
    ip_mobile = random.choice([e["ip"] for e in user.get("ips", [])
                               if e.get("type") == "mobile"] or NORMAL_IPS)
    ua_office = IP_UA_MAP.get(ip_office, random.choice(_UA_OFFICE_DESKTOP))
    ua_mobile = IP_UA_MAP.get(ip_mobile, random.choice(_UA_MOBILE))
    hours = user.get("active_hours", (9, 18))
    base = base_time or random_base_time(
        datetime(2026, 1, 1), datetime(2026, 3, 30), hours)

    logs = _oidc_login_core(user, client, ip_office, ua_office, base,
                            "anomaly_concurrent_legit")
    # Overlapping within ~2 minutes: mobile login
    logs.extend(_oidc_login_core(
        user, client, ip_mobile, ua_mobile, base,
        "anomaly_concurrent_legit", start_offset=random.randint(30000, 120000)))
    return logs


# Normal flow generators with weights
NORMAL_FLOW_GENERATORS = [
    # ── Benign: login (target ~35% of records) ──
    (oidc_login_flow, 14),
    (saml_login_flow, 14),
    (oidc_login_failure_retry_flow, 3),
    (saml_login_failure_retry_flow, 3),
    (oidc_login_with_agreement_flow, 2),
    (saml_federation_discovery_login_flow, 2),
    # ── Benign: logout (target ~10-12%) ──
    (oidc_logout_flow, 10),
    (saml_logout_flow, 10),
    (oidc_slo_cascade_flow, 2),
    (saml_slo_cascade_flow, 2),
    # ── Benign: session (target ~8%) ──
    (oidc_session_refresh_flow, 5),
    (multi_service_access_flow, 4),
    (oidc_userinfo_after_login_flow, 3),
    # ── Benign: account (~2%) ──
    (password_change_flow, 1.5),
    (user_registration_flow, 1.5),
    # ── Benign: admin (~1%) ──
    (admin_oidc_op_create_flow, 0.7),
    (admin_saml_idp_create_flow, 0.7),
    (rp_registration_flow, 0.7),
    # ── Benign: infra (~2%) ──
    (device_flow_normal, 1.5),
    (ldap_sync_flow, 1),
    (request_submission_flow, 1.5),
    # ── Anomaly: login_error (target ~5%) ──
    (noise_login_typo, 2.5),
    (noise_login_typo_twice, 1.2),
    (noise_login_caps_lock, 1.2),
    (noise_login_expired_password, 0.6),
    # ── Anomaly: location (target ~4%, NEW) ──
    (anomaly_new_ip_login, 1.5),
    (anomaly_vpn_ip_change, 0.9),
    (anomaly_mobile_network, 0.9),
    (anomaly_travel_login, 0.9),
    # ── Anomaly: temporal (target ~2%, NEW) ──
    (anomaly_offhours_access, 0.7),
    (anomaly_weekend_login, 0.6),
    (anomaly_post_vacation, 0.5),
    (anomaly_frequency_spike, 0.6),
    # ── Anomaly: device (target ~2%, NEW) ──
    (anomaly_new_browser, 0.9),
    (anomaly_device_switch, 0.9),
    (anomaly_os_update, 0.6),
    # ── Anomaly: access (target ~2%, NEW) ──
    (anomaly_new_service, 0.9),
    (anomaly_rapid_service_switch, 0.9),
    (anomaly_first_admin, 0.6),
    (anomaly_concurrent_legit, 0.9),
    # ── Anomaly: session_error (~1.5%) ──
    (noise_session_expired, 0.9),
    (noise_session_refresh_timeout, 0.6),
    (noise_concurrent_tab, 0.4),
    # ── Anomaly: protocol_error (~1%) ──
    (noise_oidc_callback_retry, 0.6),
    (noise_oidc_state_expired, 0.5),
    (noise_saml_decode_transient, 0.5),
    (noise_saml_state_timeout, 0.3),
    (noise_wrong_url, 0.5),
    # ── Anomaly: infra_error (~0.5%) ──
    (noise_wrong_service, 0.25),
    (noise_bookmark_stale, 0.25),
    (noise_server_error_transient, 0.2),
    (noise_slow_response, 0.3),
]
