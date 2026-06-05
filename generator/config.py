"""Configuration values and pool data for synthetic data generation."""

import random
import string

# ═══════════════════════════════════════════════════════════════
# Departments & Service Access Patterns
# ═══════════════════════════════════════════════════════════════

DEPARTMENTS = {
    "research": {
        "weight": 30,  # 30% of users
        "oidc_weights": {  # preferred OIDC services (index -> weight)
            "research_portal": 30, "notebook": 20, "data_lake": 15,
            "git_server": 10, "storage": 10, "cloud_dashboard": 5,
        },
        "saml_weights": {
            "journal.example.com": 25, "hpc.example.com": 25,
            "library.example.com": 15, "collab.example.com": 10,
            "conference.example.com": 10, "thesis.example.com": 5,
        },
        "active_hours": (8, 22),  # researchers work late
    },
    "engineering": {
        "weight": 25,
        "oidc_weights": {
            "git_server": 25, "ci_cd": 20, "container_registry": 15,
            "monitoring": 10, "cloud_dashboard": 10, "log_viewer": 5,
        },
        "saml_weights": {
            "collab.example.com": 20, "hpc.example.com": 15,
            "intranet.example.com": 15, "equipment.example.com": 10,
            "printing.example.com": 5,
        },
        "active_hours": (9, 20),
    },
    "admin_staff": {
        "weight": 20,
        "oidc_weights": {
            "hr_system": 20, "finance": 20, "helpdesk": 15,
            "mail_service": 15, "project_mgmt": 10, "crm": 5,
        },
        "saml_weights": {
            "intranet.example.com": 25, "timesheet.example.com": 20,
            "travel.example.com": 15, "procurement.example.com": 15,
            "printing.example.com": 10,
        },
        "active_hours": (9, 18),  # strict business hours
    },
    "student": {
        "weight": 20,
        "oidc_weights": {
            "mail_service": 20, "wiki_system": 15, "storage": 15,
            "chatbot": 10, "notebook": 10,
        },
        "saml_weights": {
            "library.example.com": 20, "elearn.example.com": 20,
            "lms.example.com": 20, "printing.example.com": 10,
            "career.example.com": 5, "survey.example.com": 5,
        },
        "active_hours": (7, 24),  # students have irregular hours
    },
    "management": {
        "weight": 5,
        "oidc_weights": {
            "analytics": 25, "finance": 20, "project_mgmt": 15,
            "mail_service": 15, "crm": 10,
        },
        "saml_weights": {
            "intranet.example.com": 30, "conference.example.com": 20,
            "travel.example.com": 15, "grants.example.com": 10,
        },
        "active_hours": (8, 19),
    },
}

# ═══════════════════════════════════════════════════════════════
# User-Agent Templates (IP-bound)
# ═══════════════════════════════════════════════════════════════

# Each IP gets a fixed UA. Categorized by network type.
_UA_OFFICE_DESKTOP = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
]

_UA_HOME_DESKTOP = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]

_UA_MOBILE = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
]

BOT_USER_AGENTS = [
    "python-requests/2.31.0",
    "python-requests/2.28.0",
    "curl/8.4.0",
    "curl/7.88.1",
    "Go-http-client/2.0",
    "Go-http-client/1.1",
    "Scrapy/2.11.0",
    "sqlmap/1.7",
    "Nikto/2.5.0",
    "masscan/1.3.2",
    "Nmap Scripting Engine",
    "Java/17.0.2",
    "Wget/1.21.3",
    "libwww-perl/6.67",
]

# ═══════════════════════════════════════════════════════════════
# IP Pool Generation (all private RFC 1918)
# ═══════════════════════════════════════════════════════════════

def _generate_ips(subnets: list[str], count: int) -> list[str]:
    """Generate unique IPs from given subnet prefixes."""
    ips = set()
    while len(ips) < count:
        subnet = random.choice(subnets)
        ip = f"{subnet}.{random.randint(1, 254)}"
        ips.add(ip)
    return list(ips)


# Office IPs (10.x.x.x)
_OFFICE_SUBNETS = [
    "10.1.1", "10.1.2", "10.1.3", "10.1.4", "10.1.5",
    "10.2.1", "10.2.2", "10.2.3", "10.2.4", "10.2.5",
    "10.3.1", "10.3.2", "10.3.3", "10.4.1", "10.4.2",
    "10.5.1", "10.5.2", "10.6.1", "10.6.2", "10.7.1",
]

# Home IPs (172.16-23.x.x)
_HOME_SUBNETS = [
    "172.16.1", "172.16.2", "172.16.3", "172.16.4", "172.16.5",
    "172.17.1", "172.17.2", "172.17.3", "172.18.1", "172.18.2",
    "172.19.1", "172.19.2", "172.20.1", "172.20.2", "172.21.1",
    "172.22.1", "172.22.2", "172.23.1", "172.23.2",
]

# Mobile IPs (192.168.x.x)
_MOBILE_SUBNETS = [
    "192.168.0", "192.168.1", "192.168.2", "192.168.3", "192.168.4",
    "192.168.5", "192.168.10", "192.168.11", "192.168.20", "192.168.30",
    "192.168.50", "192.168.100", "192.168.110", "192.168.200",
]

_OFFICE_IPS = _generate_ips(_OFFICE_SUBNETS, 3000)
_HOME_IPS = _generate_ips(_HOME_SUBNETS, 2500)
_MOBILE_IPS = _generate_ips(_MOBILE_SUBNETS, 2000)
NORMAL_IPS = _OFFICE_IPS + _HOME_IPS + _MOBILE_IPS  # ~7500

# IP -> fixed User-Agent mapping
IP_UA_MAP: dict[str, str] = {}
for _ip in _OFFICE_IPS:
    IP_UA_MAP[_ip] = random.choice(_UA_OFFICE_DESKTOP)
for _ip in _HOME_IPS:
    IP_UA_MAP[_ip] = random.choice(_UA_HOME_DESKTOP)
for _ip in _MOBILE_IPS:
    IP_UA_MAP[_ip] = random.choice(_UA_MOBILE)

# Attack IPs (separate private subnets, compromised/rogue devices)
_ATTACK_SUBNETS = [
    "10.99.1", "10.99.2", "10.99.3", "10.99.4", "10.99.5",
    "10.88.1", "10.88.2", "10.88.3",
    "172.25.1", "172.25.2", "172.25.3", "172.26.1", "172.26.2",
    "172.30.1", "172.30.2", "172.31.1", "172.31.2",
    "192.168.250", "192.168.251", "192.168.252",
]
ATTACK_IPS = _generate_ips(_ATTACK_SUBNETS, 100)

SERVER_IPS = ["10.0.1.50", "10.0.1.51", "10.0.1.52"]  # back-channel


# ═══════════════════════════════════════════════════════════════
# User Pool (3000 users with profiles)
# ═══════════════════════════════════════════════════════════════

_LAST_NAMES = [
    "kim", "lee", "park", "choi", "jung", "kang", "yoon", "hwang", "son", "lim",
    "oh", "seo", "han", "baek", "yu", "shin", "kwon", "nam", "moon", "im",
    "jeon", "an", "go", "ryu", "cho", "woo", "ha", "song", "hong", "ko",
    "min", "cha", "sim", "bae", "jang", "noh", "do", "eom", "goo", "byun",
]
_FIRST_INITIALS = list("abcdefghijklmnopqrstuvwxyz")

# Activity level distribution
_ACTIVITY_LEVELS = {
    "power":    {"weight": 10, "daily_logins": (3, 8)},   # 10% power users
    "regular":  {"weight": 60, "daily_logins": (1, 3)},   # 60% regular
    "light":    {"weight": 20, "daily_logins": (0, 1)},   # 20% light
    "dormant":  {"weight": 10, "daily_logins": (0, 0)},   # 10% rarely active
}


def _assign_department() -> str:
    """Weighted department assignment."""
    depts = list(DEPARTMENTS.keys())
    weights = [DEPARTMENTS[d]["weight"] for d in depts]
    return random.choices(depts, weights=weights, k=1)[0]


def _assign_activity_level() -> str:
    """Weighted activity level assignment."""
    levels = list(_ACTIVITY_LEVELS.keys())
    weights = [_ACTIVITY_LEVELS[l]["weight"] for l in levels]
    return random.choices(levels, weights=weights, k=1)[0]


def _assign_user_ips() -> list[dict]:
    """Assign 1~4 IPs with network type (office/home/mobile)."""
    n_ips = random.choices([1, 2, 3, 4], weights=[10, 40, 35, 15], k=1)[0]
    ips = []
    if n_ips >= 1:
        ips.append({"ip": random.choice(_OFFICE_IPS), "type": "office"})
    if n_ips >= 2:
        ips.append({"ip": random.choice(_HOME_IPS), "type": "home"})
    if n_ips >= 3:
        ips.append({"ip": random.choice(_MOBILE_IPS), "type": "mobile"})
    if n_ips >= 4:
        extra_pool = random.choice([_OFFICE_IPS, _HOME_IPS, _MOBILE_IPS])
        ips.append({"ip": random.choice(extra_pool), "type": "other"})
    return ips


def _generate_users(n: int) -> list[dict]:
    users = []
    seen = set()
    while len(users) < n:
        last = random.choice(_LAST_NAMES)
        first = "".join(random.choices(_FIRST_INITIALS, k=random.randint(2, 4)))
        username = f"{last}{first}"
        if username in seen:
            username = f"{username}{random.randint(1, 99)}"
        if username not in seen:
            seen.add(username)
            user_id = "".join(random.choices(string.ascii_lowercase + string.digits, k=32))
            dept = _assign_department()
            activity = _assign_activity_level()
            user_ips = _assign_user_ips()

            users.append({
                "user_id": user_id,
                "username": username,
                "department": dept,
                "activity_level": activity,
                "daily_logins": _ACTIVITY_LEVELS[activity]["daily_logins"],
                "active_hours": DEPARTMENTS[dept]["active_hours"],
                "ips": user_ips,  # [{"ip": "10.1.1.5", "type": "office"}, ...]
            })
    return users


USERS = _generate_users(3000)

# Admins (first 5)
ADMIN_USERS = USERS[:5]

# Convenience: flat user_id -> IP list mapping
USER_IP_MAP: dict[str, list[str]] = {
    u["user_id"]: [entry["ip"] for entry in u["ips"]]
    for u in USERS
}


# ═══════════════════════════════════════════════════════════════
# OIDC Client Pool (24)
# ═══════════════════════════════════════════════════════════════

OIDC_CLIENTS = [
    {"ref_id": "".join(random.choices(string.ascii_lowercase + string.digits, k=32)),
     "ref": f"client_{name}", "name": display, "key": name}
    for name, display in [
        ("research_portal", "Research Portal"),
        ("cloud_dashboard", "Cloud Dashboard"),
        ("mail_service", "Mail Service"),
        ("wiki_system", "Wiki System"),
        ("git_server", "Git Server"),
        ("monitoring", "Monitoring System"),
        ("vpn_portal", "VPN Portal"),
        ("storage", "Storage Service"),
        ("hr_system", "HR Management"),
        ("finance", "Finance Portal"),
        ("project_mgmt", "Project Management"),
        ("helpdesk", "Helpdesk"),
        ("crm", "CRM System"),
        ("analytics", "Analytics Dashboard"),
        ("ci_cd", "CI/CD Pipeline"),
        ("container_registry", "Container Registry"),
        ("secrets_vault", "Secrets Vault"),
        ("log_viewer", "Log Viewer"),
        ("api_gateway", "API Gateway"),
        ("chatbot", "AI Chatbot"),
        ("data_lake", "Data Lake"),
        ("notebook", "Jupyter Notebook"),
        ("scheduler", "Job Scheduler"),
        ("backup_mgmt", "Backup Management"),
    ]
]

# key -> client mapping for weighted selection
_OIDC_BY_KEY = {c["key"]: c for c in OIDC_CLIENTS}


# ═══════════════════════════════════════════════════════════════
# SAML SP Pool (24)
# ═══════════════════════════════════════════════════════════════

SAML_SPS = [
    {"ref_id": "".join(random.choices(string.ascii_lowercase + string.digits, k=32)),
     "ref": f"https://{domain}/shibboleth", "name": display, "key": domain}
    for domain, display in [
        ("library.example.com", "Library Portal"),
        ("elearn.example.com", "E-Learning"),
        ("journal.example.com", "Journal Access"),
        ("hpc.example.com", "HPC Cluster"),
        ("eduroam.example.com", "eduroam"),
        ("collab.example.com", "Collaboration"),
        ("archive.example.com", "Archive System"),
        ("conference.example.com", "Conference System"),
        ("thesis.example.com", "Thesis Management"),
        ("patent.example.com", "Patent System"),
        ("grants.example.com", "Grants Portal"),
        ("lms.example.com", "LMS"),
        ("lab.example.com", "Lab Reservation"),
        ("equipment.example.com", "Equipment Booking"),
        ("printing.example.com", "Print Service"),
        ("survey.example.com", "Survey System"),
        ("alumni.example.com", "Alumni Network"),
        ("career.example.com", "Career Portal"),
        ("intranet.example.com", "Intranet"),
        ("timesheet.example.com", "Timesheet"),
        ("travel.example.com", "Travel Request"),
        ("procurement.example.com", "Procurement"),
        ("inventory.example.com", "Inventory"),
        ("parking.example.com", "Parking System"),
    ]
]

_SAML_BY_KEY = {s["key"]: s for s in SAML_SPS}


# ═══════════════════════════════════════════════════════════════
# Helper: pick service for a user based on department weights
# ═══════════════════════════════════════════════════════════════

def pick_oidc_client_for_user(user: dict) -> dict:
    """Pick an OIDC client weighted by user's department preference."""
    dept = user.get("department", "admin_staff")
    weights = DEPARTMENTS[dept].get("oidc_weights", {})
    if weights:
        available = [(k, w) for k, w in weights.items() if k in _OIDC_BY_KEY]
        if available:
            keys, ws = zip(*available)
            chosen_key = random.choices(keys, weights=ws, k=1)[0]
            return _OIDC_BY_KEY[chosen_key]
    return random.choice(OIDC_CLIENTS)


def pick_saml_sp_for_user(user: dict) -> dict:
    """Pick a SAML SP weighted by user's department preference."""
    dept = user.get("department", "admin_staff")
    weights = DEPARTMENTS[dept].get("saml_weights", {})
    if weights:
        available = [(k, w) for k, w in weights.items() if k in _SAML_BY_KEY]
        if available:
            keys, ws = zip(*available)
            chosen_key = random.choices(keys, weights=ws, k=1)[0]
            return _SAML_BY_KEY[chosen_key]
    return random.choice(SAML_SPS)


def pick_user_ip_and_ua(user: dict) -> tuple[str, str]:
    """Pick one of the user's IPs and return (ip, user_agent).
    UA is fixed per IP."""
    ips = user.get("ips", [])
    if ips:
        entry = random.choice(ips)
        ip = entry["ip"]
    else:
        ip = random.choice(NORMAL_IPS)
    ua = IP_UA_MAP.get(ip, random.choice(_UA_OFFICE_DESKTOP))
    return ip, ua


# ═══════════════════════════════════════════════════════════════
# Federation
# ═══════════════════════════════════════════════════════════════

FEDERATIONS = ["kafe", "edugain"]
IDP_ENTITYID = "https://idp.keycloud.example.com/idp/shibboleth"

# ═══════════════════════════════════════════════════════════════
# Time ranges
# ═══════════════════════════════════════════════════════════════

BUSINESS_HOURS = (9, 18)
OFFPEAK_HOURS = (0, 6)
