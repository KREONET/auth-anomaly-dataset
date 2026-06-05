"""Utility functions for synthetic data generation."""

import random
import string
import uuid
from datetime import datetime, timedelta, timezone


def gen_trace_id() -> str:
    return f"tr_{uuid.uuid4().hex[:16]}"


def gen_user_id() -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=32))


def gen_ref_id() -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=32))


def random_timestamp(base: datetime, offset_ms: int) -> str:
    """Return ISO 8601 timestamp offset_ms after base."""
    ts = base + timedelta(milliseconds=offset_ms)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def random_base_time(start_date: datetime, end_date: datetime, hour_range: tuple = None) -> datetime:
    """Generate random datetime between start_date and end_date. Optionally constrain to hour_range."""
    delta = end_date - start_date
    random_seconds = random.randint(0, int(delta.total_seconds()))
    dt = start_date + timedelta(seconds=random_seconds)

    if hour_range:
        h_start, h_end = hour_range
        dt = dt.replace(hour=random.randint(h_start, h_end - 1),
                        minute=random.randint(0, 59),
                        second=random.randint(0, 59))
    return dt


def make_log(
    timestamp: str,
    trace_id: str,
    module: str,
    event_type: str,
    level: str,
    user_id: str = None,
    action_by: str = None,
    ref_id: str = None,
    ref: str = None,
    client_ip: str = "203.0.113.42",
    user_agent: str = None,
    http_method: str = "GET",
    uri: str = "/",
    http_status: int = 200,
    duration_ms: int = None,
    referer: str = None,
    message: str = "",
    payload: dict = None,
    label: str = None,
) -> dict:
    """Create a log record conforming to the 21-field schema.

    The `label` field is set by each flow generator as the original fine-grained
    label (e.g., 'brute_force', 'noise_login_typo', or None for normal).
    After generation, synthetic_logs.py applies the 3-tier mapping:
      - label: benign / anomaly / attack
      - category: grouped category (e.g., login, credential, login_error)
      - subcategory: original fine-grained label
    """
    return {
        "timestamp": timestamp,
        "trace_id": trace_id,
        "module": module,
        "event_type": event_type,
        "level": level,
        "user_id": user_id,
        "action_by": action_by,
        "ref_id": ref_id,
        "ref": ref,
        "client_ip": client_ip,
        "user_agent": user_agent,
        "http_method": http_method,
        "uri": uri,
        "http_status": http_status,
        "duration_ms": duration_ms,
        "referer": referer,
        "message": message,
        "payload": payload or {},
        "label": label,
        "category": None,
        "subcategory": None,
    }
