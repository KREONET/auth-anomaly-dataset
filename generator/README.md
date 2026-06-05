# Synthetic Log Data Generator

> **Note:** This generator is published as part of the dataset release for reproducibility.
> Some referenced paths (e.g., `schema/log_schema.json`, `pipeline/`, `models/`) follow the
> internal development repository layout; in this release the schema is provided as `schema.json`
> at the repository root. See the accompanying paper for the full methodology.

Generates synthetic Federated IAM SSO log data conforming to the 21-field schema defined in `schema/log_schema.json`.

## Quick Start

```bash
# From the project root directory
python -m generator.synthetic_logs \
  --n-normal 11700 \
  --n-attack 800 \
  --n-evasive 1200 \
  --output data/iam_anomaly_dataset_v5.jsonl \
  --seed 2026
```

## CLI Options

| Option | Default | Description |
|--------|---------|-------------|
| `--n-normal` | 10000 | Number of normal flows (includes noise flows) |
| `--n-attack` | 500 | Number of basic attack flows (43 patterns) |
| `--n-evasive` | 0 | Number of evasive/novel attack flows (56 patterns) |
| `--output` | `data/iam_anomaly_dataset_v5.jsonl` | Output file path |
| `--seed` | None | Random seed for reproducibility |

> Note: Each flow produces multiple log records. For example, an OIDC login flow generates 7 records. So `--n-normal 10000` produces ~50,000-60,000 normal log records.

## Examples

```bash
# Small dataset for testing
python -m generator.synthetic_logs \
  --n-normal 100 --n-attack 20 \
  --output data/small_test.jsonl --seed 42

# Large dataset for training
python -m generator.synthetic_logs \
  --n-normal 50000 --n-attack 2000 \
  --output data/large_dataset.jsonl

# Reproducible dataset
python -m generator.synthetic_logs \
  --n-normal 10000 --n-attack 500 \
  --output data/dataset_v1.jsonl --seed 12345
```

## Output Format

One JSON object per line (JSONL), sorted by timestamp. Each record has 21 fields:

```json
{
  "timestamp": "2026-03-15T10:22:05.300Z",
  "trace_id": "tr_a1b2c3d4e5f67890",
  "module": "auth",
  "event_type": "auth_login_success",
  "level": "INFO",
  "user_id": "7xk2m9p4q1w3e5r8t6y0u2i4o6a8s0d1",
  "action_by": null,
  "ref_id": "abc123def456ghi789jkl012mno345pq",
  "ref": "client_research_portal",
  "client_ip": "10.2.3.45",
  "user_agent": "Mozilla/5.0 ...",
  "http_method": "POST",
  "uri": "/modules/core/auth/api/login",
  "http_status": 200,
  "duration_ms": 5,
  "referer": null,
  "message": "Login successful: user_id=7xk2m9p4q1w3e5r8t6y0u2i4o6a8s0d1",
  "payload": {"username": "kimjh"},
  "label": "benign",
  "category": "login",
  "subcategory": null
}
```

### 3-Tier Label Structure

| Field | Values | Description |
|-------|--------|-------------|
| `label` | `benign` / `anomaly` / `attack` | Top-level classification |
| `category` | 15 types | Mid-level grouping (e.g., login, credential, protocol_abuse) |
| `subcategory` | 115 types | Fine-grained label (e.g., brute_force, null for benign) |

> `event_type` is reference metadata for log identification, not intended for direct ML feature use. Trace-level features (event count, duration, module diversity) are the primary classification signal.

## Data Pool Configuration

Defined in `config.py`:

| Pool | Count | Description |
|------|-------|-------------|
| Users | 3,000 | Korean surname-based usernames, 32-char random user_id |
| OIDC Clients | 24 | Research portal, cloud dashboard, mail, wiki, etc. |
| SAML SPs | 24 | Library, e-learning, journal, HPC, eduroam, etc. |
| Normal IPs | 7,500 | Private IPs: office(10.x) 3000 + home(172.x) 2500 + mobile(192.168.x) 2000 |
| Attack IPs | 100 | Private IPs (separate subnets: 10.99.x, 172.25-31.x, etc.) |
| User-Agent | 10 normal + 8 bot | Chrome, Firefox, Safari, curl, sqlmap, etc. |

### User-IP Mapping

Each user is assigned 1-4 private IPs (office, home, mobile):

| IPs per user | Proportion |
|-------------|------------|
| 1 | 10% |
| 2 | 40% |
| 3 | 35% |
| 4 | 15% |

### Attack IP Selection

To prevent ML from trivially learning IP-based rules:
- **60%** of attack traffic uses normal IP pool (simulating insider threat, compromised hosts)
- **40%** uses the dedicated attack IP pool

## Normal Flow Types (21)

| Flow | Records | Weight | Description |
|------|---------|--------|-------------|
| OIDC Login | 7 | 25% | Authorization Code Flow |
| SAML Login | 7 | 25% | SP-Initiated SSO |
| OIDC Logout | 3 | 5% | End session |
| SAML Logout | 3 | 5% | SLO redirect |
| Password Change | 2 | 3% | Request → success |
| User Registration | 2 | 3% | Attempt → success |
| OIDC Login Failure + Retry | ~10 | 5% | 1-2 failures then success |
| SAML Login Failure + Retry | ~10 | 5% | 1-2 failures then success |
| OIDC Login with Agreement | ~9 | 3% | Agreement step included |
| SAML Federation Discovery | ~9 | 3% | Discovery service flow |
| Multi-service Access | ~5 | 2% | Multiple SP access |
| Device Flow | ~4 | 2% | OAuth Device Flow |
| OIDC Session Refresh | ~5 | 2% | Token refresh |
| Admin OIDC OP Create | ~2 | 1% | Admin operation |
| Admin SAML IdP Create | ~2 | 1% | Admin operation |
| LDAP Sync | ~3 | 1% | Directory sync |
| Request Submission | ~3 | 2% | Access request |
| OIDC SLO Cascade | ~6 | 2% | Multi-RP logout |
| SAML SLO Cascade | ~6 | 2% | Multi-SP logout |
| OIDC UserInfo After Login | ~8 | 1% | Login + userinfo |
| RP Registration | ~3 | 1% | Dynamic registration |

## Noise Flows (16 types)

Noise flows inject realistic errors into normal traffic. Each flow is labeled `noise_*` and treated as class 0 (normal) during ML training.

| Category | Count | Examples |
|----------|-------|---------|
| Authentication noise | 4 | noise_login_typo, noise_login_typo_twice, noise_login_caps_lock, noise_login_expired_password |
| Session/flow noise | 3 | noise_session_expired, noise_session_refresh_timeout, noise_oidc_callback_retry |
| Navigation noise | 3 | noise_wrong_url, noise_wrong_service, noise_bookmark_stale |
| Protocol noise | 3 | noise_saml_decode_transient, noise_saml_state_timeout, noise_oidc_state_expired |
| Infrastructure noise | 3 | noise_server_error_transient, noise_slow_response, noise_concurrent_tab |

Total noise weight: ~4.15 (~3.9% of normal traffic).

**Key distinction from attacks**: Noise flows have 1-2 errors max, same user/IP/UA throughout, and always resolve to success.

## Attack Patterns (43 types)

| Category | Count | Labels |
|----------|-------|--------|
| Authentication | 5 | brute_force, credential_stuffing, password_spraying, login_flood, account_lockout_trigger |
| Session/Flow | 4 | session_hijack, flow_step_skip, flow_step_reversal, concurrent_sessions |
| Account | 5 | account_takeover, dormant_account_activity, mass_account_creation, account_enumeration, registration_abuse |
| Privilege/Admin | 4 | privilege_escalation, admin_abuse, admin_deletion_blocked, bulk_config_change |
| OIDC Protocol | 6 | unknown_client_scan, token_abuse, authorization_error_flood, issuer_scanning, oidc_callback_manipulation, rp_registration_abuse |
| SAML Protocol | 6 | saml_response_forgery, saml_request_injection, entityid_scanning, saml_session_attack, slo_abuse, saml_response_creation_error_flood |
| Federation | 2 | unauthorized_federation_fetch, federation_metadata_harvesting |
| Network/Behavioral | 7 | impossible_travel, abnormal_sp_access, unusual_time_access, user_agent_anomaly, ip_hopping, endpoint_scanning, error_rate_spike |
| Password | 2 | password_change_abuse, forced_password_reset |
| Logout | 2 | forced_logout, logout_error_flood |

> Full pattern descriptions: `rules/anomaly_patterns.md`

## Module Structure

```
generator/
├── README.md              # This file
├── __init__.py
├── config.py              # Pool data (users, IPs, clients, SPs)
├── utils.py               # Helper functions (ID generation, make_log)
├── normal_flows.py        # 21 normal flow generators + 16 noise flows
├── attack_flows.py        # 43 attack flow generators
├── evasive_attack_flows.py # 56 evasive/novel attack generators
└── synthetic_logs.py      # CLI entry point
```
