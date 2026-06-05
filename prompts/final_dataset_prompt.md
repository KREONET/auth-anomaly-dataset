# Agent Prompt: v6 Dataset — 3-Class Continuous Authentication Benchmark

> **Note:** This is the representative final-stage prompt used to synthesize the
> published dataset (the v5 → v6 / 3-class refinement step). The full sequence of
> AI agent–researcher iterations (v1–v6) is summarized in the accompanying paper
> (Section 5.5 and Table 8). The file paths under "Files to Read" refer to the
> internal development repository and are retained here for context; they are
> not part of this public release.

Build a dataset for **3-class classification** (benign / anomaly / attack)
that serves as a realistic benchmark for continuous authentication in an
IDM (SSO) environment.

**Ultimate Goal**: Create a dataset where 3-class classification is
meaningful and non-trivial, enabling continuous authentication systems to
distinguish between normal behavior (session continue), legitimate but
unusual behavior (request MFA), and unauthorized access (block).

---

## Context

The current v5 dataset has structural issues that limit its value as a
continuous authentication benchmark:

1. **Anomaly ratio too low** (2.7%) — insufficient for 3-class classification
2. **Login over-represented** (57.7% of all records) — unrealistic dominance
3. **Attack traces unrealistic** — single traces with hundreds of events
   instead of short traces blocked by firewall/rate limiter
4. **Trace-level bias** — SHAP analysis shows trace_event_count (2.35),
   trace_duration_ms (1.05) dominate classification, making supervised
   GBM F1 stubbornly above 0.95

### Continuous Authentication Goal

The dataset supports **continuous authentication**: verifying the user IS
who they claim to be, continuously. This requires:
- **Benign**: normal user behavior (predictable patterns)
- **Anomaly**: legitimate user exhibiting unusual behavior (verify, don't block)
- **Attack**: unauthorized user attempting access (block)

The anomaly category is critical — it represents the gray zone where the
system must decide whether to request additional verification (MFA) or
continue the session.

---

## Files to Read

```
# Current dataset
- data/iam_anomaly_dataset_v5.jsonl        # Current v5 (100,757 records)
- data/README.md                           # Dataset documentation

# Generator
- generator/normal_flows.py                # 21 normal + 16 noise flows
- generator/attack_flows.py                # 43 basic attacks
- generator/evasive_attack_flows.py        # 25 evasive + 31 novel attacks
- generator/synthetic_logs.py              # Main entry + label mapping
- generator/config.py                      # User/IP/UA pools
- generator/utils.py                       # make_log()

# Analysis results
- results/shap_analysis.json               # SHAP Feature Importance (v4)
- results/difficulty_exp/README.md          # 6 failed difficulty experiments
```

---

## Target Ratios

### Label Level (3-class)

| label | current | target | notes |
|-------|---------|--------|-------|
| benign | 67.3% | ~60% | reduce login dominance |
| anomaly | 2.7% | ~15-20% | critical for continuous auth |
| attack | 30.0% | ~20-25% | slightly reduce |

### Benign Category

| category | current | target | notes |
|----------|---------|--------|-------|
| login | 57.7% | ~35% | over-represented → reduce |
| logout | 5.0% | ~10-12% | ~30-40% of logins result in explicit logout |
| session | 1.2% | ~8% | session refresh every 30min-1hr for active users |
| account | 1.3% | ~2% | password change, registration are rare |
| admin | 0.4% | ~1% | OK |
| infra | 1.7% | ~2% | OK |

### Anomaly Category (expand significantly)

| category | current | target | description |
|----------|---------|--------|-------------|
| login_error | 1.3% | ~5% | typo, caps lock, expired password, wrong username, account locked then recovered |
| location_anomaly | 0% (NEW) | ~4% | login from new IP (business trip, cafe, VPN, mobile network) |
| temporal_anomaly | 0% (NEW) | ~2% | off-hours access, weekend work, post-vacation return |
| device_anomaly | 0% (NEW) | ~2% | new browser, OS update, device switch |
| access_anomaly | 0% (NEW) | ~2% | unusual service access, first-time admin, rapid service switching |
| session_error | 0.3% | ~1.5% | expired session, refresh timeout, concurrent tabs |
| protocol_error | 0.3% | ~1% | OIDC state expired, SAML decode error, callback retry |
| infra_error | 0.2% | ~0.5% | server error transient, slow response |

### Attack Category

| category | current | target | notes |
|----------|---------|--------|-------|
| credential | 6.6% | ~10% | most frequent attack type |
| protocol_abuse | 14.0% | ~6% | over-represented → reduce |
| account_abuse | 7.6% | ~5% | OK |
| behavioral_attack | 1.8% | ~2% | OK |

---

## Trace-Level Feature Overlap (CRITICAL)

v6 3-class SHAP analysis revealed that trace-level features still dominate
classification (GBM macro F1 = 0.972, anomaly F1 = 0.973). The root cause
is that **benign, anomaly, and attack traces have very different structures**:

### Current v6 trace distributions (PROBLEM)

| Feature | benign | anomaly | attack | Issue |
|---------|--------|---------|--------|-------|
| event_count | mean 4.7 | mean 2.9 | mean **1.7** | Attack too short |
| unique_ips | mean 1.3 | mean **1.0** | mean **1.0** | benign separated |
| duration_ms | median 5037 | median 2963 | median **0** | Attack has no duration |

Attack traces average 1.7 events (most are single-event) with 0ms duration.
This makes them trivially distinguishable from benign (4.7 events, 5s) and
anomaly (2.9 events, 3s).

### Target distributions (OVERLAP REQUIRED)

All three classes must have **overlapping distributions** for these features:

| Feature | benign | anomaly | attack | Goal |
|---------|--------|---------|--------|------|
| event_count | 3-7 | 3-7 | **4-7** | All similar range |
| unique_ips | 1-2 | 1-2 | **1-2** | All similar |
| duration_ms | 2-10s | 2-10s | **2-10s** | All similar |

**How to achieve this**: Each attack trace must be a **complete authentication
flow** (like benign), not a truncated single event. For example:

- Brute force attempt = full OIDC flow: rp_login → op_authorize → auth_attempt
  → auth_failed → access_log_failed (5 events, ~3-5 seconds)
- NOT: a single auth_login_failed event (1 event, 0ms)

The attack signal should come from **cross-trace patterns** (window features),
NOT from trace structure.

## Log Realism: HTTP Status Codes & Back-Channel Semantics

Real IAM systems return specific HTTP status codes for each event type.
Generators may use `http_status=200` as a default even for failure events,
which is unrealistic. A **post-processing step** must normalize these.

### HTTP Status Code Mapping

| event_type pattern | correct status | reason |
|--------------------|---------------|--------|
| `auth_login_failed_rejected` | **401** | Unauthorized |
| `auth_login_failed_user_not_found` | **401** | Unauthorized |
| `auth_login_failed_pending` | **401** | Unauthorized |
| `auth_login_failed_blocked` | **403** | Forbidden (account locked) |
| `auth_login_failed_over_attempts` | **429** | Too Many Requests |
| `auth_login_by_idp_failed_*` | **401** | Unauthorized |
| `auth_registration_failed_field` | **400** | Bad Request |
| `auth_registration_failed_captcha` | **400** | Bad Request |
| `auth_registration_failed_duplicate` | **409** | Conflict |
| `auth_password_change_failed` | **400** | Bad Request |
| `auth_user_deletion_failed_admin` | **403** | Forbidden |
| `auth_access_log_failed*` | **401** | Audit record of auth failure |
| `rp_oidc_login_error` | **400** | Client state error |
| `rp_oidc_logout_error` | **400** | Session not found |
| `op_end_session_error` | **400** | Session not found |
| `idp_session_key_error` | **400** | Missing session |
| `idp_state_error` | **400** | State mismatch |
| `idp_slo_response_error` | **400** | Bad SLO request |
| `sp_session_key_error` | **400** | Missing session |
| `sp_saml_acs_error` | **400** | Invalid assertion |
| `sp_slo_request_error` | **400** | Bad signature |

**Context-dependent events** (NOT in the map — fix at call site):
- `op_endpoint_error`, `idp_samlresponse_error`, `rp_oidc_finalize_error`,
  `op_authorize_error` — used in BOTH client-error (→ 400) and server-error
  (→ 500) contexts (e.g., `error_rate_spike` intentionally causes 500s).
- `noise_server_error_transient` uses 500 correctly (real transient failure).
- `rp_oidc_finalize_error` with "network_timeout" → **502** Bad Gateway.

### Back-Channel (Server-to-Server) Events

Events that represent server-to-server communication (not user-facing)
must have `user_agent=null`. Browser User-Agent strings on back-channel
events are unrealistic.

| back-channel event | reason |
|-------------------|--------|
| `op_token_request` | RP server → OP server (authorization code exchange) |
| `op_token_revocation` | RP server → OP server |
| `idp_samlresponse_created` | IdP internal response generation |
| `idp_samlresponse_sent` | IdP server → SP server |

### Implementation

Add `normalize_log_realism(all_logs)` in `synthetic_logs.py` as a
post-processing step that runs after `apply_label_mapping()`:
1. Map event_types in `_EVENT_HTTP_STATUS` to correct HTTP status codes
2. Null `user_agent` for events in `_BACKCHANNEL_EVENTS`
3. Log the number of fixed records for verification

---

## Attack Realism Constraints

Real-world attacks are constrained by firewall/WAF/rate limiter:

| constraint | current | target |
|------------|---------|--------|
| events per attack trace | 1-2 (too short!) | **4-7** (full auth flow) |
| consecutive attempts from same IP | unlimited | **5-10 max, then cooldown** |
| attack campaign duration | unlimited | **1-4 hours** |
| IP reuse interval | none | **30min-2hr cooldown after block** |

Each attack attempt should be a **complete OIDC/SAML authentication flow**
(4-7 events), not a truncated single event. The attack signal emerges from
**cross-trace patterns** at the window level (many full-flow traces from
same IP in short time, all ending in failure).

---

## Anomaly vs Attack Distinction

The key difference is **intent and context**, not event structure:

| behavior | anomaly (legitimate user) | attack (unauthorized) |
|----------|--------------------------|----------------------|
| new IP | business trip, realistic travel time | impossible_travel, rapid IP switching |
| off-hours | occasional, returns to normal pattern | persistent abnormal pattern |
| new UA | same IP, browser update | different IP + different UA |
| many services | within permission scope | scanning beyond permissions |
| failed logins | 1-3 failures then success | 5+ failures, no success |
| new location | gradual transition, consistent UA | sudden jump, inconsistent UA |

The generator should ensure:
1. **Anomaly traces have the same structure as benign** (4-7 events, full auth flow)
2. **Attack traces have the same structure as benign** (4-7 events, full auth flow)
3. The difference is in **cross-trace patterns** and **context**, not trace structure
4. All three classes must overlap on trace_event_count, unique_ips, duration_ms

---

## Tasks

### Task 1: Expand Anomaly Generators

Add new anomaly flow generators to `generator/normal_flows.py`:

**location_anomaly** (NEW):
- `anomaly_new_ip_login`: user logs in from unfamiliar IP (different subnet)
- `anomaly_vpn_ip_change`: user's IP changes mid-session due to VPN reconnect
- `anomaly_mobile_network`: user on mobile with rotating IP
- `anomaly_travel_login`: user logs in from different region (realistic travel time)

**temporal_anomaly** (NEW):
- `anomaly_offhours_access`: login at 2-5 AM (occasional overtime)
- `anomaly_weekend_login`: weekend access (rare but legitimate)
- `anomaly_post_vacation`: first login after 14+ days dormancy
- `anomaly_frequency_spike`: user logs in 5x more than usual in one day

**device_anomaly** (NEW):
- `anomaly_new_browser`: same IP, different UA (browser update)
- `anomaly_device_switch`: desktop→mobile or vice versa
- `anomaly_os_update`: UA string changes due to OS update

**access_anomaly** (NEW):
- `anomaly_new_service`: user accesses a service for the first time
- `anomaly_rapid_service_switch`: accessing 5+ services in 10 minutes
- `anomaly_first_admin`: user accesses admin panel for first time
- `anomaly_concurrent_legit`: same user logged in from office + mobile

Each anomaly flow should:
- Use label="anomaly" (applied by post-processing in synthetic_logs.py)
- Set the old-style label to the flow name (e.g., "anomaly_new_ip_login")
  so that `apply_label_mapping()` can map it to the correct category
- Generate 2-7 log records per trace (same as normal flows)
- Share some features with specific attack patterns (for classification challenge)

### Task 2: Adjust Ratios in NORMAL_FLOW_GENERATORS

Update weights in the `NORMAL_FLOW_GENERATORS` list to match target ratios.
Reduce login weights, increase logout and session weights.

### Task 3: Adjust Attack Generation

Modify attack generators to produce realistic short traces:
- Each attack attempt = separate trace (2-7 events)
- Same IP limited to 5-10 attempts then cooldown
- Campaign duration capped at 1-4 hours
- Attack signal in cross-trace patterns, not within-trace

### Task 4: Update Label Mapping

Update `apply_label_mapping()` in `synthetic_logs.py`:
- Add new anomaly categories: location_anomaly, temporal_anomaly,
  device_anomaly, access_anomaly
- Map new anomaly flow labels to correct categories

### Task 5: Log Realism Post-Processing

Add `normalize_log_realism()` to `generator/synthetic_logs.py`:

1. Define `_EVENT_HTTP_STATUS` dict mapping event_types to correct HTTP
   status codes (see "Log Realism" section above for the full mapping).

2. Define `_BACKCHANNEL_EVENTS` set listing server-to-server event_types
   whose `user_agent` must be null.

3. Implement `normalize_log_realism(all_logs)` that iterates all logs and:
   - Fixes `http_status` for event_types in the map
   - Nullifies `user_agent` for back-channel events
   - Returns `(fixed_status_count, fixed_ua_count)` for logging

4. Call it in `main()` after `apply_label_mapping()`:
   ```python
   fixed_status, fixed_ua = normalize_log_realism(all_logs)
   print(f"Log realism normalization: {fixed_status} HTTP status codes fixed, "
         f"{fixed_ua} back-channel user_agents nullified")
   ```

5. Fix context-dependent 500 → 400 at call sites (NOT in the map):
   - `evasive_attack_flows.py`: `idp_samlresponse_error` with
     "invalid session state" → 400 (not 500)
   - `evasive_attack_flows.py`: `op_endpoint_error` with
     "invalid request parameters" → 400 (not 500)
   - `normal_flows.py`: `rp_oidc_finalize_error` with
     "network_timeout" → 502 (not 500)

### Task 6: Generate and Evaluate

```bash
python -m generator.synthetic_logs \
  --n-normal 10000 --n-attack 400 --n-evasive 800 \
  --output data/iam_anomaly_dataset_v6.jsonl --seed 2026
```

Verify:
- Label ratios match targets (benign ~60%, anomaly ~15-20%, attack ~20-25%)
- Category distribution within each label is balanced
- Attack trace_event_count overlaps with benign (both 2-7)
- Total records ~80K-100K

### Task 7: Feature Extraction

```bash
python -m pipeline.feature_engineering \
  --input data/iam_anomaly_dataset_v6.jsonl \
  --output data/features_v6.parquet
```

### Task 8: 3-Class Evaluation

The primary evaluation is **3-class classification** (benign=0, anomaly=1, attack=2).
Binary evaluation (benign+anomaly vs attack) is secondary/supplementary.

**3-class evaluation** (GBM, RF, Semi-supervised):
- Modify or create `models/evaluate_3class.py`
- y = 0 (benign), 1 (anomaly), 2 (attack) — use `label` field directly
- Metrics: per-class Precision, Recall, F1 + macro F1 + weighted F1
- Confusion matrix (3x3)
- 5-Fold Stratified CV, seed 42

**Binary evaluation** (all 5 models, supplementary):
- Same as current evaluate_all.py
- y = 0 (benign + anomaly), 1 (attack)

**2-stage evaluation** (realistic continuous auth pipeline):
- Stage 1: Unsupervised (IF, AE) — binary screening (normal vs abnormal)
- Stage 2: Supervised (GBM, RF) — 3-class on flagged records only

### Task 9: 3-Class SHAP Analysis

SHAP for 3-class produces SHAP values **per class** (3 sets).
This reveals which features drive each classification decision:
- Which features make the model predict "benign"?
- Which features distinguish "anomaly" from "attack"?

Modify or create `models/shap_3class.py`:
- Train GBM/RF with y = 0, 1, 2
- TreeExplainer → shap_values returns list of 3 arrays
- Report mean |SHAP| per feature per class
- Key question: can the model distinguish anomaly from attack?
  If anomaly-vs-attack SHAP is dominated by few features, the dataset
  needs more overlap between anomaly and attack patterns.

```bash
python3 -m models.shap_3class \
  --input data/features_v6.parquet \
  --output results/shap_v6_3class.json
```

Compare with v4 binary SHAP (`results/shap_analysis.json`):
- trace_event_count dominance should decrease (if attack traces shortened)
- New features should emerge for anomaly-vs-attack distinction

---

## Constraints

1. Seed 2026 for reproducibility
2. Preserve existing flow generators (add new ones, don't break old ones)
3. Each trace must follow valid OIDC or SAML protocol structure
4. Anomaly flows must be distinguishable from attack flows by context
   (same behavioral pattern, different intent/consistency)
5. The AI agent may propose additional anomaly types or adjust ratios
   beyond this specification if justified by realistic usage patterns
6. All changes should be documented in method_notes.md before implementation
7. 3-class evaluation is the PRIMARY metric; binary is supplementary

---

## Success Criteria

1. **Anomaly ratio** reaches 15-20% with 8 diverse categories
2. **Trace overlap**: all classes have event_count 4-7, duration 2-10s, unique_ips 1-2
   - Verify: per-class mean event_count within ±1 of each other
   - Verify: per-class median duration_ms within same order of magnitude
3. **3-class macro F1** for GBM is in [0.70, 0.85] — non-trivial but achievable
4. **Anomaly vs attack distinction** is challenging: anomaly-class F1 < 0.80
5. **SHAP 3-class**: trace_event_count is NOT in Top 3 for any class
   (if it is, trace structures are still too different)
6. **Binary GBM F1** (supplementary) drops below 0.95
7. **2-stage pipeline** shows realistic continuous auth performance
8. **Log realism**: no failed auth event has http_status=200;
   back-channel events have user_agent=null;
   client errors use 4xx (not 5xx) unless intentionally server-caused
