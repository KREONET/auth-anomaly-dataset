# IAM Anomaly Detection Dataset 2026

A synthetic anomaly detection dataset based on authentication logs of Federated IAM supporting OIDC and SAML. The dataset was synthesized through iterative collaboration between an AI agent and researchers.

## Overview

| Item | Value |
|------|------|
| Records | 130,767 |
| Fields | 21 |
| Log types | 107 |
| Benign ratio | 42.5% |
| Anomaly ratio | 17.4% |
| Attack ratio | 40.1% |
| Time range | 2026-01-01 to 2026-03-29 |
| Format | JSON Lines (.jsonl) |

## Files

- `iam_anomaly_2026.jsonl`: Main dataset (managed by Git LFS)
- `schema.json`: JSON Schema for the 21 fields
- `prompts/final_dataset_prompt.md`: Representative AI-agent prompt used to synthesize the dataset (final v5→v6 / 3-class refinement stage; see paper Section 5.5 and Table 8 for the full iteration)
- `generator/`: Synthetic log generator (rule-based flow templates + label mapping + log-realism post-processing) used to produce the dataset
- `CITATION.bib`: Citation information
- `LICENSE`: License terms

## Schema (21 fields)

| Group | Field | Type | Description |
|------|------|------|------|
| Temporal | timestamp | datetime | Event time (ISO 8601) |
| Temporal | duration_ms | int | Processing time (ms) |
| Identity | user_id | string | Authenticated user identifier |
| Identity | client_ip | string | Requester IP address |
| Identity | user_agent | string | Browser/client user agent |
| Protocol | module | string | Source module (op, rp, sp, idp, auth, request, ldap, admin) |
| Protocol | event_type | string | Observable event identifier (107 unique values) |
| Protocol | http_method | string | HTTP method (GET, POST, etc.) |
| Protocol | uri | string | Request URI path |
| Protocol | http_status | int | HTTP response code |
| Context | ref_id | string | SAML/OIDC entity ID |
| Context | ref | string | SP entityID or OIDC client_id |
| Context | action_by | string | Admin acting on behalf of user |
| Context | referer | string | HTTP Referer header |
| Content | message | string | Human-readable event description |
| Content | payload | object | Structured key-value event data |
| Content | level | string | Log level (INFO/WARNING/ERROR/LOG) |
| Tracing | trace_id | string | Authentication flow grouping ID |
| Label | label | string | Top-level 3-class label (benign/anomaly/attack) |
| Label | category | string | Mid-level category (19 values) |
| Label | subcategory | string | Fine-grained label |

Note: `event_type` is provided as a reference field. It is not recommended for direct use as an ML feature due to label correlation; deriving behavioral flags (e.g., `is_login_attempt`) from it is the suggested usage.

## Label Scheme

The dataset uses a 3-tier label scheme:

- `label`: benign / anomaly / attack
- `category`: 19 mid-level categories (e.g., credential, protocol_abuse, account_abuse, login_error)
- `subcategory`: Fine-grained patterns (e.g., brute_force, token_abuse, novel_saml_assertion_replay)

The labels support multi-level decision-making in continuous authentication: session continuation, MFA re-authentication, and blocking.

## Generator

The dataset can be regenerated with the rule-based generator in [`generator/`](generator/) (see [`generator/README.md`](generator/README.md) for usage).

## Use Cases

- Training and evaluating ML/DL-based IAM anomaly detection models
- Random split and temporal split evaluations
- Feature importance analysis using SHAP
- Flow-level anomaly detection with sequence models (LSTM, Transformer, etc.)

## Assumptions

The dataset assumes the following environment:

1. Logs from OIDC and SAML components (OP, RP, SP, IdP, Auth, LDAP) are centrally aggregated.
2. Log records belonging to a single authentication flow share the same `trace_id`.

To collect logs of the same structure in a real production environment, infrastructure such as SIEM (Security Information and Event Management) for log aggregation and distributed tracing mechanisms such as W3C Trace Context or OpenTelemetry are required.

## Limitations

- This is synthetic data designed as a benchmark for a generic Federated IAM environment supporting the OIDC and SAML standards. It does not reflect the internal topology of any specific solution or the operational complexity (network latency, server load, etc.) of real environments.
- The transfer performance of models trained on this synthetic data to real attack detection requires further validation.

## Related Publication

See `CITATION.bib`.

## License

See `LICENSE`.
