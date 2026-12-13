# Aegis v4 SLOs, error budgets, and rollback runbook

- **Status:** Proposed operating model. None of these SLOs has been measured against
  live traffic; no canary, load, or soak campaign has run. Treat every numeric target
  as a hypothesis to be validated, not as an achieved result.
- **Date:** 2026-12-13
- **Related:** [threat model](THREAT_MODEL.md), [runtime validation report](runtime-validation-report.md),
  [deployment guide](DEPLOYMENT_GUIDE.md), [ADR 0002](adr/0002-data-plane-protocol-profiles.md)

> Reference practices: Google SRE workbook (SLOs, error budgets, canarying),
> OpenTelemetry for traces/metrics/logs, Grafana k6 for load thresholds, and Sigstore
> Cosign for artifact signing/verification. These are adopted as **targets**, not claims
> of implemented instrumentation.

## 1. Service boundaries and ownership

| Service | SLO subject | Primary telemetry |
|---|---|---|
| Control plane (`aegis-v4-control`) | Enrollment/status API availability and latency | HTTP status, `aegis_v4_api_requests_total`, `aegis_v4_api_rate_limited_total` |
| Relay (`aegis-v4-relay`) | Pair join success and relay availability | `aegis_v4_relayed_connections`, join failures |
| Router agent | Session establishment and packet delivery | `aegis_v4_active_sessions`, `aegis_v4_packets_forwarded_total`, `aegis_v4_packets_denied_total` |
| Portable gateway | Downstream reachability with home egress | `aegis_v4_hotspot_clients_active`, egress verification result |
| Update pipeline | Verified install success, no downgrade | `aegis_v4_agent_restarts_total`, sequence-state outcomes |

## 2. Proposed SLOs

These targets are **provisional**. They assume a single-region pilot and must be
re-baselined after the first live measurement window (a minimum of 30 days for
availability SLOs).

| SLI | Definition | Proposed SLO | Window |
|---|---|---|---|
| Control-plane availability | Non-5xx responses ÷ valid requests | 99.5% | 30 days |
| Control-plane latency | p95 of enrollment/status responses | < 300 ms | 30 days |
| Enrollment success | Successful enrollments ÷ valid attempts | ≥ 99% | 30 days |
| Relay join success | Successful pair joins ÷ attempts | ≥ 99% | 30 days |
| Session establishment | Sessions reaching steady state ÷ attempts | ≥ 98% | 30 days |
| Packet delivery | Forwarded ÷ (forwarded + denied-for-error) | ≥ 99.9% | 7 days |
| Fail-closed integrity | Leak events on upstream loss | **0** (hard target) | continuous |
| Update success | Verified installs ÷ attempts | ≥ 99% | 30 days |
| Downgrade protection | Accepted decreasing-sequence installs | **0** (hard target) | continuous |

Hard targets are not error-budgeted; any single occurrence is a page.

## 3. Error budgets

For each 30-day availability SLO:

| SLO | Monthly budget | Consumed per hour at full burn |
|---|---|---|
| 99.5% | 3h 36m | 0.3% |
| 99.0% | 7h 12m | 1.0% |
| 98.0% | 14h 24m | 2.0% |

Burn-rate policy (Google SRE multi-window):

- **Fast burn (2% budget in 1h):** page immediately; freeze rollouts.
- **Medium burn (5% budget in 6h):** page during business hours; halt canary.
- **Slow burn (10% budget in 3 days):** ticket; prioritize reliability work.

Packet-delivery and update budgets use the same percentages over their stated windows.
Fail-closed and downgrade-protection targets have no budget: a single event blocks
release and triggers incident response.

## 4. Instrumentation requirements before any SLO is "live"

1. Emit the existing `aegis_v4_*` Prometheus metrics from every service.
2. Wrap request and packet paths with OpenTelemetry spans; propagate `trace_id` into
   the bounded `LogEvent` records already emitted by `core/v4/observability`.
3. Ensure secret redaction (`observability.Redact`) is applied to every log sink.
4. Define recording rules and dashboards per SLI above.
5. Alert on burn rate, not raw instantaneous errors.

This instrumentation is **not yet deployed or measured**. The metric names exist; the
dashboards, recording rules, and OpenTelemetry exporters do not.

## 5. Canary / progressive release

Adopt a staged rollout for every control-plane, relay, router-agent, and update change:

1. **Build and sign.** Produce reproducible artifacts and sign them with Sigstore
   Cosign; publish the signature and digest.
2. **Verify before deploy.** Deployment tooling verifies the Cosign signature and the
   artifact digest against the signed manifest.
3. **Canary (1–5% of sessions/nodes).** Compare canary vs baseline for the SLIs above.
   Hold for a minimum observation window long enough to cover a p95 request cycle.
4. **Progressive promotion (25% → 50% → 100%).** Advance only if burn rate stays within
   budget and no hard-target event occurs.
5. **Automatic halt.** Any hard-target event, fast-burn alert, or canary regression halts
   promotion and starts the rollback procedure.

Grafana k6 load gates (to be run in CI/staging, thresholds are proposals):

| Scenario | Threshold |
|---|---|
| Control-plane mixed read/write | p95 < 300 ms, error rate < 1% |
| Relay join churn | join success ≥ 99%, no goroutine/session leak |
| Router-agent datagram forwarding | no packet-boundary loss; denied-spoof count ≥ expected |
| Gateway fail-closed | zero forwarded packets after upstream disconnect |

No k6 campaign has been executed. Thresholds must be confirmed against a real
environment before they gate releases.

## 6. Rollback runbook

### 6.1 Control plane / relay

1. Stop promotion; announce incident channel and severity.
2. Re-deploy the previous signed image by digest; verify Cosign signature first.
3. Confirm health: enrollment/status endpoints return expected codes; relay joins
   succeed; error-budget burn returns to baseline.
4. Preserve logs, metrics snapshots, and the failing digest for post-incident review.

### 6.2 Router agent and package

1. Trigger `provisioning` rollback to the recorded backup ID; confirm
   `Result.RolledBack` and that `FailureStage` is captured.
2. Restore the previous package and sequence state from the signed backup.
3. Verify the agent health (`RouterDeviceID`, firewall ready, TUN present) before
   re-enabling sessions.
4. If rollback itself fails, keep the router fail-closed and escalate; do **not** leave
   the WAN forwarding unguarded.

Note: the update verifier intentionally does not advance sequence state. The installer
must commit the artifact atomically and only then `RecordSequence`. A stale lock
(`<state>.lock`) requires operator removal after confirming no install is in flight.

### 6.3 Portable gateway

1. On egress-verification failure or upstream loss, confirm fail-closed is active
   (`ForwardingAllowed` false for every downstream client, hotspot start refused).
2. Restore the upstream tunnel, then re-run home-egress verification before re-enabling
   forwarding.
3. If fail-closed cannot be confirmed, instruct users to disable hotspot/tethering.

### 6.4 Rollback decision matrix

| Signal | Action |
|---|---|
| Hard-target event (leak or downgrade) | Immediate rollback, page on-call |
| Fast burn (>2% budget/hour) | Rollback or halt canary, page |
| Canary regression on any SLI | Halt promotion, investigate |
| Medium/slow burn | Halt promotion, ticket, continue monitoring |

## 7. Incident response checklist

1. Declare severity and open an incident channel.
2. Capture the failing artifact digest, trace IDs, and relevant metrics.
3. Apply the narrowest mitigation (halt canary, rollback service, fail closed gateway).
4. Protect owner data: rotate any exposed token or key; revoke affected devices.
5. Record timeline, impact, and error-budget consumption.
6. Follow up with a blameless post-incident review and concrete action items.

## 8. Known gaps (must be closed before operating)

- No live SLO measurement, dashboard, or recording rules exist.
- No OpenTelemetry exporter is wired into the services.
- No Cosign signing/verification is configured in the release pipeline.
- No k6 load thresholds have been run.
- No 24–72h soak or chaos campaign has been executed.
- No paging/on-call integration exists.
- No measured rollback drill on physical hardware.

All items above are **NOT TESTED**. This runbook describes intended operations for an
experimental system and does not constitute production readiness.
