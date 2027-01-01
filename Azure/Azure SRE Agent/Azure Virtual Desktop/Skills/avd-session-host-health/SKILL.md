---
name: avd-session-host-health
description: >
  investigate azure virtual desktop session host availability, agent health,
  registration, heartbeat freshness, vm power state, drain mode and host-pool
  capacity using scoped monitor kql and read-only arm checks. use for unhealthy,
  unavailable, unregistered, shutdown or stale avd session hosts in the sre
  agent's managed resources; not for broad connection or fslogix incidents.
---

# AVD Session Host Health

**Version: 1.0.0**

## Scope (mandatory)

Diagnose **current and historical** host health by **read-only** ARM and scoped KQL. Resolve SRE Agent **Managed Resources** allowlist (approved subscription IDs, RGs, pool and dependency IDs); names, RBAC reach and architecture do **not** grant access. No subscription-wide discovery. Stop and ask if scope is unknown. Resolve exact pool ID `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.DesktopVirtualization/hostPools/{pool}`; ARG must filter approved subscription/RG and exact resource IDs. List only that pool's hosts; query Compute VMs only if **independently approved**. Restrict every AVD KQL source/union branch to exact `_ResourceId` and `[T0,T1)` UTC. Discover Log Analytics workspace from **pool Diagnostic Settings**: `workspaceId` is an ARM ID, not query Customer ID; shared workspace does not expand authorization. Non-AVD queries require independently approved resource/time scope. **Before diagnostics**, report managed scope, exact pool ID, workspace and UTC window (ask for history window or explicitly label bounded recent triage). Current ARM snapshot ≠ historical incident state.

Consult available `AVD-Architecture.md`, `AVD-Operations.md`, `AVD-FSLogix.md`, `AVD-Escalation.md`; documentation is expected state/handoff, **not live evidence**; report missing references. Defer deep connections, FSLogix, autoscale, network, image and performance to specialized skills/owners without scope expansion.

## Tools and evidence audit

Discover callable schemas. Prefer authorized `system-mcp-monitor_monitor_workspace_log_query` for KQL, `system-mcp-monitor_monitor_resource_log_query` if permitted, and Monitor workspace/table list and `system-mcp-monitor_monitor_activitylog_list`. Tool names vary. Never use log search or `RunAzCliReadCommands` to circumvent blocked KQL. Run core KQL in **main session**, not solely subagents. Supply required subscription ID, matching table selector, UTC range and tool lookback; inspect pagination/truncation. Record exact GET/KQL, tool, scope, UTC, rows, status, errors, and caller identity only if attested. `Monitor MCP authentication identity: unverified` absent proof; ARM identity is not proof. Loading this skill is not proof of automatic selection. Distinguish `Query failed`, `Access denied`, `Table absent`, `Truncated`, `Not executed` from successful `0 events`.

## Investigation procedure

1. **ARM baseline:** Read pool `hostPoolType`, `loadBalancerType`, `maxSessionLimit`, `startVMOnConnect`, provisioning state and nonsecret registration information; enumerate **all pages** of child session hosts (including empty). For each host record observation UTC, exact ARM ID/FQDN, `properties.resourceId` VM, `status`, `statusTimestamp`, `lastHeartBeat`, `allowNewSession`, `sessions`, `agentVersion`, `sxSStackVersion`, `updateState`/time/error and `sessionHostHealthCheckResults` (test, result, message/code, `lastHealthCheckDateTime`). Missing field = unknown; mask tokens. GET each **separately managed** VM plus `instanceView` for `PowerState/running|stopped|deallocated` and provisioning; unapproved VM = power not verified, never broad hostname lookup.
2. **Current eligibility:** One matrix row per host: broker status, VM power, drain, sessions/limit, agent and SxS, registration, heartbeat/check freshness. `Available` is broker health, **not** spare capacity or user-login success. `Unavailable` can be off **or** fail fatal checks; `Shutdown` can be planned; `Needs Assistance` may admit sessions; upgrade failure is not necessarily outage. `allowNewSession=false` blocks **new** sessions, not necessarily reconnects. For **pooled** pools, known currently eligible requires running VM, new-session-eligible AVD state, `allowNewSession=true` and `sessions < maxSessionLimit` where applicable; unknown inputs => unknown eligibility. Do not apply pooled slot arithmetic to **personal** pools or unknown limits. `startVMOnConnect=true` does not make an off VM currently available. Count distinct hosts, and separate overlapping power/drain/status categories; capacity risk ≠ measured impact.
3. **Historical telemetry:** GET pool Diagnostic Settings and verify enabled categories, workspace, schema and scoped counts/first/last data; table catalog ≠ ingestion, `take 5` ≠ total. Prefer `WVDAgentHealthStatus`, `WVDHostRegistrations`, optionally `WVDErrors`, `WVDSessionHostManagement`, `WVDConnections`. Compare `TimeGenerated`, `StatusTimeStamp`, `LastHeartBeat` and ARM heartbeat separately at observation UTC; no undocumented heartbeat SLA and sparse health-change records ≠ outage. Inspect dynamic health-check payload **and date**; preincident domain/SxS/URL/IMDS/monitor checks do not prove incident-time health. Registration table records activity, **not success**; corroborate with ARM, errors and later host activity. Compare versions without assigning cause.
4. **Timeline/corroboration:** Read **managed exact-resource** Activity Logs for VM start/deallocate, host/pool writes/updates, results and initiators; optional session-host-management logs. Scaling-plan enabled ≠ cause. For recent empty logs, consider one bounded re-query after 5–10 minutes, noting both times (not an ingestion guarantee). User connections are corroboration only: group **nonempty `CorrelationId`** then `count()` for exact attempts, count blank IDs separately (`dcount()` approximate). `Started`/`Connected`/`Completed` are not 3 attempts, and `Completed`/user disconnect ≠ failure; `OnClientDisconnected` is not required to identify error. Do not assign host without verified ID or treat admin errors as failed users.
5. **Conclusion:** Separate incident vs current facts, root cause/confidence, hypotheses and missing evidence. If none confirmed, say **“No session-host health incident confirmed in scoped telemetry; root cause undetermined”**, not “all healthy”. Recommend read-only verification first. For proposed **external operator** changes only: expected outcome, impact, approval, original-state capture, rollback with active-session safety and validation. Execute **no change**.

## ARM GET checklist

Use approved GET/list/ARG or permitted `az rest --method get`, follow `nextLink`, encode host FQDN, verify supported API versions. VM ID must be separately managed. Activity Log via resource-filtered Monitor read. Never PUT/PATCH/POST/DELETE or VM actions.

```http
GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.DesktopVirtualization/hostPools/{pool}?api-version=2024-04-03
GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.DesktopVirtualization/hostPools/{pool}/sessionHosts?api-version=2026-04-16
GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.DesktopVirtualization/hostPools/{pool}/sessionHosts/{hostFqdn}?api-version=2026-04-16
GET https://management.azure.com{managedVmArmId}?api-version=2026-04-01
GET https://management.azure.com{managedVmArmId}/instanceView?api-version=2026-04-01
GET https://management.azure.com{poolArmId}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview
```

## KQL templates (run only for enabled, ingested, authorized tables)

Replace `HOST_POOL_ARM_ID`, `WINDOW_START_UTC`, `WINDOW_END_UTC` (ISO UTC, e.g. `2027-01-01T00:00:00Z`). Match the Monitor MCP table parameter to each KQL source; use the same pool/time predicates for **every** query and union branch. Queries using a different table must be individually authorized. Inspect real schema first, and rerun syntax/schema corrections without dropping filters. Use exact server-side aggregates; paging/truncation checks still apply.

**Q1: scoped ingestion count and freshness** (repeat with `WVDHostRegistrations`, `WVDErrors`, `WVDSessionHostManagement`, `WVDConnections` if available; change table selector too). Run each separately; success with zero rows is different from query failure.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDAgentHealthStatus
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| summarize EventRows=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
```

**Q2: last health observation per host and evidence age**. Documented `WVDAgentHealthStatus` columns include `SessionHostName`, `Status`, `StatusTimeStamp`, `LastHeartBeat` (datetime), `AgentVersion`, `SxSStackVersion`, `AllowNewSessions`, `ActiveSessions`, `InactiveSessions` (last three are strings), `SessionHostHealthCheckResult` (dynamic). No heartbeat age threshold is imposed.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDAgentHealthStatus
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| where isnotempty(SessionHostName)
| summarize arg_max(TimeGenerated, Status, StatusTimeStamp, LastHeartBeat,
    AgentVersion, SxSStackVersion, AllowNewSessions, ActiveSessions,
    InactiveSessions, SessionHostHealthCheckResult), RowCount=count() by SessionHostName
| extend RecordAgeMin=datetime_diff('minute', now(), TimeGenerated),
         HeartbeatAgeMin=datetime_diff('minute', now(), LastHeartBeat)
| order by SessionHostName asc
```

**Q3: incident-time status transitions.** Use Q2's pool/time filters, then `| project TimeGenerated, SessionHostName, Status, StatusTimeStamp, LastHeartBeat, AllowNewSessions | order by SessionHostName asc, TimeGenerated asc`. Compare adjacent host-specific status values; never conflate missing rows with downtime.

**Q4: health-check detail.** Q2 already returns dynamic `SessionHostHealthCheckResult`; inspect raw values per host/time. Only if it is an array, `mv-expand Check=SessionHostHealthCheckResult` on Q2's scoped source before interpreting verified nested fields. ARM's `sessionHostHealthCheckResults` has a different shape; check individual timestamps.

**Q5: registration activity**, *not* registration success. `WVDHostRegistrations` has no `IsSuccess` field.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDHostRegistrations
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| project TimeGenerated, SessionHostName, CorrelationId, SessionHostIPAddress,
          IsSessionHostPrivateLink
| order by TimeGenerated asc
```

**Q6: scoped errors** (classify only after inspecting type, context and IDs; no default user-failure interpretation).

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDErrors
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| project TimeGenerated, CorrelationId=tostring(CorrelationId),
          Code=tostring(column_ifexists('Code','')),
          ErrorType=tostring(column_ifexists('Type','')),
          Message=tostring(column_ifexists('Message',''))
| order by TimeGenerated asc
```

**Q7: data quality/exact host count.** For `WVDHostRegistrations`, use Q5's pool/time filter with `| summarize EventRows=count(), MissingIdRows=countif(isempty(CorrelationId)), MissingHostRows=countif(isempty(SessionHostName))`. For exact hosts in `WVDAgentHealthStatus`, use Q2's pool/time filter followed by `| where isnotempty(SessionHostName) | summarize by SessionHostName | count`. Count unknown host/IDs separately; registration IDs are not user attempts.

**Q8: corroborated connection IDs for one verified host**. Run only when `WVDConnections` is present; separate missing-ID count with a scoped countif. This does not substitute for connection investigation.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let Host='VERIFIED_HOST_FQDN';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDConnections
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| where SessionHostName =~ Host and isnotempty(CorrelationId)
| summarize States=make_set(State), LifecycleRows=count() by CorrelationId
| extend Connected=set_has_element(States,'Connected')
| summarize ExactObservedIds=count(), ConnectedIds=countif(Connected)
```

**Q9: optional provisioning/update events.** If `WVDSessionHostManagement` exists, apply Q1's exact pool/time filter and its table selector, project `TimeGenerated`, `CorrelationId`, `ProvisioningType`, `ProvisioningStatus`, `FromInstanceCount`, `ToInstanceCount`, `UpdateMethod`, `ClientType`; order by UTC time. Management evidence ≠ agent health.

**Failures:** Capture parser/tool error and correct through an *authorized* KQL path. Avoid aliases `kind`/`first` (observed KQL failures); prefer `EventKind`/`FirstSeen`. `WVDCheckpoints.SessionHostName` may be absent; do not depend on it without `column_ifexists()` or a scoped `WVDConnections` correlation. Distinguish `WVDErrors.Code` from nonexistent `ErrorCode` when schema says so. **Never** remove pool/time filters, use denied CLI KQL routes or count a failed query as zero.

## Guardrails

Never start/stop/restart/deallocate VMs; modify drain, users, agents, registration tokens, hosts, settings, permissions, network, scaling, FSLogix, or diagnostics. No VM RunCommand or state-changing tests, even for validation or on explicit repair requests. No access workarounds. Mask secrets. Only propose an approved external change workflow; **execute no writes**.

## Required report: 14 sections, in order

1. **Executive summary:** scoped result/confidence.
2. **Impact:** verified users/business effects versus potential capacity risk.
3. **Affected resources:** managed IDs, workspace, **all hosts** in ARM/agent/VM/drain/capacity matrix.
4. **UTC timeline:** status, health check, heartbeat, registration, power/activity, event vs observation time.
5. **Queries and ARM GETs:** exact requests, tools, IDs, UTC, rows/status/errors/truncation/corrections.
6. **Confirmed facts:** distinct inventory/status/capacity, registration/freshness and Monitor MCP identity verified/unknown.
7. **Root cause/confidence**, or `Undetermined`.
8. **Alternative hypotheses** and conflicts.
9. **Missing telemetry/permissions** and stale checks.
10. **Recommended remediation:** read-only first, proposed change outcome/impact.
11. **Approval:** none for reads; external operator changes require approval.
12. **Rollback:** `Not applicable: no changes performed`; describe recovery for proposed changes.
13. **Validation:** authorized read-only ARM/KQL rechecks; no logon or repair tests.
14. **Escalation:** owner, trigger, UTC scope, evidence per escalation reference.

**Example (hypothetical):** Pooled hosts: A `Available`/VM running/new sessions allowed/below limit; B `Shutdown`/deallocated; C `Available`/drained. With current corroboration report **1 known eligible, 1 powered-off, 1 drained**, **not** 3 failed connections. An old check cannot prove past health; do not modify hosts.



