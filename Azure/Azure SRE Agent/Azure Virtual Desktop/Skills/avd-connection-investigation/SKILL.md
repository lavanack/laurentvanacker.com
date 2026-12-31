---
name: avd-connection-investigation
description: >
  investigate azure virtual desktop connection failures, authentication issues,
  unavailable session hosts, network degradation, avd agent health, scaling,
  rdp transport, and fslogix dependencies using scoped live telemetry.
  use for avd connectivity incidents, failed user logons, or host-pool connection
  health investigations. prioritize authorized monitor mcp and read-only checks.
---

# AVD Connection Investigation

**Version: 1.1.0**

## Objective and scope

Identify root causes of AVD connection failures using live Azure telemetry and approved operational procedures. This skill is **strictly read-only**.

- Restrict investigation to subscriptions and resource groups explicitly associated with this SRE Agent as **managed resources**. Read the authorized allowlist; never infer it from naming or broad RBAC. Filter ARG by those exact subscriptions/RGs and identify target host pool by its **full ARM Resource ID**. Do not inspect unrelated environments or perform subscription-wide discovery without explicit approval. Approval alone never permits use of a prohibited tool.
- Restrict **every** Log Analytics source query by the host pool's exact `_ResourceId` and incident UTC window, especially in shared workspaces; use separately verified IDs for dependency queries. A diagnostic destination in another RG is not permission to inspect that workspace's unrelated data. If the destination is not authorized/queryable, report the gap rather than expanding scope.
- If scope cannot be established, ask the user. **Before diagnostics**, report managed subscription IDs/RGs, target host-pool ARM ID, authorized telemetry workspace, and UTC range.
- Consult `AVD-Architecture.md` (expected topology), `AVD-Operations.md` (operations/scaling), `AVD-FSLogix.md` (profiles/storage), `AVD-Escalation.md` (handoffs). These are **expected configuration**, not live evidence; report unavailable references.

## Tool priority and integrity

Discover currently callable tool schemas first. Prefer the `system-mcp-monitor` **Monitor MCP** connector; these exact observed names are not guaranteed to remain exposed:

- Workspace/tables: `system-mcp-monitor_monitor_workspace_list`, `system-mcp-monitor_monitor_table_list`, `system-mcp-monitor_monitor_table_type_list`.
- KQL: `system-mcp-monitor_monitor_workspace_log_query` (**primary**), `system-mcp-monitor_monitor_resource_log_query` (authorized resource-scoped alternative); `system-mcp-monitor_monitor_workspace_log_search` only for supported Basic/Auxiliary log search.
- Metrics: `system-mcp-monitor_monitor_metrics_definitions`, `system-mcp-monitor_monitor_metrics_query`, `system-mcp-monitor_monitor_metrics_batchquery`.
- Changes/history: `system-mcp-monitor_monitor_activitylog_list` (**read-only**).

Use authorized ARM/ARG/VM/Diagnostic Settings reads. `RunAzCliReadCommands` is for permitted ARM inventory, **not** forbidden KQL. Missing scaling CLI command: use an **authorized ARM GET** or report the gap. A configured connector may have no callable KQL. If no authorized KQL path, report **Not executed / row count unknown**; never bypass restrictions.

Run essential table discovery, KQL, correlation and exact counts in the **main session**: subagents may lack KQL. Log tool/connector/workspace/scope/time/query/status/rows/error/limits. ARM identity or `monitor-client` label is **not** MCP query identity proof; report **`Monitor MCP authentication identity: unverified`** unless directly verified. Skill-file loading does not prove automatic routing.

## Procedure

### 1. Incident and discovery

Determine users/hosts, UTC interval, errors, correlations and impact. Discover `Microsoft.DesktopVirtualization/hostPools`, hosts and exact ARM IDs in managed RGs. Read **host-pool Diagnostic Settings**, enabled categories and `workspaceId` (**ARM ID**, distinct from CustomerId); resolve workspace and its permitted query ID. Workspace may be in another RG.

Discover `WVDConnections`, `WVDErrors`, `WVDCheckpoints` and optional `WVDAgentHealthStatus`. Check schema, scoped counts, min/max `TimeGenerated`, ingestion freshness and categories; **catalog ≠ ingestion**. Scope samples to inspect fields (`take 5` ≠ totals). Cover full UTC window in tool parameters; check selector, pagination/truncation. **Missing telemetry ≠ no incident**, particularly pre-AVD failures.

### 2. Connection classification and exact counts

Correlate same-window/pool records by **nonempty `CorrelationId`**. Lifecycle `Started`/`Connected`/`Completed` rows are not separate attempts; user disconnect ≠ failure. Inspect error code/type/message, time and operation; administrative failures ≠ user failures. Error-only IDs are **unattributed** without corroboration; report missing IDs. Check schema (`Code` observed, not `ErrorCode`).

Assign exactly one of four labels **per verified attempt**:

- `ConnectedNoRecordedError`: `Connected`, with no recorded **connection-related** error linked.
- `ConnectedWithRecordedErrors`: `Connected`, with linked **connection-related** error(s); may still succeed.
- `NotConnectedWithErrorEvidence`: no `Connected`, with verified error evidence from that attempt.
- `IncompleteOrUnknown`: no established success or attributable error, or insufficient evidence.

Group to **one row per `CorrelationId`**, then `count()`/`countif()` rows for **exact** counts; `dcount()` is approximate. Keep connection lifecycle rows, checkpoints, relevant and administrative error rows, error-only IDs and missing-ID events distinct. Label counts **observed in scoped telemetry**, not all attempted connections.

### 3. Session hosts, scaling, dependencies

Check incident-time/current VM power, registration/agent health, `AllowNewSessions`, sessions, host limits, load balance and capacity. Compare `WVDAgentHealthStatus.TimeGenerated` and `LastHeartBeat` ages; stale heartbeat belies later `Available` status. Historical domain/URL checks prove only their timestamp.

Inspect **Scaling Plans** (assignment, schedules/time zone, phases/capacity, activity) separately from **Start VM on Connect** (setting and startups); cross-check VM actions with Activity Logs. Neither powered-off hosts nor plan enablement proves failed sessions or scaling causality.

Check incident-time Entra sign-ins, AD, Conditional Access, DNS, client/feed, network, Service Health. **FSLogix:** correlate `ProfileLoggedOn`/mount/SMB events with Azure Files availability, IOPS, latency, throttling; aggregates do not prove individual mount. **RDP Shortpath:** fallback to gateway followed by `Connected`/`ShellReady` ≠ failure. Retry Service Health OData errors only with permitted read; else **not verified**.

### 4. Assessment and remediation

Separate confirmed facts, probable root cause, alternative hypotheses and missing evidence with confidence. If no failure is captured, say **“No connection failure confirmed in scoped telemetry; root cause undetermined”**, not “all users succeeded.” Do not infer impact, sign-in outcomes, or a scaling failure from absent data.

Prioritize **read-only** checks. For any proposed change explain expected outcome, user impact, **required approval**, prior state, rollback safety and validation; **do not execute** the change. Use `AVD-Escalation.md` for routing. Read-only checks need no change approval or rollback.

## Reusable KQL templates

Replace `HOST_POOL_ARM_ID`, `WINDOW_START_UTC`, `WINDOW_END_UTC` with verified values (`2026-01-01T00:00:00Z` illustrates format only). Use Monitor KQL, correct tool table/time parameters, server-side counts; **retain pool and UTC filters in every branch**.

**Q1 — ingestion/freshness:** Run separately for each available AVD table, replacing `WVDConnections` and the tool's table parameter; zero event rows is valid only when query succeeded.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDConnections
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| summarize EventRows=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
```

**Q2 — scoped error review:** Inspect a scoped raw sample to verify schema, then inspect relevant error events before deciding whether each was a user connection or management failure. Empty defaults mean **unknown field**, not no error.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDErrors
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| project TimeGenerated, CorrelationId,
          Code=tostring(column_ifexists('Code','')),
          ErrorType=tostring(column_ifexists('Type','')),
          Details=tostring(column_ifexists('Message','')),
          UserObserved=tostring(column_ifexists('UserName',''))
| order by TimeGenerated asc
```

**Q3 — one row per nonempty correlation (evidence inventory, not final error attribution):** Use only if all three tables exist; when one is absent, explicitly label any **partial** authorized correlation. `ErrorRows` includes unclassified administrative errors. Error-only IDs require attribution before counting them as attempts.

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
let C=WVDConnections
 | where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
 | project CorrelationId=tostring(CorrelationId), TimeGenerated,
           EventKind='Connection', EventValue=tostring(State);
let E=WVDErrors
 | where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
 | project CorrelationId=tostring(CorrelationId), TimeGenerated,
           EventKind='Error', EventValue=tostring(column_ifexists('Code',''));
let P=WVDCheckpoints
 | where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
 | project CorrelationId=tostring(CorrelationId), TimeGenerated,
           EventKind='Checkpoint', EventValue=tostring(column_ifexists('Name',''));
union C,E,P
| where isnotempty(CorrelationId)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
            LifecycleRows=countif(EventKind=='Connection'),
            ErrorRows=countif(EventKind=='Error'),
            CheckpointRows=countif(EventKind=='Checkpoint'),
            States=make_set_if(EventValue,EventKind=='Connection') by CorrelationId
| extend ReachedConnected=set_has_element(States,'Connected'),
         ErrorOnlyNeedsAttribution=(LifecycleRows==0 and CheckpointRows==0)
| order by FirstSeen asc
```

**Q4 — exact aggregation:** Aggregate Q3 **before its final order** with `| summarize CandidateIds=countif(not(ErrorOnlyNeedsAttribution)), ErrorOnlyIds=countif(ErrorOnlyNeedsAttribution), ConnectedIds=countif(ReachedConnected and not(ErrorOnlyNeedsAttribution))`. After vetting all errors and verifying attempts, assign `Outcome` using the four labels and `| summarize ExactAttempts=count(), ConnectedNoRecordedError=countif(Outcome=='ConnectedNoRecordedError'), ConnectedWithRecordedErrors=countif(Outcome=='ConnectedWithRecordedErrors'), NotConnectedWithErrorEvidence=countif(Outcome=='NotConnectedWithErrorEvidence'), IncompleteOrUnknown=countif(Outcome=='IncompleteOrUnknown')`. Never classify from unreviewed `ErrorRows`.

For missing IDs, reuse **Q3's scoped `C`, `E`, `P` definitions** and replace Q3's union pipeline with:

```kusto
union C,E,P
| summarize EventRows=count(), MissingIdRows=countif(isempty(CorrelationId)) by EventKind
| order by EventKind asc
```

**Q5 — heartbeat freshness** (only when table present; validate `LastHeartBeat` type, or omit heartbeat derivation and mark unknown):

```kusto
let PoolId='HOST_POOL_ARM_ID';
let T0=datetime(WINDOW_START_UTC);
let T1=datetime(WINDOW_END_UTC);
WVDAgentHealthStatus
| where TimeGenerated >= T0 and TimeGenerated < T1 and _ResourceId =~ PoolId
| extend Host=tostring(column_ifexists('SessionHostName','')),
         Health=tostring(column_ifexists('Status','')),
         Heartbeat=todatetime(column_ifexists('LastHeartBeat',''))
| summarize arg_max(TimeGenerated,Health,Heartbeat), Rows=count() by Host
| extend RecordAgeMinutes=datetime_diff('minute',now(),TimeGenerated),
         HeartbeatAgeMinutes=datetime_diff('minute',now(),Heartbeat)
```

**KQL failures/fallbacks:** Avoid aliases `first` and `kind` (observed parser errors); use `FirstSeen`, `EventKind`. Inspect schema if `ErrorCode` projection fails; `Code` worked in observed `WVDErrors`. Capture exact error, fix syntax/schema/tool parameters and retry only through an authorized KQL path; **never** remove scope filters, bypass CLI restrictions, or treat failed queries as zero events. If a table is inaccessible, report incomplete coverage.

## Guardrails

Never automatically restart hosts, log off users, change drain mode/scaling plans/Start VM on Connect, start or deallocate VMs, change network/identity/RBAC/diagnostic settings, or delete/modify an FSLogix container or storage. **No writes or authorization workarounds** under this skill. For separately proposed operator changes, specify explicit approval, expected outcome, user impact, original configuration, rollback (including active-session safety) and validation. Distinguish `Not executed`, `Access denied`, `Query failed`, `Truncated`, `No telemetry`, and `0 observed events`. Do not reveal secrets.

## Required output

Return these **14 sections in order**, with evidence, UTC times, exact identifiers, and explicit `Not verified`/`Not applicable` where needed:

1. Executive summary (scope, findings, confidence).
2. User and business impact (observed versus unobserved attempts).
3. Affected resources (managed scope, exact host-pool ARM ID, session hosts, workspace).
4. Incident timeline in UTC (connections, checkpoints, errors, VM/host/activity; event vs observation time).
5. Queries executed (exact queries, connector/tool, workspace/table, scope/time, execution status/errors, row counts, limits/corrections).
6. Confirmed facts (exact per-ID counts, four classifications, excluded admin errors, missing/error-only IDs, ingestion/heartbeat freshness, verified or unknown MCP identity).
7. Root cause and confidence level.
8. Alternative hypotheses and contrary evidence.
9. Missing telemetry, inaccessible sources and client evidence.
10. Recommended remediation (read-only first, proposed change impact/outcome).
11. Approval requirements (or no change approval needed).
12. Rollback procedure (or `Not applicable`).
13. Validation steps (user connection, counts, capacity/health, profiles and transport as relevant).
14. Escalation recommendation (owner/evidence per `AVD-Escalation.md`).

**Example:** `Started`, `Connected`, `Completed` sharing one `CorrelationId` = **one** observed attempt; with no related connection error it is `ConnectedNoRecordedError`. Shortpath fallback followed by gateway connection and `ShellReady` is **not** a connection failure. A failed administrative pool deletion is **not** a second failed user attempt. Report “no failure confirmed in scoped telemetry,” never “no failures occurred.”
