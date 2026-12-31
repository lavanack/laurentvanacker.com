---
name: avd-connection-investigation
description: >
  Investigates Azure Virtual Desktop connection failures,
  authentication issues, unavailable session hosts,
  network degradation and AVD agent health.
---

# AVD Connection Investigation

## Objective

Identify the root cause of Azure Virtual Desktop
connection failures using live Azure telemetry
and approved operational procedures.

## Investigation scope

- Restrict all investigations to the resource groups
  explicitly associated with this SRE Agent as
  managed resources.

- Use AVD-Architecture.md to identify the expected
  host pools and their dependencies.

- Treat the documented architecture as expected
  configuration, not live evidence.

- Never perform subscription-wide AVD discovery
  without explicit user approval.

- Always filter Azure Resource Graph queries by
  the approved subscription IDs and resource groups.

- Restrict Log Analytics queries to the relevant
  host pool Resource IDs, especially when workspaces
  are shared.

- Do not investigate unrelated AVD environments,
  even if the managed identity has permission
  to access them.

- If the investigation scope cannot be established,
  ask the user before continuing.

- Report the selected investigation scope before
  executing any diagnostic query.

## Knowledge sources

Consult the following documents when relevant:

- AVD-Architecture.md
- AVD-Operations.md
- AVD-FSLogix.md
- AVD-Escalation.md

Treat these documents as expected configuration,
not as evidence of the current resource state.

## Investigation procedure

### Step 1 - Identify the incident scope

Determine:

- Affected users
- Affected host pools
- Affected session hosts
- Investigation time range in UTC
- Error messages
- Correlation IDs
- Business impact

### Step 2 - Validate telemetry

Discover the available Log Analytics workspaces.

Verify that the required tables exist and contain
recent data before executing queries.

Report missing tables and inaccessible resources.

### Step 3 - Investigate connections

Query the available AVD diagnostic tables:

- WVDConnections
- WVDErrors
- WVDCheckpoints

Correlate events using CorrelationId when available.

Identify successful and unsuccessful connections.

Do not count individual connection lifecycle events
as separate connection attempts.

### Step 4 - Investigate session hosts

Check:

- VM power state
- AVD session host status
- Host registration
- AVD agent health
- Drain mode
- Active and disconnected sessions
- Maximum session limit
- Remaining host pool capacity

### Step 5 - Investigate dependencies

Check available evidence for:

- Microsoft Entra ID authentication
- Active Directory
- Conditional Access
- DNS
- Network connectivity
- RDP transport
- FSLogix
- Azure Files
- Azure Service Health

### Step 6 - Establish the root cause

Separate:

- Confirmed facts
- Probable root cause
- Alternative hypotheses
- Missing evidence

Do not claim that an issue is confirmed
unless supported by observed evidence.

### Step 7 - Recommend remediation

Prioritize read-only verification.

For each proposed change provide:

- Expected outcome
- User impact
- Required approval
- Rollback procedure
- Validation steps

## Guardrails

Never automatically:

- Restart a session host
- Log off users
- Modify drain mode
- Modify a scaling plan
- Change network or identity configuration
- Delete or modify an FSLogix container

## Required output

1. Executive summary
2. User and business impact
3. Affected resources
4. Incident timeline in UTC
5. Queries executed
6. Confirmed facts
7. Root cause and confidence level
8. Alternative hypotheses
9. Missing telemetry
10. Recommended remediation
11. Approval requirements
12. Rollback procedure
13. Validation steps
14. Escalation recommendation