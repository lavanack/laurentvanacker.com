# Azure Virtual Desktop on Azure Local with Microsoft Entra-joined session hosts

These PowerShell samples demonstrate how to prepare Azure Virtual Desktop (AVD)
resources for Microsoft Entra-joined Azure Local virtual machines.

> **Lab use only.** The scripts are illustrative samples, provided as-is and not
> intended for production deployment. They create billable Azure resources,
> update Azure Local VM resources, install extensions, and create Azure RBAC
> assignments. Review the
> [Microsoft deployment guidance](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid)
> and validate all platform, operating system, licensing, networking, identity,
> and permissions requirements before use.

## Scripts

| Script | Purpose |
| --- | --- |
| [New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1) | Creates Azure resources for a pooled host pool. |
| [New-AzAvdLocalEntraIDPersonalHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPersonalHostPoolSetup.ps1) | Creates Azure resources for a personal host pool with persistent assignment. |
| [New-AzAvdLocalEntraIDOnBoarding.ps1](./New-AzAvdLocalEntraIDOnBoarding.ps1) | Discovers existing Azure Local VMs and requests the Microsoft Entra and AVD onboarding operations. |

The setup scripts create AVD resources; they do not create or onboard Azure
Local VMs. The onboarding script discovers and updates existing VMs.

All scripts execute their main workflow when run or dot-sourced. They do not
expose deployment settings as script parameters. Review the values in the main
section of each file before execution, and do not dot-source a script merely to
load its functions.

## Prerequisites

### Management workstation

- Windows PowerShell 5.1 or later for onboarding, including `Out-GridView`.
- An interactive Azure sign-in and access to the intended tenant and subscription.
- HTTPS access to Azure and `raw.githubusercontent.com`.
- The modules required by the selected scripts:

| Module | Used for |
| --- | --- |
| `Az.Accounts` | Authentication, Azure context, access tokens, and REST requests |
| `Az.Resources` | Resource groups, provider registration, Microsoft Entra lookups, and Azure RBAC |
| `Az.DesktopVirtualization` | Host pools, application groups, desktops, workspaces, and registration tokens |
| `Az.Monitor` | Diagnostic settings |
| `Az.OperationalInsights` | Log Analytics workspaces |
| `Az.StackHCIVM` | Azure Stack HCI VM resource updates |
| `Az.ConnectedMachine` | Connected-machine extension creation and retrieval |

The setup scripts declare their Az module dependencies with `#Requires`.
Onboarding requires PowerShell 5.1 or later and relies on the modules available
in the current session.

### Azure environment and permissions

- An operational Azure Local deployment with existing, supported Windows VMs
  represented by Arc-enabled machines.
- A guest operating system and Azure Local configuration that satisfy Microsoft
  Entra join and Azure Virtual Desktop requirements.
- An existing, uniquely named Microsoft Entra group for session-host users.
  The sample default is `AVD Users`.
- Permissions to register resource providers, create resources, read Microsoft
  Entra users and groups, update Azure Local VM resources, manage connected-machine
  extensions, manage AVD registration information, and create role assignments
  at the required scopes.

The setup scripts request provider registration for
`Microsoft.DesktopVirtualization`, `Microsoft.HybridCompute`, and
`Microsoft.HybridConnectivity`.

## Configuration

### Choose a host pool type

Run one setup script:

- **Pooled:** [New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1)
  creates a host pool with `BreadthFirst` load balancing.
- **Personal:** [New-AzAvdLocalEntraIDPersonalHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPersonalHostPoolSetup.ps1)
  creates a host pool with `Persistent` assignment.

Both scripts create:

- A host pool resource group and a VM resource group.
- A pooled or personal host pool with a system-assigned managed identity.
- A desktop application group and Azure Virtual Desktop workspace.
- A pay-as-you-go Log Analytics workspace.
- All-logs diagnostic settings for the host pool, application group, and workspace.
- The sample Azure RBAC assignments described below.

The setup scripts obtain resource prefixes and Azure region abbreviations from
Azure Naming Tool JSON files at runtime. Each run chooses random names and does
not update an existing deployment. The default location is `centralus`.

To change the location or Microsoft Entra group in a setup script, edit the
final parameters hashtable:

```powershell
$Parameters = @{
    Location         = 'centralus'
    EntraIDGroupName = 'AVD Users'
    Verbose          = $true
}
New-AzAvdLocalEntraIDPooledHostPoolSetup @Parameters
```

Use the corresponding setup function name for the personal-host-pool script.
`Location` and `EntraIDGroupName` are function parameters, not top-level script
parameters.

### Configure onboarding

Before running [New-AzAvdLocalEntraIDOnBoarding.ps1](./New-AzAvdLocalEntraIDOnBoarding.ps1),
replace the sample resource group patterns in the main section:

```powershell
$AzureLocalResourceGroupName = 'rg-az-local-*'
$HostPoolResourceGroupName = 'rg-avdhp-*-ei-azlocal-demo-*'
```

The Azure Local resource group must contain the existing Arc-enabled VM
resources. The host pool resource group must contain the host pool created by
the setup script.

An exact host pool resource group name is safer than a wildcard. Wildcards can
match several resource groups or host pools and can collect role assignments
from unintended application groups. The script prompts for a resource group
and host pool only when multiple matches are returned.

## Deployment walkthrough

### 1. Select the Azure context

Open Windows PowerShell in this directory and explicitly select the tenant and
subscription:

```powershell
Connect-AzAccount -Tenant '<tenant-id>'
Set-AzContext -Subscription '<subscription-id>'
Get-AzContext
```

Verify the active subscription again before each script. The setup scripts
prompt for sign-in only if they cannot obtain an access token. Onboarding does
not have a sign-in block and does not switch subscriptions.

### 2. Create the host pool and AVD resources

Run one setup script after reviewing its configuration:

```powershell
& '.\New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1'
```

or:

```powershell
& '.\New-AzAvdLocalEntraIDPersonalHostPoolSetup.ps1'
```

The setup scripts configure these Azure resources and assignments:

| Item | Configuration |
| --- | --- |
| Host pool | Pooled/breadth-first or personal/persistent assignment |
| Microsoft Entra RDP authentication | `enablerdsaadauth:i:1` |
| Start VM on connect | Enabled |
| Redirection | COM port, location, printer, drive, and USB redirection disabled |
| Registration expiration | One day from the setup request |
| Host pool identity | System-assigned managed identity |
| Diagnostics | `allLogs` sent to Log Analytics |

The Azure RBAC assignments are:

| Principal | Role | Scope |
| --- | --- | --- |
| Signed-in user | Desktop Virtualization Contributor | Host pool resource group |
| Host pool managed identity | Reader | Newly created VM resource group |
| Microsoft Entra group | Desktop Virtualization User | Desktop application group |
| Microsoft Entra group | Virtual Machine User Login | Newly created VM resource group |

If the configured group is missing, desktop access falls back to the signed-in
user. VM sign-in access still requires a resolvable group and has no equivalent
fallback.

Record the actual host pool and resource group names. The setup scripts return
the created host pool and store it in a variable in the main section.

### 3. Onboard existing Azure Local VMs

After verifying the Azure context and resource group names, run:

```powershell
& '.\New-AzAvdLocalEntraIDOnBoarding.ps1' -Verbose
```

The onboarding workflow:

1. Finds host pools and application groups in the configured host pool resource group.
2. Collects principals that have `Desktop Virtualization User` on referenced application groups.
3. Finds Arc-enabled Azure Local VMs in the configured Azure Local resource group.
4. Opens `Out-GridView` for machine selection.
5. Updates each selected Azure Local VM to provision `ProvisionVMAgent`.
6. Creates the `Microsoft.Azure.ActiveDirectory/AADLoginForWindows` Arc extension.
7. Creates a one-day AVD registration token for the selected host pool.
8. Creates the `Microsoft.AzureVirtualDesktop/CloudDeviceExtension` Arc extension.
9. Opens the host pool in the Azure portal.
10. Assigns `Virtual Machine User Login` at resource group scope to collected principals.

The CloudDevice extension uses `isCloudDevice = $false`, because these are Azure
Local VMs rather than Azure cloud VMs. This setting is not a health or join
verification result.

The sign-in role assignment is at resource group scope, not individual VM scope.
It can grant access to other eligible VMs in the affected Azure Local VM resource
groups.

## Validation

The scripts do not perform a complete end-to-end health check. Independently
verify:

- The expected host pool, desktop application group, workspace, and diagnostic
  settings exist in the intended subscription.
- The Arc-enabled machines and VM agent are healthy.
- The `AADLoginForWindows` and CloudDevice extensions report successful provisioning.
- Guest Microsoft Entra join is complete and `dsregcmd /status` reports the expected
  tenant and join state.
- Session hosts appear in the correct host pool and reach the expected availability state.
- Desktop access and VM login permissions include the intended principals.
- A member of the configured group can see and launch the published desktop.

Check extension state from the management workstation:

```powershell
Get-AzConnectedMachineExtension `
    -ResourceGroupName '<azure-local-resource-group>' `
    -MachineName '<selected-vm-name>'

Get-AzWvdSessionHost `
    -ResourceGroupName '<host-pool-resource-group>' `
    -HostPoolName '<host-pool-name>'
```

Returned extension objects and a successfully opened Azure portal page do not
prove guest Entra join or end-to-end AVD connectivity.

## Important limitations

- **No reconciliation or rollback:** reruns can create new randomly named setup
  resources and repeat updates, extension requests, role assignments, and
  registration-token issuance.
- **No readiness polling:** onboarding does not wait for VM agent readiness,
  Microsoft Entra join, or session-host availability.
- **Role-assignment retries:** setup and onboarding retry role assignments every
  30 seconds without a timeout and suppress creation errors. Interrupt execution
  and inspect Azure activity logs and permissions if progress stops.
- **Incomplete VM discovery:** VM instance lookup errors are silently skipped.
  An empty or partial grid may not mean that no VMs exist.
- **Host pool principal timing:** onboarding collects desktop principals before
  interactively selecting a host pool. In a shared resource group, review the
  discovered assignments carefully.
- **Missing-resource validation:** onboarding uses warning checks that do not
  always distinguish a missing lookup result from a configuration mismatch.
- **Resource group scope:** VM login permissions apply to all eligible resources
  in the affected VM resource group, not only selected VMs.
- **Direct pipeline limitations:** the onboarding helpers are designed for
  one pipeline object at a time. Direct array calls can produce repeated or
  unexpected operations.
- **VM object validation:** onboarding requires `Name`, `Location`, and
  `ResourceGroupName` note properties plus at least one additional note property.
- **Setup Reader scope:** setup grants the host pool identity `Reader` only on
  the newly created VM resource group. Onboarding does not grant it on a separate
  existing Azure Local VM resource group.

## Cleanup

The scripts do not remove resources. Review Azure resource groups and role
assignments before cleanup. Log Analytics ingestion and retained data can incur
charges.

Do not delete an existing Azure Local resource group as a cleanup shortcut; it
can contain the cluster, VMs, Arc resources, or shared infrastructure.

For the lab deployment, remove only the resources created for the experiment.
If existing Azure Local VMs must remain, separately plan removal of:

- AVD session-host registrations.
- AADLoginForWindows and CloudDeviceExtension Arc extensions.
- Microsoft Entra device state.
- Onboarding-added `Virtual Machine User Login` role assignments.
