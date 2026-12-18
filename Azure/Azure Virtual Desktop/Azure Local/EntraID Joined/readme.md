# Azure Virtual Desktop on Azure Local - Microsoft Entra-joined session hosts

These PowerShell samples create an Azure Virtual Desktop (AVD) pooled host pool and onboard existing Azure Local virtual machines as Microsoft Entra-joined session hosts.

> **Lab use only.** The scripts are illustrative samples, provided as-is and not intended for production use. They create billable Azure resources, install VM extensions, and change access permissions. Review the [Microsoft deployment guidance](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid), including current platform, operating system, region, licensing, connectivity, and identity requirements, before running them.

## Scripts and execution order

| Order | Script | Purpose |
| --- | --- | --- |
| 1 | [New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1) | Creates the pooled host pool, application group, workspaces, resource groups, diagnostics, and role assignments. |
| 2 | [New-AzAvdLocalEntraIDOnBoarding.ps1](./New-AzAvdLocalEntraIDOnBoarding.ps1) | Discovers existing Azure Local VMs, lets you select session hosts, installs the Entra login and AVD extensions, and grants VM login access. |

Neither script exposes deployment settings as top-level script parameters. Edit the configuration inside the files before running them. Both execute their main code when run or dot-sourced; do not dot-source them merely to import their functions.

The scripts do **not** deploy an Azure Local cluster, create VMs, install a guest operating system, configure networking, create Entra users/groups, or configure profile storage such as FSLogix.

## Prerequisites

### Management workstation and modules

- Use an interactive Windows PowerShell environment with `Out-GridView` available. Onboarding requires PowerShell 5 or later and uses grid selection even when only one VM is discovered.
- Install the following modules in the PowerShell environment used to execute the scripts:

| Module | Used for |
| --- | --- |
| `Az.Accounts` | Azure authentication, context, locations, and REST requests |
| `Az.Resources` | Resource groups, provider registration, directory lookups, and Azure RBAC |
| `Az.DesktopVirtualization` | Host pools, application groups, workspaces, and registration tokens |
| `Az.Monitor` | Diagnostic settings |
| `Az.OperationalInsights` | Log Analytics workspace |
| `Az.StackHCIVM` | Updating the Azure Local VM agent provisioning setting |
| `Az.ConnectedMachine` | Installing and inspecting extensions on Arc-enabled machines |

The setup script declares its five required modules using `#requires`. Onboarding does not enforce its module dependencies beyond the PowerShell version check.

The setup workstation needs HTTPS access to Azure and the Azure Naming Tool JSON files hosted on `raw.githubusercontent.com`. Resource prefixes and region abbreviations are downloaded at runtime.

### Azure Local, identity, and permissions

- Have an operational Azure Local deployment with existing, supported Windows session-host VMs represented as Arc-enabled machines in Azure. The discovery function selects machines whose `Kind` is `HCI` and retrieves their Azure Local VM instances.
- Ensure guest connectivity, agent prerequisites, supported Microsoft Entra join state, and AVD licensing meet the Microsoft requirements. Installing an extension is not a substitute for checking eligibility.
- Use the intended Azure tenant and subscription for both scripts.
- Provide an existing, uniquely named Entra group, defaulting to `AVD Users`, containing the intended desktop users.
- Use a deployment account with permissions to register resource providers, create the Azure resources, read Entra groups/users, update Azure Local VMs, manage connected-machine extensions, generate AVD registration tokens, and create role assignments at the required scopes.

The setup script assumes an interactive user account when assigning permissions to the signed-in identity. Its role assignments do not replace the permissions needed to run the deployment.

## Configuration

### Host pool setup

In [New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1](./New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1), review:

| Setting | Default | Notes |
| --- | --- | --- |
| Main-code `$Location` | `centralus` | Passed to the setup function. Verify current service availability separately. |
| Function parameter `$EntraIDGroupName` | `AVD Users` | Change the function default or add `EntraIDGroupName` to the final `$Parameters` hashtable. |
| Resource names | Prefix + `np-ei-azlocal-demo` + region abbreviation + random three-digit suffix | Prefixes and region abbreviations come from Azure Naming Tool data. Each run selects new resource group names. |
| Host pool | `Pooled`, `BreadthFirst`, desktop preference | A system-assigned managed identity is enabled. |
| RDP authentication | `enablerdsaadauth:i:1` | Also disables COM port, location, printer, drive, and USB device redirection. |
| `StartVMOnConnect` | `$true` | This flag alone does not establish platform support or all permissions required to start Azure Local VMs. |

The function accepts `Location` and `EntraIDGroupName`, but these are **function parameters**, not script parameters. To customize them, edit the existing final hashtable, for example:

```powershell
$Parameters = @{
    Location         = $Location
    EntraIDGroupName = 'AVD Users'
    Verbose          = $true
}
```

### VM onboarding

In [New-AzAvdLocalEntraIDOnBoarding.ps1](./New-AzAvdLocalEntraIDOnBoarding.ps1), set these values to the exact resource group names for your deployment:

| Setting | Sample value | Purpose |
| --- | --- | --- |
| `$AzureLocalResourceGroupName` | `rg-az-local-*` | Resource group containing the existing Azure Local VM/Arc machine resources |
| `$PooledHostPoolResourceGroupName` | `rg-avdhp-np-ei-azlocal-demo-*` | Resource group containing the host pool created in step 1 |

Do not assume the sample host pool filter matches the setup output: setup obtains its host pool prefix dynamically from Azure Naming Tool. Copy the actual created resource group name.

Use an exact host pool resource group name. The script queries host pools and application-group role assignments before prompting for host pool selection; a wildcard matching several resource groups can cause failures or unintended permission discovery. It does support interactive selection when several host pools exist in the queried group.

The VM resource group created by setup is separate from the existing Azure Local resource group used by onboarding. Onboarding does not move VMs into the newly created group.

## Deployment walkthrough

### 1. Authenticate and select the subscription

Open PowerShell in this directory and explicitly select the intended context:

```powershell
Connect-AzAccount -Tenant '<tenant-id>'
Set-AzContext -Subscription '<subscription-id>'
Get-AzContext
```

Setup prompts for authentication only if it cannot obtain an access token. Onboarding has no sign-in block. Neither script explicitly switches to a configured subscription, so verify the active context before each run.

### 2. Create the AVD resources

After updating the setup settings, run:

```powershell
& '.\New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1'
```

The script:

1. Requests registration of `Microsoft.DesktopVirtualization`, `Microsoft.HybridCompute`, and `Microsoft.HybridConnectivity`.
2. Creates separate host pool and VM resource groups.
3. Creates a pay-as-you-go (`pergb2018`) Log Analytics workspace.
4. Creates the pooled host pool with the settings listed above and a registration expiration one day in the future.
5. Creates a desktop application group, updates its desktop friendly name, and publishes it through an AVD workspace.
6. Routes `allLogs` diagnostics from the host pool, desktop application group, and AVD workspace to Log Analytics.
7. Configures these Azure RBAC assignments:

| Principal | Role | Scope |
| --- | --- | --- |
| Signed-in user | Desktop Virtualization Contributor | Host pool resource group |
| Host pool managed identity | Reader | Newly created VM resource group |
| Configured Entra group | Desktop Virtualization User | Desktop application group |
| Configured Entra group | Virtual Machine User Login | Newly created VM resource group |

If the Entra group is missing, the desktop application group assignment attempts to look up the signed-in user, but the final VM login assignment has no equivalent fallback. Create or correct the group before running.

Record the actual resource group and host pool names. The main code stores the returned **pooled** host pool in a variable named `$PersonalHostPool`; the variable name does not change the host pool type.

### 3. Onboard existing Azure Local VMs

Update the onboarding resource group settings, verify the Azure context again, then run:

```powershell
& '.\New-AzAvdLocalEntraIDOnBoarding.ps1' -Verbose
```

The script:

1. Locates the host pool and collects principals assigned `Desktop Virtualization User` on its referenced application groups.
2. Discovers Azure Local VMs in the chosen Azure Local resource group. If several Azure Local resource groups match, it prompts you to select one.
3. Opens `Out-GridView` for VM selection. Select only the VMs intended for this host pool.
4. Sets `ProvisionVMAgent = $true` through `Update-AzStackHCIVMVirtualMachine`. It does not prompt for guest OS administrator credentials.
5. Installs the `aadlogin` connected-machine extension using publisher `Microsoft.Azure.ActiveDirectory`, type `AADLoginForWindows`, and an empty `mdmId` setting.
6. Generates a host pool registration token valid for one day for each VM processed.
7. Installs `Microsoft.AzureVirtualDesktop.CloudDeviceExtension`, with publisher `Microsoft.AzureVirtualDesktop`, type `CloudDeviceExtension`, `isCloudDevice = $false`, and the registration token in protected settings.
8. Displays the CloudDevice extension and opens the host pool in the Azure portal.
9. Assigns `Virtual Machine User Login` to the discovered desktop principals on each selected VM's resource group.

The `isCloudDevice = $false` value describes the sample as written; do not infer guest join state from that extension setting alone.

> **Access scope:** The onboarding login role is assigned at resource group scope, not individual VM scope. It can therefore apply to other eligible VMs in the same group. Review the discovered principals and resource group contents before running.

## Validation

The scripts do not perform a complete end-to-end health check. Independently confirm:

- The expected pooled host pool, desktop application group, AVD workspace, and diagnostics exist in the intended subscription.
- On each guest, `dsregcmd /status` shows the expected Microsoft Entra join state and tenant.
- The Arc/guest agents are healthy and both the `aadlogin` and CloudDevice extensions report successful provisioning.
- The intended session hosts appear healthy and available in the correct host pool.
- The intended users have both desktop application access and VM login permissions at the appropriate scopes.
- A member of the configured group can see the published desktop and successfully connect using a supported AVD client.

For example, inspect the extensions from the management workstation:

```powershell
Get-AzConnectedMachineExtension `
    -ResourceGroupName '<azure-local-resource-group>' `
    -MachineName '<selected-vm-name>'

Get-AzWvdSessionHost `
    -ResourceGroupName '<host-pool-resource-group>' `
    -HostPoolName '<host-pool-name>'
```

Opening the Azure portal or returning an extension object is not proof of successful Entra join or AVD connectivity.

## Limitations and troubleshooting

- **Unbounded retries:** Role assignment loops retry every 30 seconds with no timeout and suppress role-creation errors. If progress stops, interrupt execution and inspect permissions, principal resolution, and Azure activity logs before retrying.
- **Discovery omissions:** VM-instance REST lookup failures are silently skipped. An empty or incomplete grid does not prove that no VMs exist. Check the Azure context, resource group, VM `Kind`, permissions, and API availability. Discovery uses `Microsoft.HybridCompute` API version `2026-07-15` and VM-instance API version `2024-01-01`.
- **Missing-resource guard:** The onboarding check for a missing host pool resource group tests the name string rather than the lookup result. Do not rely on its warnings to validate configuration.
- **Selection timing:** Desktop principals are collected before the final host pool selection. When a resource group contains several host pools, review the principals carefully; they may include assignments associated with other pools.
- **No readiness polling:** Onboarding does not explicitly wait for agent readiness or verify Entra join completion before proceeding to AVD registration. Inspect provisioning status and guest state if registration fails.
- **Reruns are not a reconciliation workflow:** Setup creates another randomly named deployment. Onboarding issues VM updates, extension deployment requests, and new registration tokens again; review partial results before rerunning.
- **Interactive pipeline behavior:** Run onboarding through its existing VM-selection pipeline. Its helper functions contain array-handling/nested-loop limitations and should not be assumed to support direct batch-array calls reliably.
- **VM object validation:** Both onboarding helpers require `Name`, `Location`, and `ResourceGroupName` note properties and, due to the current comparison, at least one additional note property. Discovery results include additional properties; an object containing exactly the three required properties is rejected.
- **Resource group mismatch:** Setup grants the host pool identity `Reader` only on its newly created VM resource group. Onboarding does not extend that grant to the existing Azure Local VM resource group. Review any permissions required by your actual topology separately.

## Cleanup and costs

Log Analytics ingestion/retention and the underlying infrastructure can incur charges. Neither script includes a cleanup routine.

When the lab is no longer needed, review and remove only the AVD resources, workspaces, role assignments, and resource groups created for it. If retaining the Azure Local VMs, separately plan removal of session-host registrations, installed extensions, Entra device state, and onboarding-added login assignments.

**Do not delete the existing Azure Local resource group as a shortcut for cleanup.** It may contain the cluster, VMs, and other shared infrastructure.
