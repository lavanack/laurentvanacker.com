# Azure Virtual Desktop hybrid lab - Microsoft Entra-joined session hosts

These PowerShell samples prepare an Azure Virtual Desktop (AVD) personal host pool and deploy two Windows 11 Hyper-V guests. The guests are onboarded to Azure Arc, configured with the Microsoft Entra login extension, and registered with AVD through the CloudDevice extension.

> **Lab use only.** These scripts are interactive, contain environment-specific settings, and perform destructive operations. They are not a production deployment framework or a guarantee that a configuration meets current AVD hybrid support requirements. Review the [Microsoft deployment guidance](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid), including platform, region, licensing, and identity requirements.
>
> **Device deletion warning:** The deployment script deletes every Microsoft Entra device object whose display name matches either guest name in the current Microsoft Graph tenant. It does not check whether those devices belong to this lab.

## Scripts and execution order

| Order | Script | Purpose |
| --- | --- | --- |
| 1 | [New-AzAvdHybridEntraIDPersonalHostPoolSetup.ps1](./New-AzAvdHybridEntraIDPersonalHostPoolSetup.ps1) | Creates the Azure host pool, supporting resources, diagnostics, and role assignments. |
| 2 | [AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1](<./AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1>) | Builds two guests, removes matching Entra device objects, generates the guest onboarding script, and registers the hosts after manual onboarding. |
| 3 | `AzureArcOnboardingEntraIDJoin.ps1` (generated inside each guest) | Onboards that guest to Azure Arc and installs `AADLoginForWindows`. Run this manually while the parent script waits. |

Neither top-level script accepts script parameters. Configuration is embedded in the files. Both execute their main code when run or dot-sourced; do not dot-source them merely to import functions.

Unlike the AD DS-joined sample, this workflow does not configure domain-controller DNS, AD DS domain join, or VNet peering.

## Before you start

### Host and tools

- A Windows Hyper-V host, with nested virtualization enabled when running inside a VM.
- An elevated PowerShell session, version 5 or later, for AutomatedLab deployment.
- AutomatedLab configured with Windows 11 Enterprise installation media, sufficient storage, and capacity for two guests. Each guest defaults to two processors, 4 GB startup/minimum RAM, and 8 GB maximum RAM.
- Remote Desktop Connection Manager (RDCMan), an association for opening `.rdg` files, and `Out-GridView` for interactive selection when several resource groups or host pools match.
- Internet access from the host and guests to Azure, Microsoft Entra, PowerShell Gallery, and the GitHub-hosted naming data and optimization script. The optimization script is downloaded and executed inside each guest; review it before use.

The scripts declare the following module requirements:

| Script | Modules |
| --- | --- |
| Azure resource setup | `Az.Accounts`, `Az.DesktopVirtualization`, `Az.Monitor`, `Az.OperationalInsights`, `Az.Resources` |
| AutomatedLab deployment | `AutomatedLab`, `Az.DesktopVirtualization` **exactly 5.4.6**, `Az.ConnectedMachine`, `Microsoft.Graph.Beta.Identity.DirectoryManagement` **maximum version 2.25.0** |

Azure authentication/resource commands and Microsoft Graph authentication commands must also be available. The generated guest script attempts to install missing `Az.Accounts`, `Az.Resources`, and `Az.ConnectedMachine` modules.

### Tenant, identities, and permissions

- Use the intended Azure tenant and subscription, and the same tenant for Microsoft Graph. The scripts reuse authenticated contexts without verifying tenant alignment.
- Provide an existing, uniquely named Microsoft Entra group, defaulting to `AVD Users`, with the intended desktop users.
- Configure appropriate AVD entitlements and Microsoft Entra device-join policies separately. These scripts do not create users/groups, assign licenses, or configure Conditional Access or tenant-wide join policies.
- The deployment identity needs permissions for provider registration, resource creation, directory reads, role assignment creation, Azure Arc management, extensions, and host pool registration.
- Microsoft Graph device cleanup requests delegated `Device.ReadWrite.All`; appropriate consent and directory permissions are required.

The roles assigned by the setup script do not replace these deployment permissions. Azure Connected Machine Onboarding alone does not grant resource deletion or extension management rights.

## Configuration to review

### Azure resource setup

In [New-AzAvdHybridEntraIDPersonalHostPoolSetup.ps1](./New-AzAvdHybridEntraIDPersonalHostPoolSetup.ps1):

| Setting | Default | Notes |
| --- | --- | --- |
| Main-code `$Location` | `centralus` | Passed to the setup function; verify resource availability and eligibility separately. |
| Function parameter `$EntraIDGroupName` | `AVD Users` | Change the function default or pass it in the main-code `$Parameters` hashtable. |
| Resource naming | `pd-ei-hybrid-demo` plus region abbreviation and random three-digit suffix | Each run selects new resource group names rather than updating an existing deployment. |
| Custom RDP authentication property | `enablerdsaadauth:i:1` | Included alongside settings disabling COM port, location, printer, drive, and USB device redirection. |

### Hyper-V session hosts

In [AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1](<./AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1>):

| Setting | Default | Notes |
| --- | --- | --- |
| `$LabName` | `AVDHybrid` | An existing lab with this name is removed without confirmation. |
| Guest names | `AvdHybrid-01`, `AvdHybrid-02` | Used for Azure Arc resource names and Entra device cleanup/matching. Choose names that cannot collide with unrelated devices. |
| Guest credentials | Local `Administrator` with a hard-coded sample password | Replace before use; credentials are reused in connection settings. |
| Private network | `10.0.0.0/16` | Guest private addresses are `10.0.0.101` and `10.0.0.102`. |
| External network | `Default Switch`, backed by `Wi-Fi` | Change the physical adapter name to suit the host. |
| `$ResourceGroupName` search | `rg-*hp-pd-ei-hybrid-demo-*` | Matches the setup script's naming convention; an exact group name avoids selecting another deployment. |

The deployment derives the VM resource group name by replacing the host pool resource prefix with the VM prefix. Preserve the generated relationship if changing naming conventions.

The sibling AD Joined sample uses the same default lab name, guest names, and RDCMan filename. Change those values before maintaining separate deployments.

## Deployment walkthrough

### 1. Authenticate and create the Azure resources

From this directory, authenticate and explicitly select the intended subscription:

```powershell
Connect-AzAccount -Tenant '<tenant-id>'
Set-AzContext -Subscription '<subscription-id>'
Get-AzContext

& '.\New-AzAvdHybridEntraIDPersonalHostPoolSetup.ps1'
```

The setup script:

1. Registers `Microsoft.DesktopVirtualization`, `Microsoft.HybridCompute`, and `Microsoft.HybridConnectivity`.
2. Creates separate host pool and VM/Azure Arc resource groups.
3. Creates a personal host pool with persistent load balancing, desktop preference, a system-assigned identity, `StartVMOnConnect` enabled, and the Entra RDP authentication property.
4. Creates a desktop application group and publishes it through an AVD workspace.
5. Creates a pay-as-you-go Log Analytics workspace and sends `allLogs` diagnostics from the host pool, application group, and AVD workspace to it.
6. Configures these role assignments:

| Principal | Role | Scope |
| --- | --- | --- |
| Signed-in user | Desktop Virtualization Contributor | Host pool resource group |
| Signed-in user | Azure Connected Machine Onboarding | VM resource group |
| Host pool managed identity | Reader | VM resource group |
| Configured Entra group | Desktop Virtualization User | Desktop application group |
| Configured Entra group | Virtual Machine User Login | VM resource group |

If the group is absent, only the desktop application group assignment falls back to the signed-in user. The final VM login assignment still requires the group. Role assignment loops retry every 30 seconds without a timeout.

Record the created resource group and host pool names. Enabling `StartVMOnConnect` alone does not establish all infrastructure or permissions required to power on hybrid guests.

### 2. Verify Microsoft Graph context and build the guests

Before running the deployment, ensure both guest names are safe to use for directory cleanup. Connect Microsoft Graph explicitly to the intended tenant and inspect both contexts:

```powershell
Connect-MgGraph -TenantId '<tenant-id>' -Scopes 'Device.ReadWrite.All' -UseDeviceCode -NoWelcome
Get-MgContext
Get-AzContext
```

The deployment script only attempts Graph sign-in if its initial device query fails. A successful query does not prove that the account has deletion permission or that it is connected to the correct tenant.

Complete the configuration above, optionally set `$ResourceGroupName` to the exact host pool resource group created in step 1, and run in an elevated PowerShell session:

```powershell
& '.\AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1'
```

The script rebuilds the lab, deploys the two Windows 11 guests, installs the Telnet client, applies Windows optimizations, restarts the guests, and creates a `FullInstall` checkpoint. It then generates the RDCMan file and deletes Entra device objects matching the guest display names before locating the host pool.

### 3. Run onboarding inside each guest

The parent writes `AzureArcOnboardingEntraIDJoin.ps1` to each guest's system drive root, copies its path to the clipboard, opens RDCMan, and waits.

Connect to **each guest** and open elevated PowerShell. For example, when the system drive is `C:`:

```powershell
& 'C:\AzureArcOnboardingEntraIDJoin.ps1'
```

The generated script:

1. Installs missing Az modules.
2. Uses device authentication if no Azure access token is available.
3. Removes an existing same-named Azure Arc resource in the destination group and connects the guest to Azure Arc.
4. Installs the `aadlogin` extension using publisher `Microsoft.Azure.ActiveDirectory` and extension type `AADLoginForWindows`, with an empty `mdmId` setting.
5. Displays extension information and `dsregcmd /status`.

The Azure subscription and resource group are embedded when the file is generated. An already authenticated guest context is reused rather than explicitly switched, so verify it points to the intended subscription before running.

The guest script uses fixed 30-second waits, not provisioning-completion polling. Its final message is not proof of successful onboarding or Entra join; inspect extension results and device status.

### 4. Verify AVD registration and connectivity

Keep the parent script running during onboarding. It polls every 30 seconds until the expected guest names match both Entra device display names and Azure Arc machine names. There is no timeout.

It then creates a host pool registration token valid for one day and installs `Microsoft.AzureVirtualDesktop.CloudDeviceExtension` on each Azure Arc machine. The token is passed as a protected setting. The sample uses `isCloudDevice = false` here even though the guests use the Entra login extension; this README describes the existing setting rather than changing it.

The script opens Azure portal pages and [Windows App in a browser](https://windows.cloud.microsoft). Independently verify:

- `dsregcmd /status` in each guest reports the intended tenant and expected Entra join state.
- The correct device objects exist in that tenant; display-name matches alone do not prove join state.
- Both Azure Arc agents are connected and both login/CloudDevice extensions provisioned successfully.
- Both session hosts appear healthy and available in the intended personal host pool.
- User/group access, personal desktop assignment, and end-to-end Entra authentication work as intended.

Neither resource-name matching nor opening browser pages proves the deployment succeeded.

## Generated files and checkpoints

| Item | Location or timing |
| --- | --- |
| Timestamped transcript | Beside the AutomatedLab script; covers lab creation only and stops before cloud onboarding |
| `AVDHybrid.rdg` | Current user's Documents folder on the lab host |
| `AzureArcOnboardingEntraIDJoin.ps1` | System drive root inside each guest |
| `FullInstall` checkpoint | Both guests, after optimization but before Azure Arc onboarding and Entra join |
| Host pool registration token | Generated during cloud registration with a one-day expiry |

Restoring `FullInstall` rolls the guests back to their pre-onboarding state; it does not revert corresponding Azure Arc or Entra device objects.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Setup remains in a role assignment loop | Confirm the group exists, directory lookups work, and the current user can create role assignments. Errors are suppressed in parts of these loops. |
| Host pool resource group not found | Verify the Azure context and `rg-*hp-pd-ei-hybrid-demo-*` pattern, or configure the exact generated group name. |
| Graph queries or device deletion fail | Check the Graph tenant, delegated scope consent, directory permissions, and installed module version. Read access alone is insufficient for deletion. |
| Parent script keeps waiting | Run the generated script in both guests; check Azure Arc names, Entra display names, contexts, and duplicate or unexpected device objects. |
| Login extension exists but join is incomplete | Inspect extension provisioning details and `dsregcmd /status`; fixed delays do not guarantee readiness. Check tenant join policies and outbound connectivity. |
| Hosts appear in Azure but desktops are unavailable | Check actual Arc connectivity, extension status, AVD health, user assignments, and Entra authentication policies. Resource existence alone is insufficient. |

Several operations use suppressed errors. The host transcript is not a complete record of cloud onboarding; inspect guest output, Azure activity logs, extension status, and AVD diagnostics as appropriate.

## Safety and cleanup

- **Re-running the AutomatedLab script deletes the existing named lab without confirmation** and repeats display-name-based Entra device deletion.
- Re-running the Azure setup script creates another deployment with new names and potentially additional charges.
- Guest onboarding can delete an existing same-named Azure Arc resource in the selected group.
- The sample stores guest credentials in Windows Credential Manager and includes a local-machine DPAPI-protected password in the RDCMan file. Credential deletion is commented out. Protect connection files, generated scripts, and transcripts; do not commit credentials or tokens.
- Cleanup is manual: identify the exact lab and resources created for this run, remove Azure Arc registrations and Entra device objects as appropriate, and remove only the dedicated Azure resource groups after reviewing their contents.
- Use verified device object IDs when cleaning up Entra; do not assume display names uniquely identify lab devices. Do not remove shared users, groups, or unrelated devices.
- Remove saved lab credentials and generated connection files when finished. Azure resources and Log Analytics ingestion can continue to incur charges until cleaned up.

## Additional information

The deployment script includes comment-based help:

```powershell
Get-Help '.\AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1' -Full
```

- [AutomatedLab documentation](https://automatedlab.org/)
- [Deploy Azure Virtual Desktop hybrid](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid)
- [Microsoft Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference)
- [AD DS-joined variant and walkthrough](<../AD Joined/readme.md>)
