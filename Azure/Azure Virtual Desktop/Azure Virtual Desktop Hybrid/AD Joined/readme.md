# Azure Virtual Desktop hybrid lab - AD DS-joined session hosts

These PowerShell samples prepare an Azure Virtual Desktop (AVD) personal host pool and deploy two nested Hyper-V session hosts joined to an existing Active Directory Domain Services (AD DS) domain. The guests are onboarded to Azure Arc and registered with AVD through the CloudDevice extension.

> **Lab use only.** These scripts are interactive, contain environment-specific settings, and perform destructive operations. They are not a production deployment framework or a guarantee that a configuration meets current AVD hybrid support requirements. Review the [Microsoft deployment guidance](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid), including platform, region, licensing, and identity requirements.

## Scripts and execution order

| Order | Script | Purpose |
| --- | --- | --- |
| 1 | [New-AzAvdHybridADPersonalHostPoolSetup.ps1](./New-AzAvdHybridADPersonalHostPoolSetup.ps1) | Creates the Azure host pool, supporting resources, diagnostics, and role assignments. |
| 2 | [AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1](<./AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1>) | Builds two Windows 11 guests, prepares network peering, generates the guest onboarding script, and registers the hosts after manual onboarding. |
| 3 | `AzureArcOnboardingADJoin.ps1` (generated inside each guest) | Onboards that guest to Azure Arc, configures DNS, and joins AD DS with a restart. Run this manually while the second script waits. |

Neither top-level script accepts script parameters. Configuration is embedded in the files. Both execute their main code when run or dot-sourced; do not dot-source them merely to import their functions.

## Before you start

### Host and tools

- An Azure VM configured for nested Hyper-V virtualization. The deployment script uses Azure Instance Metadata Service to discover the lab host's virtual network.
- An elevated PowerShell session, version 5 or later, for AutomatedLab deployment.
- AutomatedLab configured with Windows 11 Enterprise installation media, sufficient storage, and capacity for two guests. Each guest defaults to two processors, 4 GB startup/minimum RAM, and 8 GB maximum RAM.
- Remote Desktop Connection Manager (RDCMan), an association for opening `.rdg` files, and `Out-GridView` for interactive selection when multiple resource groups or host pools match.
- Internet access from the host and guests to Azure, PowerShell Gallery, and the GitHub-hosted naming data and optimization script. The optimization script is downloaded and executed inside each guest; review it before use.

The scripts declare the following module requirements:

| Script | Modules |
| --- | --- |
| Azure resource setup | `Az.Accounts`, `Az.DesktopVirtualization`, `Az.Monitor`, `Az.OperationalInsights`, `Az.Resources` |
| AutomatedLab deployment | `AutomatedLab`, `Az.DesktopVirtualization` **exactly 5.4.6**, `Az.ConnectedMachine` |

The deployment also uses commands from `Az.Accounts`, `Az.Compute`, `Az.Network`, and `Az.Resources`; ensure they are available. The generated guest script attempts to install missing `Az.Accounts`, `Az.Compute`, `Az.Resources`, and `Az.ConnectedMachine` modules.

### Existing infrastructure and identities

- An existing AD DS domain and domain controller reachable from both guests, including DNS and domain-join connectivity.
- An Azure VM representing the domain controller, used to identify its virtual network for peering.
- Appropriate AD DS and Microsoft Entra user identity integration and AVD entitlements. These scripts do not configure directory synchronization, create domain users, or grant domain-join rights.
- An existing, uniquely named Microsoft Entra group, defaulting to `AVD Users`.
- An interactive Azure user context in the intended tenant and subscription, with permissions for provider registration, resource creation, directory reads, role assignment creation, network peering, Azure Arc management, extensions, and host pool registration.

The roles assigned by the setup script do not replace these deployment permissions. In particular, onboarding rights alone do not grant Azure Arc resource deletion or extension management rights.

## Configuration to review

### Azure resource setup

In [New-AzAvdHybridADPersonalHostPoolSetup.ps1](./New-AzAvdHybridADPersonalHostPoolSetup.ps1):

| Setting | Default | Notes |
| --- | --- | --- |
| Main-code `$Location` | `centralus` | Passed to the setup function; verify resource availability and eligibility separately. |
| Function parameter `$EntraIDGroupName` | `AVD Users` | Change the function default or pass it in the main-code `$Parameters` hashtable. |
| Resource naming | `pd-ad-azlocal-demo` plus region abbreviation and random three-digit suffix | Each run selects new resource group names rather than updating an existing deployment. |

### Hyper-V session hosts

In [AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1](<./AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1>):

| Setting | Default | Notes |
| --- | --- | --- |
| `$LabName` | `AVDHybrid` | An existing lab with this name is removed without confirmation. |
| Guest names | `AvdHybrid-01`, `AvdHybrid-02` | Also used as Azure Arc machine resource names. |
| Guest credentials | Local `Administrator` with a hard-coded sample password | Replace before use; credentials are reused in connection settings. |
| Private network | `192.168.100.0/24` | Guest private addresses are `.101` and `.102`. |
| External network | `Default Switch`, backed by `Wi-Fi` | Change the physical adapter name to suit the nested host. |
| Domain controller VM | `vmavdadusc002` | Used to discover the AD virtual network. |
| Guest DNS server | `10.0.1.4` | Embedded in the generated guest script for the `Internet` adapter. |
| Guest adapter names | `Corp`, `Internet` | Verify renaming succeeded before running the guest script. |
| `$ResourceGroupName` search | `rg-*hp-pd-ad-hybrid-demo-*` | **Must be aligned with the setup script's generated names.** |

### Required resource-name alignment

The setup script creates names containing `pd-ad-azlocal-demo`, but the deployment script searches for `pd-ad-hybrid-demo`. Without a configuration change, it will not find the newly created host pool resource group.

After Azure setup, replace the deployment script's `$ResourceGroupName` value with the **exact host pool resource group name** you created. Alternatively, adjust its pattern:

```powershell
$ResourceGroupName = "rg-*hp-pd-ad-azlocal-demo-*"
```

An exact name avoids selecting a different lab when several groups match. Preserve the generated relationship between the host pool and VM resource group names: the deployment derives the latter by replacing the host pool resource prefix with the VM prefix.

## Deployment walkthrough

### 1. Authenticate and create the Azure resources

From this directory, authenticate and explicitly select the intended subscription:

```powershell
Connect-AzAccount
Set-AzContext -Subscription '<subscription-id>'
Get-AzContext

& '.\New-AzAvdHybridADPersonalHostPoolSetup.ps1'
```

The setup script:

1. Registers `Microsoft.DesktopVirtualization`, `Microsoft.HybridCompute`, and `Microsoft.HybridConnectivity`.
2. Creates separate host pool and VM/Azure Arc resource groups.
3. Creates a personal host pool with persistent load balancing, desktop preference, a system-assigned identity, and `StartVMOnConnect` enabled.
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

### 2. Build the session hosts

Complete the configuration and resource-name alignment above. Confirm the Azure context is still correct, then run in an elevated PowerShell session:

```powershell
Get-AzContext
& '.\AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1'
```

The script rebuilds the lab, deploys the two Windows 11 guests, installs the Telnet client, renames network adapters, applies Windows optimizations, restarts the guests, and creates a `FullInstall` checkpoint.

It then generates the RDCMan file and creates directional VNet peerings in both directions between the domain controller and lab host networks. **Azure authentication must already be valid:** peering happens before the script's sign-in loop.

VNet discovery uses the first NIC and its first IP configuration. Peering does not configure routing for the nested Hyper-V network, DNS reachability, or firewall rules. Verify those separately; existing peerings with the generated names are left unchanged.

### 3. Run onboarding inside each guest

The parent script writes `AzureArcOnboardingADJoin.ps1` to each guest's system drive root, copies its path to the clipboard, opens RDCMan, and waits.

Connect to **each guest** and open elevated PowerShell. For example, when the system drive is `C:`:

```powershell
$credential = Get-Credential -UserName 'CONTOSO\LabAdmin'
& 'C:\AzureArcOnboardingADJoin.ps1' `
    -DomainName 'contoso.com' `
    -ADDomainJoinCredential $credential
```

Replace the example domain and account. Current validation accepts only a two-label domain with word characters, such as `contoso.com`, and a `DOMAIN\samaccountname` account with word characters in each component. UPNs, hyphenated names, and multi-level DNS domain names are not accepted by these validators.

The guest script installs missing modules, authenticates to Azure if needed, replaces a same-named Azure Arc resource in the destination group, and onboards the guest. It then sets DNS on `Internet`, resets DNS on `Corp`, and joins AD DS with an immediate restart.

The Azure subscription and resource group are embedded when the file is generated. An already authenticated guest context is reused, so verify it points to the intended subscription before running.

### 4. Verify AVD registration and connectivity

Keep the parent script running during guest onboarding. It polls every 30 seconds until both guests report domain membership and the expected Azure Arc resource names exist. It then generates a registration token valid for one day and installs `Microsoft.AzureVirtualDesktop.CloudDeviceExtension` with `isCloudDevice = false`; the token is passed as a protected setting.

The script opens Azure portal pages and [Windows App in a browser](https://windows.cloud.microsoft). Before declaring success, independently verify:

- Both guests joined the **intended** AD DS domain and can resolve/reach its services.
- Both Azure Arc agents are connected and extension provisioning succeeded.
- Both session hosts appear healthy and available in the intended personal host pool.
- User/group access, personal desktop assignment, and the end-to-end sign-in work as intended.

The polling loop has no timeout and does not verify the domain name, Azure Arc agent connectivity, or session host health. Browser pages opening is not evidence that deployment succeeded.

## Generated files and checkpoints

| Item | Location or timing |
| --- | --- |
| Timestamped transcript | Beside the AutomatedLab script; covers lab creation only and stops before cloud onboarding |
| `AVDHybrid.rdg` | Current user's Documents folder on the lab host |
| `AzureArcOnboardingADJoin.ps1` | System drive root inside each guest |
| `FullInstall` checkpoint | Both guests, after optimization but before domain join and Azure Arc onboarding |
| Host pool registration token | Generated during cloud registration with a one-day expiry |

Restoring `FullInstall` rolls the guests back to their pre-onboarding state; it does not revert corresponding Azure or AD DS objects.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Host pool resource group not found | Align `pd-ad-hybrid-demo` with the setup script's `pd-ad-azlocal-demo` names and verify the Azure context. |
| Setup remains in a role assignment loop | Confirm the group exists, directory lookups work, and the current user can create role assignments. Errors are suppressed in parts of these loops. |
| Peering or current-host discovery fails | Verify the host is an Azure VM with IMDS access, the configured DC VM exists, and both selected networks are correct. |
| Domain join fails | Verify DNS at the configured DC address, guest adapter names, routing/firewalls, domain credentials, and parameter validation restrictions. |
| Parent script keeps waiting | Run the generated script in both guests and inspect its errors; verify domain membership and Azure Arc names in the correct resource group. |
| Arc resources exist but desktops are unavailable | Check actual agent connectivity, extension status, AVD session host health, and user access. Resource existence alone is insufficient. |

Several operations use suppressed errors. The host transcript is not a complete record of cloud onboarding; inspect guest output, Azure activity logs, extension status, and AVD diagnostics as appropriate.

## Safety and cleanup

- **Re-running the AutomatedLab script deletes the existing named lab without confirmation.** The Azure setup script instead creates another deployment with new names and potentially additional charges.
- Guest onboarding can delete an existing same-named Azure Arc resource in the selected group.
- The sibling EntraID Joined sample uses the same default lab name, guest names, and RDCMan filename. Change these before maintaining separate deployments.
- The sample stores guest credentials in Windows Credential Manager and includes a local-machine DPAPI-protected password in the RDCMan file. Credential deletion is commented out. Protect connection files, generated scripts, and transcripts; do not commit credentials or tokens.
- Cleanup is manual: identify the exact lab and resources created for this run, remove guest/domain computer accounts and Azure Arc registrations as appropriate, and remove only the dedicated Azure resource groups after reviewing their contents.
- Remove lab-created peerings separately if they are no longer needed; they reside on existing networks outside the dedicated groups. Do not delete the existing domain controller or shared networks.
- Remove saved lab credentials and generated connection files when finished. Azure resources and Log Analytics ingestion can continue to incur charges until cleaned up.

## Additional help

```powershell
Get-Help '.\New-AzAvdHybridADPersonalHostPoolSetup.ps1' -Full
Get-Help '.\AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1' -Full
```

- [AutomatedLab documentation](https://automatedlab.org/)
- [Deploy Azure Virtual Desktop hybrid](https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid)
- [Azure Instance Metadata Service](https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service)
