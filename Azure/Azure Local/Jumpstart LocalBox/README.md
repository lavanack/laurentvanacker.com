# Automated deployment for Azure Arc Jumpstart LocalBox

[`New-JumpstartLocalBox.ps1`](./New-JumpstartLocalBox.ps1) provides an automated
deployment and initial configuration workflow for
[Azure Arc Jumpstart LocalBox](https://jumpstart.azure.com/azure_jumpstart_localbox/using_localbox),
as described in the official
[`Azure/arc_jumpstart_docs` LocalBox documentation](https://github.com/Azure/arc_jumpstart_docs/tree/main/docs/azure_jumpstart_localbox).
It uses the upstream Arc Jumpstart Bicep templates to build a nested Azure Local
lab in an Azure subscription, then configures monitoring. With the optional
`-AVD` switch, it also creates Azure Local VM images and VMs for Azure Virtual
Desktop (AVD) scenarios.

LocalBox is intended as a self-contained sandbox for learning, demonstrations,
proofs of concept, and integration testing. It is not a production deployment
template. See the official [LocalBox Getting Started
guide](https://jumpstart.azure.com/azure_jumpstart_localbox/getting_started)
and [Azure Arc Jumpstart LocalBox
documentation](https://github.com/Azure/arc_jumpstart_docs/tree/main/docs/azure_jumpstart_localbox)
for the supported architecture and deployment guidance.

> **Important:** Running this script starts the end-to-end workflow. It creates
> Azure resources, can incur significant ongoing charges, changes subscription
> resource-provider registrations, opens an RDP session, and adds a
> `CanNotDelete` lock to a successful deployment's resource group. Review the
> script and the cautions below before running it. The script does not support
> `-WhatIf` or `-Confirm`; reading its help does not start a deployment.

## Contents

- [What the script does](#what-the-script-does)
- [AVD scenario scope](#avd-scenario-scope)
- [Before you run it](#before-you-run-it)
- [Run the deployment](#run-the-deployment)
- [Outputs and deployed resources](#outputs-and-deployed-resources)
- [Verify the deployment](#verify-the-deployment)
- [Clean up the lab](#clean-up-the-lab)
- [Security and cost considerations](#security-and-cost-considerations)
- [Functions in the script](#functions-in-the-script)
- [Troubleshooting and further reading](#troubleshooting-and-further-reading)

## What the script does

At a high level, the script:

1. Sets its working directory to the script's folder and starts a timestamped
   PowerShell transcript beside the script.
2. Signs in to Azure if the current Az PowerShell context cannot obtain an
   access token, registers the resource providers it needs, and waits for
   registration to finish.
3. Checks that both the Bicep CLI and Git are available, then calls the
   `New-JumpstartLocalBox` coordinator with the explicitly supplied script
   parameters. The coordinator clones or updates the
   [Microsoft `azure_arc` repository](https://github.com/microsoft/azure_arc)
   containing the LocalBox Bicep templates.
4. Prompts for the LocalBox Windows administrator credentials, then checks
   regional VM quota for the configured VM size before each region's deployment
   attempts.
5. Calls `New-JumpstartLocalBoxDeployment` for each deployment attempt to create
   a uniquely named resource group and deploy the LocalBox Bicep template. The
   deployment creates the Azure-hosted LocalBox client and the supporting
   infrastructure for its nested Azure Local environment.
6. Configures the client VM's DNS name, stores its RDP credentials in Windows
   Credential Manager, configures Just-in-Time (JIT) VM access, and opens an
   RDP session.
7. Polls Azure Arc machines and waits for the Azure Local cluster to report
   `Succeeded` provisioning and `Connected` connectivity, configures Azure
   Monitor data collection for the selected cluster nodes, and sets up the
   LocalBox VM logical network. See the readiness limitations below.
8. Only when `-AVD` is supplied, calls `New-AzLocalAVD -AsAJob` to import
   Marketplace and Compute Gallery images, clean up temporary export disks,
   and create sample VMs. It waits for import, cleanup, and VM jobs. See
   [Image imports and VM creation](#image-imports-and-vm-creation) for scope
   and failure-handling details.
9. Applies a `CanNotDelete` lock to the successful deployment's resource group,
   whether or not `-AVD` was supplied, if execution reaches this step.
10. Stops the PowerShell transcript when the workflow reaches its normal end.

## AVD scenario scope

The image and VM portion of this script is optional and intended for exploring
Azure Virtual Desktop scenarios on Azure Local. Supply `-AVD` to import Windows
11 25H2 multi-session AVD Marketplace images (with and without Microsoft 365) and
the latest version of each discovered Azure Compute Gallery image definition in
the current subscription, then create Azure Local VMs from images whose
provisioning state is `Succeeded`.

Without `-AVD`, the script still deploys LocalBox, configures monitoring and the
VM logical network, and applies the resource-group lock. It skips the additional
image imports, temporary export-disk cleanup, and sample VM creation.

### Image imports and VM creation

The `New-AzLocalAVD` helper coordinates the optional workflow using the
credentials and logical network established by the main script:

- **Marketplace images:** The default URNs are
  `MicrosoftWindowsDesktop:office-365:win11-25h2-avd-m365:latest` and
  `MicrosoftWindowsDesktop:windows-11:win11-25h2-avd:latest`.
  The import helper uses `Get-MicrosoftEdgeMarketPlaceImage` to query
  offers available to the Azure Local cluster through the
  `Microsoft.EdgeMarketplace` API, rather than the regional `Get-AzVMImage`
  catalog. `latest` resolves to the first version in the descending version
  name list, not a numerically parsed version; an explicitly supplied version is
  retained if available.
  If that version is unavailable, the helper warns and substitutes the newest
  listed version.
- **Compute Gallery images:** The workflow uses `-All` to select the latest
  numerically sorted version of each discovered image definition without an
  interactive picker. Each selected version is exported to a temporary managed
  disk tagged `ToBeCleaned=true` and imported through a read-only SAS URL, valid
  for 100000 seconds by default. The import helper sets the OS type to Windows;
  review the discovered gallery images for suitability before enabling `-AVD`.
- **Completion and cleanup:** The main script calls `New-AzLocalAVD` with
  `-AsAJob`, so Marketplace and gallery imports can run concurrently. After
  receiving all import-job results, the coordinator revokes disk access, waits
  for those jobs, removes managed disks tagged `ToBeCleaned=true` in the resource
  group, and waits for deletion jobs. Cleanup includes matching disks from
  earlier runs, not only disks created by this invocation; reserve this tag for
  temporary image-export disks. Cleanup precedes the image-failure check and
  sample VM creation.
  The coordinator reports returned image results whose provisioning state is
  `Failed` with `Write-Error`. With the default error preference, it can continue
  with successful images. VM creation selects all successful images in the
  resource group, including existing images, not only images imported by this run.
- **Sample VMs:** One background job is started per successful image, using
  `Standard_D2s_v5`, the prompted administrator credentials, and the configured
  LocalBox logical network. The VM helper enables TPM and Secure Boot through
  `EnableTpm=$true` and `SecureBootEnabled=$true`. The coordinator waits for all
  VM jobs and receives their results before returning. `-AVD` therefore does not
  make the overall script fire-and-forget. The coordinator stores the VM job
  results internally rather than returning them.

The meaning of `-AsAJob` depends on which helper is called:

| Invocation | Import and cleanup behavior |
| --- | --- |
| Top-level script with `-AVD` | Calls `New-AzLocalAVD -AsAJob`, waits for imports, revokes disk access, removes tagged disks, and waits for VM jobs. |
| `New-AzLocalAVD -AsAJob` | Uses the same coordinated path as the top-level AVD workflow; does not return immediately. |
| `New-AzLocalAVD` without `-AsAJob` | Each image helper waits for its own imports. The gallery helper revokes disk access and deletes temporary disks, waiting for both cleanup stages **before** awaiting import jobs. This can interrupt imports. |
| Individual image-import helpers with `-AsAJob` | Return import jobs immediately. The gallery helper leaves temporary-disk access revocation and deletion to the caller after imports finish. |

`-AsAJob` is not a top-level script parameter. For individual gallery imports,
prefer the job-returning path when source disks must remain available throughout
provisioning. Receiving the returned jobs does not perform disk cleanup.
The gallery helper's path without `-AsAJob` is not a safer synchronous
alternative: it can revoke the source SAS URLs while imports are still running.

Generated sample VM names use a shortened image identifier (up to 10 characters)
and the resource group's trailing instance number. The identifier removes the
trailing timestamp and optional three-digit suffix, abbreviates `win` followed
by any digits to `w` and `acg` to `a`, and removes `avd` and non-word characters.

The VM helper checks whether the generated VM name already exists in the
resource group. If it does, the helper warns and switches to the VM prefix
followed by a `yyMMddHHmmss` timestamp. The NIC name is derived from the resulting
VM name. After creating a VM,
the helper uses `Update-AzTag -Operation Merge` to add an `Image` tag containing
the source image's name to the associated **Azure Arc machine**, not the nested
Azure Stack HCI resource. It derives the Arc machine resource ID by removing the
`/providers/Microsoft.AzureStackHCI/...` suffix from the returned VM ID and
preserves unrelated existing tags.

Creating these images and VMs does **not** by itself deploy or configure Azure
Virtual Desktop: the script does not create a host pool, workspace, or
application group, and it does not register the VMs as AVD session hosts. Use
the [LocalBox usage guide](https://jumpstart.azure.com/azure_jumpstart_localbox/using_localbox)
and the relevant [Azure Virtual Desktop on Azure Local
documentation](https://learn.microsoft.com/azure/virtual-desktop/azure-virtual-desktop-azure-local)
to complete and validate an AVD environment.

## Before you run it

### Prerequisites

- An **interactive Windows desktop** with a PowerShell runtime supported by
  the required Az modules. The script declares PowerShell 5 as its minimum;
  that directive does not guarantee compatibility with every module version.
  It uses Windows-specific features
  including the clipboard, Credential Manager, `mstsc`, and window automation.
  Logical-network setup invokes PowerShell 7 (`pwsh`), Azure CLI, and
  `C:\LocalBox\Configure-VMLogicalNetwork.ps1` inside `LocalBox-Client`.
  The optional local password-generation helper uses `System.Web`, normally
  available in Windows PowerShell on .NET Framework rather than PowerShell 7;
  the main workflow prompts for credentials instead.
- An Azure subscription and tenant in which you are authorized to create the
  LocalBox resources, assign the required permissions, register resource
  providers, and create a resource lock. The required Azure role-based access
  control (RBAC) roles and assignment scopes are those described in the official
  [Azure Arc Jumpstart LocalBox deployment
  documentation](https://jumpstart.azure.com/azure_jumpstart_localbox/deployment_az).
  Follow that documentation when assigning permissions for this automated
  deployment.
- The Azure PowerShell modules declared in the script's `#requires` directive:
  `Az.Accounts`, `Az.Resources`, `Az.Compute`, `Az.Network`, `Az.Quota`, `Az.Security`,
  `Az.ConnectedMachine`, `Az.Monitor`, `Az.OperationalInsights`, `Az.StackHCI`, and
  `Az.StackHCIVM`. PowerShell checks these requirements before running the script,
  including its Azure sign-in loop. The script does not install or pin module
  versions.
- The **Bicep CLI** and **Git** available on the machine running this script.
  The script checks both commands with `Get-Command` and stops with an
  installation message if either is missing. It uses Git to clone or update
  the template repository. Azure CLI is used by the configuration script
  running inside the deployed LocalBox client.
- Internet connectivity to Azure, the upstream Arc Jumpstart and Azure Naming
  Tool GitHub content, the Marketplace, and the external services the script
  calls. The script queries cluster-specific Marketplace offers through Azure
  Resource Manager and uses an external service to discover the caller's public
  IPv4 address for JIT access.
- Sufficient regional quota and capacity for the configured VM size. The
  script defaults to `Standard_E32s_v6`, accepts `Standard_E32s_v5` through
  `-vmSize`, and checks quota before deploying.

If Bicep or Git is missing, the script suggests these installation commands.
Install the missing tools before running the deployment:

```powershell
winget install -e --id Microsoft.Bicep
winget install -e --id Git.Git
```

Follow the official [Azure Bicep deployment
guide](https://jumpstart.azure.com/azure_jumpstart_localbox/deployment_az) to
review current software prerequisites, permissions, supported regions, quota,
and resource-provider requirements. Requirements can change as the upstream
templates and Azure services evolve.

### Review the configuration in this copy

The script exposes deployment-selection settings as parameters, while other
choices remain fixed in its helper functions and may not match the defaults
documented by upstream Jumpstart:

- `-vmSize` defaults to `Standard_E32s_v6` and accepts `Standard_E32s_v5`
  or `Standard_E32s_v6`. The selected value is used for both the regional
  quota check and the actual deployment.
- `-GitDir` defaults to `C:\Source Control\GitHub\Cloned repositories`.
  Supply a writable directory appropriate for your environment. The coordinator
  clones `azure_arc` there if its Bicep directory is missing, or runs `git pull`
  on an existing checkout. The `git pull` call suppresses standard error, so
  missing Git diagnostics do not confirm that the checkout updated successfully.
- `-SubscriptionId` defaults to the active Az context's subscription ID and
  selects the subscription used for quota checks. It does **not** switch the
  active Azure context; deployment and provider registration use that context.
  Sign in and select the intended subscription before launching the script.
- The script's `Location` and `azureLocalInstanceLocation` parameters are
  optional and have no fixed defaults. When omitted, the script discovers
  Log Analytics-compatible deployment regions and uses its built-in list of
  eight Azure Local instance regions. They are separate settings: `Location`
  selects the deployment and Log Analytics region, while
  `azureLocalInstanceLocation` selects the Azure Local instance region. The
  sample region assignments in the coordinator are comments and do not
  override the parameters or automatic region selection.
- The deployment call derives Azure Spot pricing from `$Spot.IsPresent`;
  supplying `-Spot` enables Spot pricing, while omitting it or passing
  `-Spot:$false` disables Spot pricing. The coordinator accepts and forwards
  this choice to the deployment helper. Automatic cluster-resource upgrades
  remain enabled.
- `New-JumpstartLocalBoxDeployment` defaults `governResourceTags` to `true`. In the
  upstream template, the related governance tags are intended for Microsoft
  internal lab tenants. Review this setting and the `tags` parameter before
  deploying to any other tenant.
- The script defaults to creating resources without Azure Bastion and uses
  RDP/JIT access for the LocalBox client.
- Sample VMs created with `-AVD` use `Standard_D2s_v5` and have both TPM
  (`EnableTpm`) and Secure Boot (`SecureBootEnabled`) enabled in the VM creation
  parameters.

To restrict deployment attempts to specific supported regions, pass them when
launching the script.
Use `-vmSize`, `-GitDir`, and `-SubscriptionId` to customize the other exposed
settings without editing the script. The additional Bicep settings accepted by
`New-JumpstartLocalBoxDeployment` are not individually exposed by the standalone
script.

### Script input parameters

The script exposes seven optional application-specific parameters:

| Parameter | Type | Default / omitted behavior | Purpose |
| --- | --- | --- | --- |
| `Location` | `string[]` | Discovers and sorts Log Analytics-compatible regions. | Hosting and Log Analytics region; validated against workspace locations in the active Azure context. |
| `azureLocalInstanceLocation` | `string[]` | Tries the eight regions listed below in order. | Azure Local instance registration region, independent of `Location`. |
| `vmSize` | `string` | `Standard_E32s_v6` | Host VM size for quota checks and deployment; also accepts `Standard_E32s_v5`. |
| `SubscriptionId` | `string` | `(Get-AzContext).Subscription.Id` | Subscription for quota checks only; does not switch the deployment context. |
| `GitDir` | `string` | `C:\Source Control\GitHub\Cloned repositories` | Parent directory for the `azure_arc` template checkout. |
| `AVD` | `switch` | Disabled | Imports images, cleans up export disks, and creates sample Azure Local VMs. |
| `Spot` | `switch` | Disabled (non-Spot pricing) | Opts the host VM into Azure Spot pricing; `-Spot:$false` explicitly disables it. |

`azureLocalInstanceLocation` accepts these values, also used in this order when
the parameter is omitted: `australiaeast`, `southcentralus`, `eastus`,
`westeurope`, `southeastasia`, `canadacentral`, `japaneast`, and `centralindia`.
These are the values allowed by this copy of the script, not a guarantee of
current service availability.

Other Bicep settings, including automatic cluster upgrades, Bastion, and governance
tags, are configured inside the helpers rather than exposed at the script entry
point. Common PowerShell parameters such as `-Verbose` are also accepted.

### Region selection, quota, and retries

You can omit either region parameter independently: the omitted parameter uses its
automatic region list, while the supplied parameter restricts that side of the
deployment combinations. Omitting both parameters enables the broadest search;
it does not select `centralindia` by default.
Only explicitly supplied parameters are forwarded to the coordinator;
omitted parameters use the coordinator's defaults, omitted regions are not
passed as null values, and the two region inputs are forwarded independently.
The main section calls `New-JumpstartLocalBox @PSBoundParameters`, also forwarding
explicit common parameters such as `-Verbose`. The coordinator handles template
checkout, region selection, quota checks, deployment retries, and post-deployment
configuration; `New-JumpstartLocalBoxDeployment` performs each Bicep deployment.

Both region parameters accept one or more regions. They can be different because
`Location` controls where the Azure-hosted deployment resources are created,
while `azureLocalInstanceLocation` controls the Azure Local instance's
registration region. The script processes each `Location` in order and, for
each one, tries each `azureLocalInstanceLocation` in order. Supplying two
values to each parameter therefore provides up to four deployment combinations:

```powershell
.\New-JumpstartLocalBox.ps1 `
  -Location @('centralus', 'eastus') `
  -azureLocalInstanceLocation @('southcentralus', 'eastus') `
  -Verbose
```

For each `Location`, the script first checks for a positive quota-based estimate
for the selected `-vmSize`. The helper takes the lower of the raw remaining
VM-family quota and the regional core quota divided by the SKU's vCPU count.
Because the family quota is not also divided by the vCPU count, the estimate is
not a guaranteed deployable VM count. A location with no reported availability
is skipped; a positive result does not guarantee sufficient family quota,
physical capacity, or that SKU restrictions permit deployment.
Despite its name, `AvailablePerVMQuota` contains remaining family vCPUs;
`AvailablePerCoreQuota` is a whole-VM count based on the regional `cores` quota.
The helpers do not query the separate Spot vCPU quota; they cannot validate Spot
quota when `-Spot` is supplied. Quota API failures produce warnings, but the quota
helpers' arithmetic is not guarded against missing limits or zero quota, so those
cases may not yield a usable estimate.
If deployment returns a non-success provisioning state, the script requests removal
of that attempt's generated resource group and tries the next
`azureLocalInstanceLocation`. If those combinations fail, it moves to the next
`Location` and checks quota there. It stops at the first successful deployment
and continues with LocalBox configuration; it does not try the remaining
regions after success.

The script can therefore make multiple deployment attempts before completing.
Retries handle non-success deployment results, not every terminating error;
a terminating error can interrupt the workflow.
Cleanup of a failed attempt is started asynchronously, so verify failed
resource groups and any remaining resources in the Azure portal before
re-running the script; leftover resources can continue to incur charges. If no
configured combination succeeds, the LocalBox configuration and any requested
AVD image/VM steps do not have a successful deployment to continue with.

### Readiness and failure-handling limitations

- Arc machine and cluster checks poll every five minutes with no timeout.
  The machine loop compares expected node-name strings with machine objects,
  not their `Name` properties, and exits when `Compare-Object` returns differences.
  It does not reliably establish that both expected nodes are ready or validate
  their provisioning/connectivity states.
- Only the cluster loop explicitly checks for `Succeeded` and `Connected`.
  Monitoring setup separately verifies that the requested node names exist;
  this does not establish full workload readiness.
- Provider registration also waits without a timeout. If progress stalls,
  inspect registration and deployment status rather than waiting indefinitely.
- Nonterminating errors can allow later steps to run. The final `Done ...`
  message or a resource lock is not proof that every image import, VM build,
  or configuration step succeeded. Use the
  [verification checklist](#verify-the-deployment).
- Terminating errors can leave a partial deployment without a resource lock,
  temporary disks or SAS access still present, and a transcript still running.
  Cleanup is not guaranteed by a `finally` block.
- Re-running the entry point creates another lab with a new generated resource
  group name; it is not a resume or repair operation for an existing deployment.

### Helper-level cluster selection

The following settings apply to individual helper calls; `ClusterName` is not
a top-level script parameter:

- `Set-LocalClusterInsightSetup -ClusterName '<cluster-name>'` uses the
  supplied cluster name for cluster lookup and Azure Monitor extension setup.
  It defaults to `localboxcluster`. Its `LogAnalyticsWorkSpaceName` parameter is
  still overwritten internally with `LocalBox-Workspace`.
- `Set-LocalClusterInsightSetup -NodeName @('AzLHOST1', 'AzLHOST2')` selects
  the Arc machines that receive monitoring configuration. These are the defaults;
  other Arc-enabled guest VMs in the resource group are excluded.
- `New-AzLocalAVD -ClusterName '<cluster-name>'` accepts an optional, non-empty
  cluster name, defaulting to `localboxcluster`. This value selects the cluster
  in the Azure portal VM images status URL only. It is not forwarded to the
  Marketplace or Compute Gallery image-import helpers, which retain their
  default cluster selection; it does not retarget the entire AVD workflow.

The main workflow calls both helpers without `-ClusterName`, so normal script
execution continues to use `localboxcluster`.

### Monitoring behavior

`Set-LocalClusterInsightSetup` validates the cluster, fixed
`LocalBox-Workspace` workspace, and selected nodes before completing setup.
It installs missing Azure Monitor Agent extensions on the cluster and nodes,
waits for node extension jobs, and reuses existing extensions without reconciling
their settings.

The helper creates a data collection endpoint (DCE) and data collection rule
(DCR) when absent. A new rule collects memory, network, CPU, and RDMA performance
counters every 10 seconds, SDDC management events 3000 through 3004, and Windows
Health operational events into Log Analytics. Existing rules are reused, not
updated; a rule referencing a different endpoint produces a warning.

Each selected node gets a missing DCR association, and the helper verifies all
selected nodes are associated before returning. Missing nodes, failed node
extension jobs, or missing final associations cause terminating errors.
The returned summary contains `Cluster`, `LogAnalyticsWorkSpace`,
`DataCollectionEndpoint`, `DataCollectionRule`, and `Nodes`.

### Logical-network verification

`New-VMLogicalNetwork` uses Azure VM Run Command to invoke
`C:\LocalBox\Configure-VMLogicalNetwork.ps1` with `pwsh` on `LocalBox-Client`,
after adding the Azure CLI directory to the guest's `PATH`. It then queries
`localbox-vm-lnet-vlan200` and raises a terminating error if the network is missing.
That lookup establishes that the named resource exists; it does not independently
validate the guest script's exit code or the network's settings.

## Run the deployment

### Start a deployment

1. Read the official [Getting Started](https://jumpstart.azure.com/azure_jumpstart_localbox/getting_started)
   and [Azure Bicep deployment](https://jumpstart.azure.com/azure_jumpstart_localbox/deployment_az)
   guides.
2. Review the configuration and security/cost notes in this README and in the
   script. Confirm the active Azure tenant and subscription before proceeding.
   Sign in and select the intended subscription first, particularly when using
   explicit regions or `-SubscriptionId`: region validation and subscription
   defaults are evaluated before the main section's sign-in loop.

   ```powershell
   Connect-AzAccount
   Set-AzContext -Subscription '<subscription-id>'
   Get-AzContext | Select-Object Account, Tenant, Subscription
   ```
3. Open a PowerShell session in this folder and run:

   ```powershell
   .\New-JumpstartLocalBox.ps1
   ```

   This runs the LocalBox workflow with non-Spot pricing and without the
   additional AVD image imports and sample VMs.

4. Complete the credential prompt and any Azure sign-in or RDP prompts. Monitor
   the deployment in the Azure portal and the PowerShell transcript. The script
   copies the deployment blade URL to the clipboard when it starts the Bicep
   deployment.

### Enable diagnostics

To enable timestamped diagnostic messages, run with the common `-Verbose` parameter:

```powershell
.\New-JumpstartLocalBox.ps1 -Verbose
```

Verbose output includes Bicep and Git command discovery details, resource-provider
registration wait messages, the selected region lists, and quota-check results.
It also lists resource-group deployment names and provisioning states after the
Bicep deployment, after the initial five-minute post-deployment wait, and during
the Arc machine and cluster readiness polling. During those readiness checks,
it includes step progress read from the LocalBox client's deployment log.
It can also be enabled when supplying explicit region parameters.

### Choose regions and host settings

Invocations that omit both region parameters use automatic region selection and
can attempt deployments across multiple combinations. To limit attempts to
one deployment region and one Azure Local instance region, provide both
parameters explicitly. For example:

```powershell
.\New-JumpstartLocalBox.ps1 -Location 'centralus' -azureLocalInstanceLocation 'southcentralus'
```

To use `centralindia` for both regions, specify it explicitly:

```powershell
.\New-JumpstartLocalBox.ps1 -Location 'centralindia' -azureLocalInstanceLocation 'centralindia'
```

To choose the v5 host VM SKU and a different template checkout directory:

```powershell
.\New-JumpstartLocalBox.ps1 `
  -Location 'centralus' `
  -azureLocalInstanceLocation 'southcentralus' `
  -vmSize 'Standard_E32s_v5' `
  -GitDir 'C:\Jumpstart' `
  -SubscriptionId (Get-AzContext).Subscription.Id `
  -Verbose
```

### Opt in to Spot pricing

To request Azure Spot pricing for the LocalBox host, add `-Spot`:

```powershell
.\New-JumpstartLocalBox.ps1 `
  -Location 'centralus' `
  -azureLocalInstanceLocation 'southcentralus' `
  -Spot -Verbose
```

You can combine `-Spot` with `-AVD`. Omitting `-Spot` or explicitly passing
`-Spot:$false` requests non-Spot pricing. Spot capacity is not guaranteed, and the
host VM can be evicted; the quota helpers do not check the separate Spot vCPU quota.

### Include the optional AVD image and VM workflow

To include the optional AVD image and VM workflow, add `-AVD`. For example,
with explicit regions and verbose diagnostics:

```powershell
.\New-JumpstartLocalBox.ps1 `
  -Location 'centralindia' `
  -azureLocalInstanceLocation 'centralindia' `
  -AVD -Verbose
```

The switch adds image and VM provisioning to the deployment; it does not
register the VMs with Azure Virtual Desktop. Image imports and VM builds can
take hours and incur additional compute and storage charges.

The Log Analytics region must pass the script's runtime validation, and the
Azure Local instance region must be in the parameter's supported-region
`ValidateSet`. Check the latest official Jumpstart guidance for current regional
availability before deploying.

## Outputs and deployed resources

- **Azure resources:** A uniquely named resource group, the Azure-hosted
  LocalBox client and supporting infrastructure, Azure Local and Arc resources,
  monitoring resources, and other resources required by the deployment.
  Additional images and sample VMs intended for AVD scenarios are created only
  when `-AVD` is supplied.
- **PowerShell transcript:** A timestamped `.txt` file beside the script.
- **Bicep parameters:** A generated `main.bicepparam` file in the cloned
  `azure_arc\azure_jumpstart_localbox\bicep` directory.
- **RDP session:** A full-screen connection to the LocalBox client. Its
  credentials are saved in Windows Credential Manager.
- **Resource lock:** A `CanNotDelete` lock on the successful deployment's
  resource group, if execution reaches the locking step.
- **PowerShell output:** Provider registration details, transcript status,
  the monitoring configuration summary, and any uncaptured helper output.
  The script does not return a single deployment result object.

The generated Bicep parameter file includes the Windows administrator
credentials supplied to the deployment. Protect this file, the transcript,
clipboard contents, and any terminal output as sensitive. Review the generated
file and remove it securely when it is no longer needed, subject to your
organization's retention requirements.

## Verify the deployment

Use the actual resource group name shown in the deployment output or Azure portal.
The following queries are read-only; run them in the intended Azure context:

```powershell
$ResourceGroupName = '<deployed-resource-group-name>'

Get-AzResourceGroupDeployment -ResourceGroupName $ResourceGroupName |
  Select-Object DeploymentName, ProvisioningState

Get-AzStackHciCluster -ResourceGroupName $ResourceGroupName -ClusterName 'localboxcluster' |
  Select-Object Name, ProvisioningState, ConnectivityStatus

Get-AzConnectedMachine -ResourceGroupName $ResourceGroupName |
  Select-Object Name, ProvisioningState, Status

Get-AzStackHCIVMLogicalNetwork -ResourceGroupName $ResourceGroupName -Name 'localbox-vm-lnet-vlan200'
```

- Confirm the cluster reports `Succeeded` and `Connected`, and verify both
  `AzLHOST1` and `AzLHOST2` are present and connected.
- Review the Azure Monitor Agent extensions and DCR associations for both
  nodes. Verify data arrives in `LocalBox-Workspace`; an existing association
  alone does not prove ingestion is working.
- Confirm the logical network's settings match the lab, not just that its
  resource exists.
- If you supplied `-AVD`, review image provisioning states and VM job errors,
  verify the sample VMs are usable and have TPM and Secure Boot enabled,
  and confirm temporary export disks have been removed. The VMs still require
  separate AVD configuration.
- Check the transcript for errors and warnings and confirm the resource-group
  lock exists. A successful Bicep deployment alone does not validate the later
  configuration stages.

## Clean up the lab

1. Confirm the subscription and exact lab resource group. Identify anything
   that must be retained before requesting deletion.
2. Remove the lab's `CanNotDelete` resource-group lock, then delete the intended
   resource group through the Azure portal or your approved cleanup process.
   Review other locks and dependencies if deletion is blocked.
3. Wait for deletion to finish. Check all failed-attempt resource groups too;
   their asynchronous cleanup may not have completed.
4. Verify no temporary export disks or disk SAS access remain from interrupted
   imports. Review any lab resources outside the deleted group separately.
5. Remove saved RDP credentials from Windows Credential Manager. Securely remove
   generated parameter files and transcripts when no longer needed, following
   your organization's retention requirements.

Deleting Azure resources does not remove local files, saved credentials, or
subscription-level provider registrations.

## Security and cost considerations

- **Azure charges continue while resources exist.** Compute, storage, networking,
  monitoring, and other resources can incur charges even when the lab is idle.
  Review the [LocalBox FAQ](https://jumpstart.azure.com/azure_jumpstart_localbox/faq)
  and remove the deployment when finished.
- **Successful deployments are protected by a resource lock.** Remove the
  `CanNotDelete` lock before deleting the resource group. Check for other locks,
  dependencies, and resources created outside the group before cleanup.
- **RDP/JIT access is enabled.** The script creates a JIT policy for the RDP
  port, discovers the caller's public IP through an external service, requests
  temporary access, stores credentials in Credential Manager, and opens RDP.
  Verify the port, access policy, and network exposure meet your organization's
  requirements. The RDP helper waits for the client's window title before
  attempting foreground activation and connection-prompt automation. If the RDP
  process exits during that wait or prompt automation fails, the helper reports
  a warning. Verify the connection manually if the prompts are not completed.
  The JIT request grants access from the caller's public IPv4 address for three
  hours. Fixed prompt keystrokes depend on window focus and prompt language.
- **Credentials are handled in multiple places.** The Windows administrator
  password is passed to the Bicep deployment and written to the generated
  parameter file. The helper `Add-RDPCredential` also writes the user name and
  plain-text password to host output. Keep the transcript and console private.
  Saved RDP credentials persist after the session ends; remove them through
  Windows Credential Manager when no longer needed.
- **Gallery exports grant temporary disk access.** The top-level AVD workflow
  waits for imports, then revokes access to and deletes managed disks tagged
  `ToBeCleaned=true`, waiting for each cleanup stage. That tag selects all matching
  disks in the resource group, including disks from earlier runs. Do not apply
  it to disks that must be retained. An interruption can leave disks or SAS access
  behind; verify cleanup rather than assuming it succeeded. Individual gallery
  imports with `-AsAJob` require caller-managed cleanup, while calls without the
  switch revoke access and wait for disk deletion before awaiting import jobs.
  This can interrupt provisioning.
  Verbose output can include SAS URLs; protect it and the transcript accordingly.
- **Non-Spot pricing is the default.** Do not assume previous Spot pricing
  applies when estimating costs. Supply `-Spot` to opt in to Azure Spot pricing;
  Spot capacity may be unavailable and the host VM may be evicted. The quota
  helpers do not validate the separate Spot vCPU quota.
- **Resource providers are registered at subscription scope.** Provider
  registrations are not automatically undone when the LocalBox resource group
  is deleted.

## Functions in the script

The file defines helper functions for:

- Generating VM passwords (`New-RandomPassword`) and checking them through its
  nested `Test-PwnedPassword` helper. The breach check uses the Have I Been Pwned
  range API, sending only the first five hexadecimal characters of the password's
  SHA-1 hash and comparing the returned suffixes locally.
- Storing Windows RDP credentials and optionally opening a connection
  (`Add-RDPCredential`).
- Querying regional VM and vCPU quota (`Get-AzVMQuota`, `Get-AzCoreQuota`) and
  estimating capacity for a VM SKU (`Get-AzAvailableComputeResourceSku`).
- Coordinating template checkout, region selection, quota checks, deployment
  retries, and post-deployment configuration (`New-JumpstartLocalBox`).
- Creating the LocalBox resource group and deploying the Bicep template for
  each attempt (`New-JumpstartLocalBoxDeployment`).
- Polling Azure Arc machines and waiting for Azure Local cluster connectivity,
  subject to the readiness limitations described above
  (`Wait-AzConnectedMachine`).
- Configuring Azure Monitor collection (`Set-LocalClusterInsightSetup`).
- Configuring the LocalBox VM logical network (`New-VMLogicalNetwork`).
- Coordinating the optional image imports, portal image-status view,
  temporary-disk access revocation and cleanup, failure reporting, and sample
  VM jobs (`New-AzLocalAVD`).
- Discovering cluster-specific Marketplace image versions as URN strings or
  structured objects (`Get-MicrosoftEdgeMarketPlaceImage`).
- Importing Windows 11 AVD Marketplace and Compute Gallery images and creating
  Azure Local VMs for AVD scenarios (`New-AzLocalAVDVMImage`,
  `New-AzureLocalVMImageFromAzureComputeGalleryImage`, and `New-AzLocalAVDVM`).
  The VM helper enables TPM and Secure Boot on each generated sample VM.

These functions are defined in a script that also runs the full workflow at the
end of the file. It is therefore **not a function-only module**: dot-sourcing
the file to import functions also executes its deployment workflow.

### Password-generation helper

The main workflow prompts for administrator credentials; it does not call
`New-RandomPassword` to generate them. An individual deployment-helper call using
the separate username/password parameter set defaults to an online-generated
password copied to the clipboard.

`New-RandomPassword` selects a length once per call, with an inclusive
`minLength` (default 12) and exclusive `maxLength` (default 15), and reuses that
length for every candidate. Local generation uses `System.Web.Security.Membership`;
`-Online` retrieves a candidate from DinoPass. Both paths require network access
for the Have I Been Pwned breach check. Generation retries have no attempt limit,
and a breach-check request error terminates the call.

`-AsSecureString` changes the returned value only; it does not prevent exposure
through DinoPass or the clipboard when those options are used. For a locally
generated 16-character password, the helper's help includes:

```powershell
New-RandomPassword -minLength 16 -maxLength 17 -nonAlphaChars 4 -AsSecureString
```

This example requires the function definition to be loaded and the local
`System.Web` dependency to be available; do not dot-source the deployment script
solely to run it.

### Function help

The script has script-level comment-based help. All 16 helpers, including
the `New-JumpstartLocalBox` coordinator and the nested `Test-PwnedPassword`
helper, have comment-based help with a synopsis, description, parameter topics,
examples, inputs, and outputs. The help documents operational limitations,
credential and clipboard side effects, quota units and failure cases, the AVD job
and cleanup paths, and helper-level cluster selection. Script and coordinator
help include the opt-in `Spot` parameter, and gallery-import help describes the
cleanup-before-wait limitation and caller-managed cleanup examples. The deployment
helper documents its `Credential` parameter set as an alternative to separate
administrator username and password parameters.

Read the script-level help without starting a deployment:

```powershell
Get-Help .\New-JumpstartLocalBox.ps1 -Full
Get-Help .\New-JumpstartLocalBox.ps1 -Examples
```

Read the help blocks in [`New-JumpstartLocalBox.ps1`](./New-JumpstartLocalBox.ps1)
without running the deployment. In a session where the relevant helper definitions
are already loaded, use PowerShell's help commands:

```powershell
Get-Help New-JumpstartLocalBox -Full
Get-Help New-JumpstartLocalBoxDeployment -Full
Get-Help Get-MicrosoftEdgeMarketPlaceImage -Examples
Get-Help New-AzLocalAVD -Parameter AsAJob
Get-Help New-RandomPassword -Parameter maxLength
```

Do not dot-source the script solely to load help: doing so starts the deployment.
The nested password-check helper is local to `New-RandomPassword`, not a
standalone command available after loading the outer function.
The script and all helpers except `Get-MicrosoftEdgeMarketPlaceImage` do not
accept pipeline input. Marketplace discovery accepts cluster objects through
`-Cluster`; it does not bind individual cluster properties from the pipeline.

### Marketplace discovery helper

`Get-MicrosoftEdgeMarketPlaceImage` accepts either `ResourceGroupName` with an
optional `ClusterName` (default: `localboxcluster`), or one or more Azure Stack HCI
cluster objects through `-Cluster` or the pipeline. It uses the current Azure
context and queries offers through the Azure Resource Manager batch endpoint.
Use clusters in the active subscription. The offers request uses preview API
version `2023-08-01-preview`.

Without `-URN`, it lists every available SKU version in the service's listing
order. `-URN` accepts one or more
`publisher:offer:sku:version` identifiers and applies the version-resolution rules
described above. The default output is URN strings; `-AsObject` returns objects
with `ClusterId`, `PublisherName`, `Offer`, `Sku`, and `Version`, which the import
helper uses directly.
Clusters outside the active subscription are skipped with a warning. Unknown
publishers, offers, or SKUs produce no matching image; version fallback requires
available versions for the requested offer and SKU. A handled web-request failure
is reported with warnings and returns `$false` instead of image records.

## Troubleshooting and further reading

### Common issues

| Symptom | What to check |
| --- | --- |
| Region validation or subscription lookup fails before sign-in | Run `Connect-AzAccount`, select the intended subscription with `Set-AzContext`, and retry with regions allowed by the script. Parameter validation runs before its sign-in loop. |
| No quota reported or quota arithmetic errors | Check VM-family and regional vCPU quota in the selected subscription and region. With `-Spot`, also check Spot quota separately. Missing quota data is not evidence of available capacity. |
| Provider registration does not complete | Check registration states and subscription permissions in the Azure portal. The registration loop has no timeout. |
| Cluster readiness appears stuck | Inspect deployment operations and `C:\LocalBox\Logs\New-LocalBoxCluster.log` inside `LocalBox-Client`. The readiness loops have no timeout; check the cluster and both Arc nodes directly. |
| RDP does not open or prompts remain | Check the public DNS name, JIT request, saved credentials, and interactive desktop. Complete prompts manually if window automation fails. |
| Logical network is missing | Inspect Run Command output and confirm `pwsh`, Azure CLI, and `C:\LocalBox\Configure-VMLogicalNetwork.ps1` are available inside `LocalBox-Client`. |
| Gallery image imports fail | Check image compatibility, job errors, SAS expiry, and source-disk availability. Direct gallery-helper calls without `-AsAJob` clean up source disks before awaiting imports. |
| A rerun creates another resource group | This is expected: the entry point creates a new lab, not a resumed deployment. Inspect and clean up earlier attempts before retrying. |
| Transcript remains active after an error | After collecting diagnostics, use `Stop-Transcript` in the same PowerShell session. Treat the transcript as sensitive. |
| Resource-group deletion is blocked | Remove the lab's `CanNotDelete` lock and review any additional locks or dependencies. |

### Official documentation

- [LocalBox Getting Started](https://jumpstart.azure.com/azure_jumpstart_localbox/getting_started)
- [Deploy LocalBox with Azure Bicep](https://jumpstart.azure.com/azure_jumpstart_localbox/deployment_az)
- [Connect to and complete cloud deployment](https://jumpstart.azure.com/azure_jumpstart_localbox/cloud_deployment)
- [Use LocalBox](https://jumpstart.azure.com/azure_jumpstart_localbox/using_localbox)
- [LocalBox FAQ](https://jumpstart.azure.com/azure_jumpstart_localbox/faq)
- [LocalBox troubleshooting](https://jumpstart.azure.com/azure_jumpstart_localbox/troubleshooting)
- [Azure Arc Jumpstart LocalBox documentation source](https://github.com/Azure/arc_jumpstart_docs/tree/main/docs/azure_jumpstart_localbox)
- [Arc Jumpstart deployment templates](https://github.com/microsoft/azure_arc/tree/main/azure_jumpstart_localbox)
