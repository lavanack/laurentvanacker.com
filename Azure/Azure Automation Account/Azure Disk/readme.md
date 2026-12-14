# Azure managed disk conversion with Azure Automation

These PowerShell scripts deploy and run a scheduled Azure Automation job that converts **Standard HDD managed disks (`Standard_LRS`) attached to deallocated VMs** to **Standard SSD (`StandardSSD_LRS`)** by default. VM tags can override the target disk SKU.

> **Warning:** The deployment script deletes any existing resource group with the generated name, including all its resources, without confirmation. The runbook changes disk SKUs across the selected subscription and can change costs. Review both scripts and test in a non-production subscription first. Neither script implements a preview mode.

## Files

| Script | Purpose | Where to run |
| --- | --- | --- |
| [New-SetSSDDiskRunBook.ps1](./New-SetSSDDiskRunBook.ps1) | Creates the resource group, Automation account, managed identity role assignment, published runbook, and schedule. | An authenticated PowerShell session with deployment permissions. |
| [SetSSDDiskRunBook.ps1](./SetSSDDiskRunBook.ps1) | Finds eligible disks and updates their SKUs using the Automation account's system-assigned managed identity. | Azure Automation with the required modules available. |

Both scripts have empty parameter blocks. Configuration is defined in the scripts, not supplied through command-line parameters.

## Prerequisites

### Deployment environment

- PowerShell 5 or later, as declared by the deployment script. Use an environment compatible with its Azure authentication assemblies and `System.Net.WebClient` usage.
- The `Az.Accounts`, `Az.Automation`, and `Az.Resources` modules.
- An Azure account with permission to create/delete resource groups, manage Automation resources, and create role assignments at subscription scope.
- HTTPS access to Azure Resource Manager and `raw.githubusercontent.com` for Azure Naming Tool data and the runbook source.

Authenticate and select the intended subscription **before** running the deployment script. It queries Azure locations before reaching its internal authentication loop.

### Automation runtime

- The `Az.Accounts`, `Az.Resources`, and `Az.Compute` modules, with versions compatible with the selected runtime.
- An enabled system-assigned managed identity on the Automation account.
- Permission for that identity to read VMs/disks and update disks. The deployment script grants **Virtual Machine Contributor at subscription scope**.

The deployment script does not explicitly configure a runtime version or install the runbook's module dependencies. Verify them before the first job. Although the runbook declares PowerShell 3.0 as its minimum, its actual runtime requirements also depend on the installed Az module versions.

## Deployment

1. Review the settings in [New-SetSSDDiskRunBook.ps1](./New-SetSSDDiskRunBook.ps1):

   | Setting | Default behavior |
   | --- | --- |
   | `$Location` | `EastUS` |
   | `$Project` / `$Role` | `automation` / `disk` |
   | Resource names | Azure Naming Tool prefixes, project, role, region abbreviation, and a random three-digit suffix |
   | Runbook name | Azure Naming Tool runbook prefix followed by `-SetSSDDisk` |
   | Schedule | Every day at 04:00 in the deployment computer's local time zone |
   | Runbook source | The hosted script on this repository's `master` branch |

2. From the directory containing the scripts, authenticate and deploy:

   ```powershell
   Connect-AzAccount
   Set-AzContext -Subscription '<subscription-id>'
   .\New-SetSSDDiskRunBook.ps1 -Verbose
   ```

3. In the Azure portal, open the created Automation account. Verify its identity, role assignment, runtime modules, published runbook content, and schedule time zone.
4. Review the target VMs, disk SKUs, and tags before manually starting a runbook job or allowing the scheduled job to run.

### What deployment does

1. Downloads Azure Naming Tool location and resource type abbreviations.
2. Generates resource names. If the generated resource group already exists, deletes it.
3. Creates the resource group and an Automation account with a system-assigned identity.
4. Waits 30 seconds, then assigns Virtual Machine Contributor to the identity at subscription scope. This fixed delay does not guarantee identity or RBAC propagation has completed.
5. Creates the schedule named `Azure Disk - Set Configuration`. The first run is at 04:00 today, or tomorrow if that time has passed.
6. Downloads the remote source to calculate its SHA256 hash, then creates or updates and publishes the runbook through the Azure Automation REST API.
7. Registers the runbook with the schedule.

> **Local edits are not deployed automatically.** Publication uses the raw GitHub URL in the deployment script, not the adjacent local runbook file. To deploy modified code, publish it to an accessible source URI and update the deployment script accordingly, or import and publish it separately in Azure Automation.

Each deployment chooses a random suffix; rerunning is not an update-in-place workflow. It can create another set of resources or delete an existing resource group if its generated name collides. Deployment failures can leave partial resources and role assignments.

## Runbook behavior

[SetSSDDiskRunBook.ps1](./SetSSDDiskRunBook.ps1):

1. Disables Azure context autosave for the process.
2. Authenticates with the system-assigned managed identity and selects the subscription returned by that connection.
3. Collects disk SKU overrides from VM tags throughout that subscription.
4. Selects OS and data disks attached to VMs whose power state is `VM deallocated`, retaining only disks with SKU `Standard_LRS`.
5. Requests each disk's tagged target SKU, or `StandardSSD_LRS` if no override exists.
6. Writes Azure context objects and disk selection/conversion messages to the job output stream.

The runbook does **not** stop or start VMs. It does not process running VMs, stopped-but-allocated VMs, unattached disks, or disks already using a SKU other than `Standard_LRS`.

Only the initially eligible Standard HDD disks are considered. For example, changing a tag after a disk has been converted to Standard SSD will not make a subsequent run convert it to Premium SSD.

## VM tag overrides

Add tags to **VM resources**, not disk resources:

| Tag name (requested SKU) | Tag value (disk names) | Effect on eligible disks |
| --- | --- | --- |
| `Premium_LRS` | `DataDisk01,DataDisk02` | Requests Premium SSD for those disk names. |
| `StandardSSD_ZRS` | `DataDisk03` | Requests zone-redundant Standard SSD for that disk name. |
| No matching override | Not applicable | Requests `StandardSSD_LRS`. |

Use the exact disk resource names, separated by commas without surrounding spaces.

Important limitations:

- Tag names are selected using `(^.*_.RS$)`. This is a naming pattern, **not validation** of Azure SKU support.
- Tags are collected from **all VMs in the subscription**, not just deallocated VMs.
- The override lookup uses only the disk name, not a resource ID, resource group, or owning VM. A tag on one VM can affect same-named eligible disks elsewhere in the subscription.
- Conflicting mappings overwrite earlier entries as tags are enumerated. Do not rely on an enumeration order to resolve conflicts.
- Disk conversion support depends on the source/target SKU, VM, region, and Azure restrictions. A matching tag does not make an otherwise unsupported conversion valid.
- An override can request `Standard_LRS`, leaving an eligible disk unchanged rather than converting it to SSD.

### Fallback behavior

If a tagged conversion throws an exception, the catch block attempts `StandardSSD_LRS` only if the **in-memory** disk object's SKU differs from that default. The object is modified before the update request; it is not refreshed from Azure before the fallback check.

The fallback is not guaranteed to run or succeed. Non-terminating PowerShell errors do not necessarily enter the catch block. Review job errors and warnings and verify the actual disk SKU in Azure rather than treating a conversion message as confirmation.

## Monitoring and troubleshooting

In the Automation account, open the runbook's **Jobs** view and inspect its output, warning, and error streams.

| Symptom | Checks |
| --- | --- |
| Deployment fails during initial location discovery | Authenticate first and verify the active subscription. |
| Resource creation or role assignment fails | Check caller permissions, resource naming, identity availability, and RBAC propagation. Inspect existing resources before retrying deployment. |
| The job cannot authenticate or access disks | Verify the system-assigned identity, its subscription access, and role assignment propagation. |
| Compute commands are unavailable | Verify that `Az.Compute` and its dependencies are available in the runbook runtime. |
| No disks are selected | Verify that the VMs are deallocated, the disks use `Standard_LRS`, and the job is using the intended subscription. |
| A tag has no effect | Check that it is on a VM, matches the naming pattern, names an eligible disk, and does not conflict with another VM's tags. |
| A conversion fails | Check Azure disk conversion restrictions, regional SKU availability, permissions, and the actual resulting disk SKU. |
| Local runbook changes are missing in Azure | Check the configured remote source URI and the published runbook content. |

Disable or unlink the schedule to stop future scheduled runs. Deleting the Automation resources does not revert disk SKU changes already made; plan any reversal separately under Azure's conversion restrictions.

## Built-in help and REST helpers

Read the comment-based help without executing the deployment:

```powershell
Get-Help .\New-SetSSDDiskRunBook.ps1 -Full
Get-Help .\SetSSDDiskRunBook.ps1 -Full
```

The deployment script also defines three internal REST helpers:

| Function | Purpose |
| --- | --- |
| `Get-AzAPIAutomationRunbookDefinition` | Retrieves published source content. |
| `Get-AzAPIAutomationRunbook` | Retrieves runbook metadata, not source content. |
| `New-AzAPIAutomationPowerShellRunbook` | Creates or updates and publishes a PowerShell runbook from a URI with a SHA256 content hash. |

These helpers use the current authenticated Azure context and API version `2023-11-01`. The deployment workflow calls the publishing helper; the retrieval helpers are available in the source but are not used by that workflow. Their caught HTTP exceptions produce warnings and return parsed error responses rather than guaranteed successful results.

Do not dot-source the deployment script merely to load the helpers: doing so also executes its resource deployment and deletion logic.

## References

- [Azure Automation runbooks with a managed identity](https://learn.microsoft.com/en-us/azure/automation/learn/powershell-runbook-managed-identity)
- [Convert Azure managed disk types](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-convert-types)
- [Azure Automation Runbook REST API](https://learn.microsoft.com/en-us/rest/api/automation/runbook)
- [Azure Naming Tool](https://github.com/mspnp/AzureNamingTool)
