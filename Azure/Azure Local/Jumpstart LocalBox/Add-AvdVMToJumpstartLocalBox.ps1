<#
This Sample Code is provided for the purpose of illustration only
and is not intended to be used in a production environment.  THIS
SAMPLE CODE AND ANY RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT
# WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS
FOR A PARTICULAR PURPOSE.  We grant You a nonexclusive, royalty-free
right to use and modify the Sample Code and to reproduce and distribute
the object code form of the Sample Code, provided that You agree:
(i) to not use Our name, logo, or trademarks to market Your software
product in which the Sample Code is embedded; (ii) to include a valid
copyright notice on Your software product in which the Sample Code is
embedded; and (iii) to indemnify, hold harmless, and defend Us and
Our suppliers from and against any claims or lawsuits, including
attorneys' fees, that arise or result from the use or distribution
of the Sample Code.
#>

# Prerequisites: https://jumpstart.azure.com/azure_jumpstart_localbox/deployment_az

#requires -Version 5 -Modules 'Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Quota', 'Az.Security', 'Az.ConnectedMachine', 'Az.Monitor', 'Az.OperationalInsights', 'Az.StackHCI', 'Az.StackHCIVM'

<#
.SYNOPSIS
Runs the image and sample VM workflow against an existing Jumpstart LocalBox lab.

.DESCRIPTION
Reads the function-definition region from the adjacent New-JumpstartLocalBox.ps1
file and dot-sources only that block into this script's scope. This makes the
helpers available to the workflow without running the source script's main
LocalBox deployment section.

Lists resource groups matching rg-az-local-* in the active Azure subscription
using Out-GridView. After a single selection, looks up the existing
localbox-vm-lnet-vlan200 logical network and prompts for local administrator
credentials for the sample VMs.

Calls New-AzLocalAVD -AsAJob for the selected resource group. That helper imports
Windows 11 AVD Marketplace images and the latest version of each discovered
Azure Compute Gallery image definition in the active subscription. It waits for
imports, revokes access to and deletes temporary export disks tagged
ToBeCleaned=true in the target resource group, and creates VMs from all images
there whose provisioning state is Succeeded. It waits for VM jobs before returning.

Does not deploy a new LocalBox lab, sign in to Azure, switch subscriptions, or
register resource providers. Creating images and VMs does not create an AVD host
pool, workspace, or application group, join VMs to a domain, or register them as
session hosts. The script accepts no application-specific parameters.

.EXAMPLE
.\Add-AvdToJumpstartLocalBox.ps1

Loads the adjacent script's helpers, opens the existing-lab selection dialog,
and prompts for VM administrator credentials before running the image and VM
workflow. Requires an authenticated Azure context.

.EXAMPLE
Connect-AzAccount
Set-AzContext -Subscription '<subscription-id>'
.\Add-AvdToJumpstartLocalBox.ps1

Signs in and selects the intended subscription before listing its matching
resource groups. Replace the subscription placeholder before running.

.EXAMPLE
Get-Help .\Add-AvdToJumpstartLocalBox.ps1 -Full

Reads this help without opening the selection dialog or creating Azure resources.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
None.
The AVD coordinator stores VM job results internally rather than returning them.
Diagnostic messages and errors can still be displayed.

.NOTES
Requires an interactive Windows desktop with Out-GridView, compatible versions
of the required Az modules, an authenticated Azure context, and permissions for
the image, disk, network-interface, and VM operations. The selected resource group
must already contain a configured LocalBox cluster, custom location, and logical
network. The script assumes the default localboxcluster cluster name.

Keep New-JumpstartLocalBox.ps1 beside this script. Extraction requires its
Function definitions and Main region markers to remain unique and in that order.
Helpers do not need to be preloaded. Do not dot-source either complete script
solely to import functions: each also executes its main workflow.

Cancelling the resource-group picker and a missing logical network are not
validated before subsequent commands run. Verify the selected subscription and
lab before proceeding. Cluster and subscription selection use the helper defaults
and active Azure context; the local ClusterName and SubscriptionId assignments
are not forwarded to the coordinator.

Clears the console and error history, changes the current directory to this
script's folder, and forces verbose output while running. The current directory
is not restored. The script does not start a transcript; verbose helper output
can include disk SAS URLs and must be treated as sensitive.

Image and VM provisioning can take hours and incur charges. Cleanup targets all
matching tagged disks in the resource group, including disks from earlier runs;
reserve ToBeCleaned=true for temporary export disks. An interruption can leave
disks or SAS access behind. Existing locks can block deletion. Review job errors
and resulting resources; waiting for jobs is not proof of successful provisioning.
This script does not support WhatIf or Confirm.

.LINK
https://jumpstart.azure.com/azure_jumpstart_localbox/using_localbox

.LINK
New-AzLocalAVD
#>
[CmdletBinding(PositionalBinding = $false)]
param
(
)

#region Main
Clear-Host
$null = Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve paths relative to this script rather than the caller's working directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir 
$VerbosePreference = "continue"

#region Extract helper definitions without running the deployment entry point
$NewJumpstartLocalBoxScriptFilePath = Join-Path -Path $CurrentDir -ChildPath "New-JumpstartLocalBox.ps1"
$NewJumpstartLocalBoxScriptFileContent = Get-Content -Path $NewJumpstartLocalBoxScriptFilePath -Raw
$StartIndex = [regex]::Matches(($NewJumpstartLocalBoxScriptFileContent), "(?m)^#region Function definitions")
$EndIndex = [regex]::Matches(($NewJumpstartLocalBoxScriptFileContent), "(?m)^#region Main")

# Extraction depends on these region markers remaining unique and in this order.
$FunctionDefinitionsContent = $NewJumpstartLocalBoxScriptFileContent.Substring($StartIndex.Index, $EndIndex.Index - $StartIndex.Index).Trim()
$FunctionDefinitionsScriptBlock = [scriptblock]::Create($FunctionDefinitionsContent)
# Dot-source only the extracted definitions so helpers share this script's scope.
. $FunctionDefinitionsScriptBlock
#endregion

#region Select an existing LocalBox lab and VM credentials
$Result = Get-AzResourceGroup -ResourceGroupName "rg-az-local-*" | Out-GridView -OutputMode Single | Select-Object -Property ResourceGroupName, Location, @{Name = "Succeeded"; Expression = { $true } }
$ResourceGroupName = $Result.ResourceGroupName
$LogicalNetworkName = "localbox-vm-lnet-vlan200"
$LogicalNetwork = Get-AzStackHCIVMLogicalNetwork -ResourceGroupName $Result.ResourceGroupName -Name $LogicalNetworkName -ErrorAction Ignore
$Credential = Get-Credential -Message "Enter the required credentials" -UserName $env:USERNAME
$ClusterName = "localboxcluster"
$SubscriptionId = (Get-AzContext).Subscription.Id
#endregion

#region VMs/AVD Session Hosts
$SuccessfulImages = Get-AzStackHCIVMImage -ResourceGroupName $Result.ResourceGroupName | Where-Object -FilterScript {$_.ProvisioningState -eq "Succeeded"}
$ExportedFunctions = [scriptblock]::Create(@"
    Import-Module -Name Az.StackHCIVM
    Function New-AzLocalAVDVM { ${Function:New-AzLocalAVDVM} }
"@)
$Jobs = foreach ($Image in $SuccessfulImages) {
    Start-Job -ScriptBlock { $null = Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process; New-AzLocalAVDVM -Credential $using:Credential -Image $using:Image -LogicalNetwork $using:LogicalNetwork } -InitializationScript $ExportedFunctions
    #New-AzLocalAVDVM -Credential $Credential -Image $Image -LogicalNetwork $LogicalNetwork
}
$VMs = $Jobs | Receive-Job -Wait -AutoRemoveJob
$VMs
#endregion

#endregion
