#requires -Version 3.0 -Modules Az.Accounts, Az.Resources

<#
.SYNOPSIS
Converts Standard HDD managed disks on deallocated Azure VMs to SSD by default.

.DESCRIPTION
Authenticates with the Azure Automation account's system-assigned managed
identity and uses the subscription selected by that connection. Selects OS and
data disks with SKU Standard_LRS attached to VMs whose power state is
VM deallocated. Running VMs, stopped-but-allocated VMs, unattached disks, and
disks with other SKUs are not processed. The runbook does not stop or start VMs.

Eligible disks are converted to StandardSSD_LRS unless a VM tag specifies a
target SKU. Tag names matching (^.*_.RS$), such as Premium_LRS or StandardSSD_ZRS,
are interpreted as target SKUs; tag values contain comma-separated disk names.
Use commas without surrounding spaces, for example DataDisk01,DataDisk02.
The pattern matches tag names but does not validate supported SKU values.

Tags are collected from all VMs in the selected subscription into a lookup keyed
only by disk name, not resource group or VM. An override can therefore affect
same-named eligible disks on other VMs. Avoid conflicting tag mappings; later
assignments overwrite earlier ones.

If a tagged conversion throws an exception, the catch block attempts the default
SKU only when the in-memory disk SKU differs from StandardSSD_LRS. This fallback
is not a guarantee of success. Azure disk, VM, region, and SKU restrictions apply.

.EXAMPLE
.\SetSSDDiskRunBook.ps1

Runs in an Azure Automation environment with a system-assigned managed identity.
Converts eligible Standard HDD disks to Standard SSD when no override is found.
This changes Azure resources; it is not a preview.

.EXAMPLE
.\SetSSDDiskRunBook.ps1

With an existing VM tag Premium_LRS=DataDisk01,DataDisk02, requests Premium_LRS
for eligible disks named DataDisk01 and DataDisk02. Other eligible disks use
StandardSSD_LRS. The tag must already exist; this runbook does not create tags.

.INPUTS
None. This runbook does not accept parameters or pipeline input.

.OUTPUTS
System.Object
Writes Azure context objects and disk selection/conversion messages to the job
output stream. Conversion warnings are written to the warning stream.

.NOTES
Requires Az.Accounts, Az.Resources, and Az.Compute in the Automation runtime.
Enable the Automation account's system-assigned managed identity and grant it
permission to read VMs/disks and update disks in the target subscription.
The companion deployment script grants Virtual Machine Contributor at
subscription scope.

Review tag mappings, SKU compatibility, and cost implications before scheduling.
Only Standard_LRS disks are selected, so subsequent runs do not reconcile disks
already converted to another SKU when tags change.

.LINK
https://learn.microsoft.com/en-us/azure/virtual-machines/disks-convert-types
#>
Param(
)

Clear-Host

#region Azure connection
# Prevent this job's Azure context from being persisted for later jobs.
Disable-AzContextAutosave -Scope Process
# Authenticate as the Automation account's system-assigned managed identity.
$AzureContext = (Connect-AzAccount -Identity).context
Write-Output -InputObject $AzureContext
# Use the subscription returned by the managed identity connection.
$AzureContext = Set-AzContext -SubscriptionName $AzureContext.Subscription -DefaultProfile $AzureContext
Write-Output -InputObject $AzureContext
#endregion


#region Build disk SKU overrides from VM tags
# Example VM tag: Premium_LRS=DataDisk01,DataDisk02. Keys are not validated as Azure SKUs.
# Overrides are subscription-wide and keyed by disk name, not by VM or resource group.
$RegExPattern = "(^.*_.RS$)"
#$DiskUpgradeTagHT = (Get-AzVM | Where-Object -FilterScript {$_.Tags.Keys -match $RegExPattern}).Tags | ForEach-Object -Process { $_.GetEnumerator() | Where-Object -FilterScript {$_.Key -match $RegExPattern}} | ForEach-Object -Process { foreach ($CurrentValue in $($_.Value -split ', ')) { [PSCustomObject]@{DiskName = $CurrentValue.Trim(); DiskSku = $_.Key}}} | Group-Object -Property DiskName -AsHashTable -AsString
$DiskUpgradeTagHT = @{}
(Get-AzVM | Where-Object -FilterScript {$_.Tags.Keys -match $RegExPattern}).Tags | ForEach-Object -Process { 
    $_.GetEnumerator() | Where-Object -FilterScript {$_.Key -match $RegExPattern}
} | ForEach-Object -Process { 
    foreach ($CurrentValue in $($_.Value -split '\s*,s*')) { 
        $DiskUpgradeTagHT[$CurrentValue.Trim()] = $_.Key
    }
}
#endregion

#region Set Disk Configuration
# Only Standard HDD disks attached to deallocated VMs are eligible for conversion.
$OldDiskSku = "Standard_LRS"
$NewDefaultDiskSku = "StandardSSD_LRS"
$StoppedVM = Get-AzVM -Status | Where-Object -FilterScript { $_.PowerState -match "VM deallocated" }
[array] $HDDDisks = ($StoppedVM.StorageProfile.OsDisk | Get-AzDisk) | Where-Object -FilterScript { $_.Sku.Name -eq $OldDiskSku }
if ($StoppedVM.StorageProfile.DataDisks) {
    $HDDDisks += ($StoppedVM.StorageProfile.DataDisks | Get-AzDisk) | Where-Object -FilterScript { $_.Sku.Name -eq $OldDiskSku }
}
Write-Output -InputObject "`$HDDDisks : $($HDDDisks.Name -join ', ')"

foreach ($CurrentHDDDisk in $HDDDisks) {
    Write-Output -InputObject "`$CurrentHDDDisk : $($CurrentHDDDisk.Name) - $($CurrentHDDDisk.Sku.Name)"
    $DiskUpgradeSku = $DiskUpgradeTagHT[$CurrentHDDDisk.Name]#.DiskSku
    if ($DiskUpgradeSku) {
        try {
            if ($CurrentHDDDisk.Sku.Name -ne $DiskUpgradeSku) {
                Write-Output -InputObject "Converting '$($CurrentHDDDisk.Name)' to '$DiskUpgradeSku'"
                $CurrentHDDDisk.Sku = [Microsoft.Azure.Management.Compute.Models.DiskSku]::new($DiskUpgradeSku)
                $null = $CurrentHDDDisk | Update-AzDisk
            }
            else {
                Write-Output -InputObject "'$($CurrentHDDDisk.Name)' is already using '$DiskUpgradeSku'"
            }
        }
        catch {
            # Use the default SKU only if the current in-memory SKU differs from it.
            if ($CurrentHDDDisk.Sku.Name -ne $NewDefaultDiskSku) {
                Write-Warning -InputObject "Unable to convert '$($CurrentHDDDisk.Name)' to '$DiskUpgradeSku, Converting '$($CurrentHDDDisk.Name)' to '$NewDefaultDiskSku' as fallback"
                $CurrentHDDDisk.Sku = [Microsoft.Azure.Management.Compute.Models.DiskSku]::new($NewDefaultDiskSku)
                $null = $CurrentHDDDisk | Update-AzDisk
            }
            else {
                Write-Output -InputObject "'$($CurrentHDDDisk.Name)' is already using '$NewDefaultDiskSku'"
            }
        }
    }
    else {
        if ($CurrentHDDDisk.Sku.Name -ne $NewDefaultDiskSku) {
            Write-Output -InputObject "Converting '$($CurrentHDDDisk.Name)' to '$NewDefaultDiskSku'"
            $CurrentHDDDisk.Sku = [Microsoft.Azure.Management.Compute.Models.DiskSku]::new($NewDefaultDiskSku)
            $null = $CurrentHDDDisk | Update-AzDisk
        }
        else {
            Write-Output -InputObject "'$($CurrentHDDDisk.Name)' is already using '$NewDefaultDiskSku'"
        }
    }
}
#endregion