<#
This Sample Code is provided for the purpose of illustration only
and is not intended to be used in a production environment.  THIS
SAMPLE CODE AND ANY RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT
WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT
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
#requires -Version 5 -Modules Az.Accounts, Az.Compute, Az.ConnectedMachine, Az.DesktopVirtualization, Az.KeyVault, Az.Resources, Az.StackHCI, Az.StackHCIVM

[CmdletBinding(PositionalBinding = $false)]
param (
    [uint16] $LimitVMNb = 5,
    [uint16] $FreeVMNb = 3,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $HostPoolId,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $CustomLocationId,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $LogicalNetworkId,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $ImageId,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $KeyVaultId,
    [Parameter(Mandatory = $true)]
    [ValidateNotNull()]
    [string] $ResourceGroupId,
    [ValidateNotNull()]
    [string] $gatewayResourceId,
    [ValidateSet("Standard", "TrustedLaunch")]
    [string] $SecurityType = "Standard",
    [uint16] $VMMemoryInMB = $(8GB / 1MB),
    [uint16] $VMProcessor = 4
)


#region Parameters
Write-Output -InputObject "`$LimitVMNb: $LimitVMNb"
Write-Output -InputObject "`$FreeVMNb: $FreeVMNb"
Write-Output -InputObject "`$HostPoolId: $HostPoolId"
Write-Output -InputObject "`$CustomLocationId: $CustomLocationId"
Write-Output -InputObject "`$LogicalNetworkId: $LogicalNetworkId"
Write-Output -InputObject "`$ImageId: $ImageId"
Write-Output -InputObject "`$KeyVaultId: $KeyVaultId"
Write-Output -InputObject "`$ResourceGroupId: $ResourceGroupId"
Write-Output -InputObject "`$SecurityType: $SecurityType"
Write-Output -InputObject "`$VMMemoryInMB: $VMMemoryInMB"
Write-Output -InputObject "`$VMProcessor: $VMProcessor"
#endregion

#region Azure Authentication and Context Setup
Write-Output -InputObject "Authenticating to Azure using managed identity..."
try {
    #region Importing Modules
    Import-Module -Name Az.Accounts, Az.Compute, Az.ConnectedMachine, Az.DesktopVirtualization, Az.KeyVault, Az.Resources, Az.StackHCI, Az.StackHCIVM -Force

    #endregion

    #region Azure connection
    # Ensures you do not inherit an AzContext in your dirbook
    $null = Disable-AzContextAutosave -Scope Process
    Write-Output -InputObject "Disabled Az context autosave"
    $connectionResult = Connect-AzAccount -Identity -ErrorAction Stop
    Write-Output -InputObject "Successfully authenticated using managed identity"
    Write-Output -InputObject "Connection details: Account=$($connectionResult.Context.Account.Id), Subscription=$($connectionResult.Context.Subscription.Name)"
    $AzureContext = (Connect-AzAccount -Identity).context
    Write-Output -InputObject "`$AzureContext: $($AzureContext | ConvertTo-Json -Compress)"
    # set and store context
    $AzureContext = Set-AzContext -SubscriptionName $AzureContext.Subscription -DefaultProfile $AzureContext
    Write-Output -InputObject "`$AzureContext: $($AzureContext | ConvertTo-Json -Compress)"
    $SubscriptionID = $AzureContext.Subscription.Id
    Write-Output -InputObject "`$SubscriptionID: $subscriptionID"
    #endregion
}
catch {
    Write-Error "Failed to authenticate to Azure: $($_.Exception.Message)"
    throw
}
#endregion

#region Variables
$AzResourceKeyVault = Get-AzResource -ResourceId $KeyVaultId
$KeyVault = Get-AzKeyVault -VaultName $AzResourceKeyVault.Name
$adminUsername = "adminUsername"
$adminPassword = "adminPassword"
$adminUsername = $KeyVault | Get-AzKeyVaultSecret -Name $adminUsername -AsPlainText
Write-Output -InputObject "`$adminUsername: $adminUsername"
$adminPassword = ($KeyVault | Get-AzKeyVaultSecret -Name $adminPassword).SecretValue
#Write-Output -InputObject "`$adminPassword: $adminPassword"
$ResourceGroup = Get-AzResourceGroup -Id $ResourceGroupId
$SubscriptionId = (Get-AzContext).Subscription.Id
$Location = (Get-AzResource -ResourceId $CustomLocationId).Location
Write-Output -InputObject "`$Location: $Location"
$Gateway = (Get-AzStackHCIVMLogicalNetwork -ResourceId $LogicalNetworkId).Subnet.Route.NextHopIPAddress
Write-Output -InputObject "`$Gateway:`r`n$($Gateway | Out-String)"
#endregion

#region VM/sessionHost Management
<#
# Azure Local VMs are discovered through their Arc-enabled machine resources.
$response = Invoke-AzRestMethod -Method GET -Path "/subscriptions/$subscriptionId/resourceGroups/$($ResourceGroup.ResourceGroupName)/providers/Microsoft.HybridCompute/machines?api-version=2026-07-15"
$ExistingVMInResourceGroup = ($response.Content | ConvertFrom-Json).value
$ExistingVMInResourceGroup = $ExistingVMInResourceGroup | Where-Object -FilterScript { $_.Kind -eq "HCI" }
Write-Output -InputObject "`$ExistingVMInResourceGroup:`r`n$($ExistingVMInResourceGroup | Out-String)"
#>
$Hostpool = $HostPoolId | Get-AzWvdHostPool
$ExistingSessionHost = Get-AzWvdSessionHost -ResourceGroupName $HostPool.ResourceGroupName -HostPoolName $HostPool.Name

$UnassignedSessionHost = $ExistingSessionHost | Where-Object -FilterScript { [string]::IsNullOrEmpty($_.AssignedUser) }

$VMNumberToBeCreated = [math]::Min(($FreeVMNb - $UnassignedSessionHost.Count), ($LimitVMNb - $ExistingSessionHost.Count))
Write-Output -InputObject "`$VMNumberToBeCreated: $VMNumberToBeCreated"
#endregion

#region VM Creation
$VMNames = @()
$Jobs = for ($Index = 1; $Index -le $VMNumberToBeCreated; $Index++) {
    Start-Sleep -Seconds 1
    Write-Output -InputObject "$Index/$VMNumberToBeCreated"

    #region Template Management
    $TimeStamp = "{0:yyMMddHHmmss}" -f ([System.DateTime]::UtcNow) 
    Write-Output -InputObject "`$TimeStamp: $TimeStamp"
    $VMName = "vm{0}" -f $TimeStamp
    $VMNames += $VMName
    Write-Output -InputObject "`$VMName: $VMName"

    $TemplateParameterObject = @{ 
        name             = $VMName
        location         = $Location
        customLocationId = $customLocationId
        adminUsername    = $adminUsername
        adminPassword    = $adminPassword
        securityType     = $SecurityType
    }
    Write-Output -InputObject "`$TemplateParameterObject:`r`n$($TemplateParameterObject | Out-String)"

    $SourceTemplateFilePath = "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/master/Azure/Azure%20Virtual%20Desktop/Azure%20Local/EntraID%20Joined/template.json"
    Write-Output -InputObject "`$SourceTemplateFilePath: $SourceTemplateFilePath"
    $TemplateFilePath = Join-Path -Path $env:TEMP -ChildPath $((Split-Path -Path $SourceTemplateFilePath -Leaf) -replace ".json$", "_$TimeStamp.json")
    Write-Output -InputObject "`$TemplateFilePath: $TemplateFilePath"
    Invoke-RestMethod -Uri $SourceTemplateFilePath -OutFile $TemplateFilePath

    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<VMName>', $VMName) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<Location>', $Location) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<Gateway>', $Gateway) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<SubnetId>', $LogicalNetworkId) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<CustomLocationId>', $CustomLocationId) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<adminUsername>', $adminUsername) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<processors>', $VMProcessor) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<memoryMB>', $VMMemoryInMB) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<imageReferenceId>', $ImageId) | Set-Content -Path $TemplateFilePath
    ((Get-Content -Path $TemplateFilePath -Raw) -replace '<gatewayResourceId>', $gatewayResourceId) | Set-Content -Path $TemplateFilePath
    #endregion

    #region ResourceGroup Deployment
    Write-Output -InputObject "Starting Resource Group Deployment from '$templateFilePath' ..."
    New-AzResourceGroupDeployment -ResourceGroupName $ResourceGroup.ResourceGroupName -TemplateFile $templateFilePath -TemplateParameterObject $TemplateParameterObject -AsJob #-Tag $Tags
    $null = Remove-Item -Path $TemplateFilePath -Force
    #endregion
}
if ($Jobs) {
    Write-Output -InputObject "`$Jobs:`r`n$($Jobs | Out-String)"

    #region Open deployment status in the Azure portal
    $ResourceGroupDeploymentURI = "https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/deployments" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $ResourceGroup.ResourceGroupName
    Write-Output -InputObject "`$ResourceGroupDeploymentURI: $ResourceGroupDeploymentURI"
    #endregion

    $Result = $Jobs | Receive-Job -Wait -AutoRemoveJob
    Write-Output -InputObject "`$Result:`r`n$($Result | Out-String)"

    #region Adding VMs To HostPool
    foreach ($VMName in $VMNames) {
        Write-Output -InputObject "`$VMName: $VMName"
        $StackHCIVM = Get-AzStackHCIVMVirtualMachine -ResourceGroupName $ResourceGroup.ResourceGroupName -Name $VMName
        Write-Output -InputObject "`$StackHCIVM:`r`n$($StackHCIVM | Out-String)"
        if ($StackHCIVM) {
            $StackHciClusterVM = $StackHCIVM | Select-Object -Property @{Name = "Name"; Expression = { $_.OSProfileComputerName } }, @{Name = "Location"; Expression = { $ResourceGroup.Location } }, ResourceGroupName
            Write-Output -InputObject "`$StackHciClusterVM:`r`n$($StackHciClusterVM | Out-String)"
            $StackHciClusterVM | Register-AzVMEntraIDJoin -PassThru -Verbose | Add-AzVMAVDHybridExtension -HostPool $HostPool
        }
    }
    #endregion
}
#endregion