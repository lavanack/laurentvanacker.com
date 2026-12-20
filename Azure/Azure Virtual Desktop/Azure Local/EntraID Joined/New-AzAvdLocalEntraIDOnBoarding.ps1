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

<#
.SYNOPSIS
Onboards selected Azure Local VMs to Microsoft Entra ID and Azure Virtual Desktop.

.DESCRIPTION
This interactive sample discovers Arc-enabled Azure Local virtual machines,
prompts you to select a machine resource group and session hosts, and requests
the Azure operations needed to onboard them.

For each selected VM, the script:
- Updates the Azure Stack HCI VM resource to provision its VM agent.
- Installs the Microsoft Entra AADLoginForWindows Arc extension.
- Creates an Azure Virtual Desktop registration token valid for one day.
- Installs the Azure Virtual Desktop CloudDeviceExtension on the VM.
- Opens the selected host pool in the Azure portal for status inspection.

The script also assigns Virtual Machine User Login at the resource group scope
for principals that currently have Desktop Virtualization User on application
groups referenced by the discovered host pools. It collects those principals
before interactively selecting a host pool.

The script does not create Azure Local resources, create a guest operating
system, configure networking or storage, verify Microsoft Entra join, wait for
the VM agent, or confirm that session hosts become available.

.EXAMPLE
PS> & '.\New-AzAvdLocalEntraIDOnBoarding.ps1' -Verbose

Runs the interactive workflow in the current Azure context with diagnostic
output. Replace the sample resource group name patterns in the main section
before running the script in a real environment.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
System.Object
Connected-machine extension creation and retrieval results emitted by the
onboarding commands. The script does not return a consolidated deployment result.

.NOTES
This is sample code for lab use, not a production deployment or reconciliation
tool. It requires Windows PowerShell 5.1 or later, Out-GridView, a browser,
and the Az.Accounts, Az.Resources, Az.StackHCIVM, Az.ConnectedMachine, and
Az.DesktopVirtualization modules.

Authenticate with Connect-AzAccount and select the intended subscription with
Set-AzContext before running. The script has no sign-in or subscription-switch
block. Review the resource group patterns in the main section and, for the host
pool, use an exact resource group name when possible.

The target host pool and Azure Local VMs must already exist and meet Microsoft
platform and guest prerequisites. The signed-in identity needs permissions to
update Azure Local VM resources, manage connected-machine extensions and host
pool registration information, read role assignments, and create resource
group-scoped role assignments.

The script changes the current location to the script directory and has no
WhatIf mode or rollback. VM instance lookup failures are silently skipped.
Role assignment retries suppress creation errors and have no timeout. Running
the script again can replace registration tokens and repeat extension operations.
Dot-sourcing the file also executes the main workflow.

.LINK
https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid
#>

#requires -Version 5
[CmdletBinding(PositionalBinding = $false)]
param
(
)

#region Function Definitions
function Get-AzStackHciClusterVM {
    <#
    .SYNOPSIS
    Retrieves Azure Local VM instance details from Arc-enabled machines.

    .DESCRIPTION
    Queries Microsoft.HybridCompute machines in the current subscription and the
    specified resource group using API version 2026-07-15. Filters for machines
    whose Kind is HCI, then queries their Microsoft.AzureStackHCI virtual machine
    instances using API version 2024-01-01.
    Machines whose VM instance query throws an error are silently omitted.

    .PARAMETER ResourceGroupName
    Name of the resource group containing the Arc-enabled Azure Local VMs.

    .EXAMPLE
    PS> Get-AzStackHciClusterVM -ResourceGroupName 'rg-az-local-demo' -Verbose

    Returns VM instance details for Azure Local machines in the resource group.

    .INPUTS
    None. This function does not accept pipeline input.

    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Objects with Name, LocalVMName, ResourceGroupName, Location, CustomLocation,
    ProvisioningState, MachineId, and VMInstanceId properties.

    .NOTES
    An incomplete result can reflect a failed instance lookup rather than an
    absent VM. Machine-list request failures are not handled by the lookup catch.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $true)]
        [string] $ResourceGroupName
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'" 
    $subscriptionId = (Get-AzContext).Subscription.Id

    # Azure Local VMs are discovered through their Arc-enabled machine resources.
    $response = Invoke-AzRestMethod -Method GET -Path "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.HybridCompute/machines?api-version=2026-07-15"

    $CurrentVMs = ($response.Content | ConvertFrom-Json).value
    $CurrentVMs = $CurrentVMs | Where-Object -FilterScript { $_.Kind -eq "HCI" }
    $vms = foreach ($CurrentVM in $CurrentVMs) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CurrentVM: $($CurrentVM | Out-String)" 
        $path = "$($CurrentVM.id)/providers/Microsoft.AzureStackHCI/virtualMachineInstances?api-version=2024-01-01"

        try {
            $response = Invoke-AzRestMethod -Method GET -Path $path
            $instances = ($response.Content | ConvertFrom-Json).value
            foreach ($instance in $instances) {
                [PSCustomObject]@{
                    Name              = $CurrentVM.name
                    LocalVMName       = $instance.properties.localVmName
                    ResourceGroupName = ($CurrentVM.id -split '/')[4]
                    Location          = $CurrentVM.location
                    CustomLocation    = $instance.extendedLocation.name
                    ProvisioningState = $instance.properties.provisioningState
                    MachineId         = $CurrentVM.id
                    VMInstanceId      = $instance.id
                }
            }
        }
        catch {
            # Skip failed instance lookups; an HCI machine may not expose a VM instance.
        }
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'" 
    return $vms
}

function Register-AzVMEntraIDJoin {
    <#
    .SYNOPSIS
    Enables the VM agent and installs the Microsoft Entra sign-in extension.

    .DESCRIPTION
    Updates Azure Local VMs to provision the VM agent, then installs the aadlogin
    Arc extension using the Microsoft.Azure.ActiveDirectory publisher and the
    AADLoginForWindows extension type. Objects missing required properties are
    skipped with a warning. This requests operations but does not verify agent
    readiness or completed Microsoft Entra join.

    .PARAMETER VM
    Azure Local VM objects with Name, Location, and ResourceGroupName note
    properties plus at least one additional note property, as returned by
    Get-AzStackHciClusterVM. Pipe one VM at a time; direct arrays are not
    processed reliably because the commands use the whole VM parameter.

    .PARAMETER PassThru
    Emits the input VM after issuing the update and extension installation commands
    so it can be piped to Add-AzVMAVDHybridExtension. This is not a readiness
    or success check.

    .EXAMPLE
    PS> Get-AzStackHciClusterVM -ResourceGroupName 'rg-az-local-demo' |
    >> Register-AzVMEntraIDJoin -PassThru -Verbose

    Enables the agent, installs the sign-in extension, and passes each VM onward.

    .INPUTS
    System.Management.Automation.PSCustomObject
    VM objects can be supplied through the pipeline.

    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Input VM objects when PassThru is specified; otherwise, no success output.

    .NOTES
    The current property comparison rejects an object containing exactly the
    three required note properties. Nonterminating command errors can still
    allow the input to be passed through.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [PSCustomObject[]] $VM,
        [switch] $PassThru
    )

    begin {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'" 
        $Settings = @{
            # Supply an empty MDM ID to the sign-in extension.
            mdmId = ""   
        }
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region Validate required VM note properties
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -in ("=>", $null)
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            # Provision the VM agent before requesting installation of the sign-in extension.
            $Parameters = @{
                ResourceGroupName = $VM.ResourceGroupName
                Name              = $VM.Name
                ProvisionVMAgent  = $true
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)" 
            $Result = Update-AzStackHCIVMVirtualMachine @Parameters
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)" 
            
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Registering '($CurrentVM.Name)' into EntraID ..."
            $Parameters = @{
                Name              = "aadlogin"
                ResourceGroupName = $VM.ResourceGroupName
                MachineName       = $VM.Name
                Location          = $VM.Location
                Publisher         = "Microsoft.Azure.ActiveDirectory" 
                ExtensionType     = "AADLoginForWindows" 
                Settings          = $Settings
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)" 
            $Result = New-AzConnectedMachineExtension @Parameters
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)" 
            if ($PassThru) {
                $VM
            }

            <#
            # Optional manual check of the sign-in extension's provisioning status.
            $Parameters = @{
                Name = "aadlogin"
                ResourceGroupName = $VM.ResourceGroupName
                MachineName = $VM.Name
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Checking '($CurrentVM.Name)' EntraID Registration ..."
            Get-AzConnectedMachineExtension @Parameters           
            #>
        }
    }
    end {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'" 
    }

}

function Add-AzVMAVDHybridExtension {
    <#
    .SYNOPSIS
    Installs the Azure Virtual Desktop CloudDeviceExtension on Azure Local VMs.

    .DESCRIPTION
    Creates host pool registration information valid for one day and passes its
    token to CloudDeviceExtension as a protected setting. Sets isCloudDevice to
    false for Azure Local session hosts, retrieves extension status, and opens
    the host pool in the Azure portal. Does not wait for session host availability.

    .PARAMETER VM
    Azure Local VM objects with Name, Location, and ResourceGroupName note
    properties and at least one additional note property. Pipe one VM at a time,
    optionally from Register-AzVMEntraIDJoin. Direct arrays can cause repeated
    operations because the function loops over the array twice.

    .PARAMETER HostPool
    Existing pooled Azure Virtual Desktop host pool returned by Get-AzWvdHostPool.
    Its Name and ResourceGroupName identify where registration information is created.

    .EXAMPLE
    PS> $HostPool = Get-AzWvdHostPool -ResourceGroupName 'rg-avd-demo' -Name 'hp-demo'
    PS> Get-AzStackHciClusterVM -ResourceGroupName 'rg-az-local-demo' |
    >> Add-AzVMAVDHybridExtension -HostPool $HostPool -Verbose

    Installs the AVD extension and opens the host pool for status inspection.
    The VMs must already satisfy the sign-in and VM agent prerequisites.

    .INPUTS
    System.Management.Automation.PSCustomObject
    VM objects can be supplied through the pipeline.

    .OUTPUTS
    System.Object
    Results from creating and retrieving the connected machine extension.

    .NOTES
    Creating registration information updates the host pool registration token
    for each processed pipeline item. Treat tokens as secrets; they are supplied
    through protected extension settings. The property comparison rejects objects
    containing exactly the three required note properties. Extension output or
    opening the portal does not prove registration or guest readiness.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [ValidateScript({
                $DifferenceObject = ($_.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
                $ReferenceObject = "Name", "Location", "ResourceGroupName"
                # The comparison also requires at least one additional note property.
                $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -in ("=>", $null)
                return $Succeeded
            })]
        [PSCustomObject[]] $VM,
        [Parameter(Mandatory = $True)]
        [Microsoft.Azure.PowerShell.Cmdlets.DesktopVirtualization.Models.HostPool] $HostPool
    )

    begin {
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region Validate required VM note properties
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -in ("=>", $null)
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            #region Create a host pool registration token valid for one day
            $ExpiresUtc = (Get-Date).ToUniversalTime().AddDays(1).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
            $RegistrationInfo = New-AzWvdRegistrationInfo -ResourceGroupName $HostPool.ResourceGroupName -HostPoolName $HostPool.Name -ExpirationTime $ExpiresUtc
            $RegistrationToken = $RegistrationInfo.Token
            #endregion

            #region Install the CloudDeviceExtension for Azure Local session hosts
            # Keep the registration token in protected settings rather than public settings.
            $settings = @{ isCloudDevice = $false }
            $protectedSettings = @{ registrationToken = $RegistrationToken }

            foreach ($CurrentVM in $VM) {
                Write-Host "Install the CloudDevice Extension on '$($CurrentVM.Name)' ..."
                New-AzConnectedMachineExtension -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension' -ResourceGroupName $CurrentVM.ResourceGroupName -MachineName $CurrentVM.Name -Location $CurrentVM.Location -Publisher 'Microsoft.AzureVirtualDesktop' -ExtensionType 'CloudDeviceExtension' -Setting $settings -ProtectedSetting $protectedSettings -verbose
                Get-AzConnectedMachineExtension -ResourceGroupName $CurrentVM.ResourceGroupName -MachineName $CurrentVM.Name -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension'
            }
            #endregion
        }
    }
    end {
        #region Open the host pool for manual session host status inspection
        $subscriptionId = (Get-AzContext).Subscription.Id
        Start-Process $("https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.DesktopVirtualization/hostpools/{3}" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $HostPool.ResourceGroupName, $HostPool.Name)
        #endregion 
    }
}

#endregion

#region Main code
Clear-Host
$Error.Clear()
$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve relative paths from the script's directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir
$AzureLocalResourceGroupName = "rg-az-local-*"
$AzureLocalResourceGroup = Get-AzResourceGroup -Name $AzureLocalResourceGroupName
$HostPoolResourceGroupName = "rg-avdhp-*-ei-azlocal-demo-*"
$HostPoolResourceGroup = Get-AzResourceGroup -Name $HostPoolResourceGroupName
$HostPool = Get-AzWvdHostPool -ResourceGroupName $HostPoolResourceGroup.ResourceGroupName -ErrorAction Ignore
# Collect principals before host pool selection; multiple pools can contribute assignments.
$DesktopVirtualizationUserRoleAssignments = foreach ($ApplicationGroupReference in $HostPool.ApplicationGroupReference) {
    $ApplicationGroup = $ApplicationGroupReference | Get-AzWvdApplicationGroup
    Get-AzRoleAssignment -Scope $ApplicationGroup.Id | Where-Object { $_.RoleDefinitionName -eq "Desktop Virtualization User" }
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DesktopVirtualizationUserRoleAssignments:`r`n$($DesktopVirtualizationUserRoleAssignments | Out-String)"

if (-not($AzureLocalResourceGroup)) {
    Write-Warning -Message "No '$AzureLocalResourceGroupName' ResourceGroup found"
}
elseif (-not($HostPoolResourceGroupName)) {
    Write-Warning -Message "No '$HostPoolResourceGroupName' ResourceGroup found"
}
elseif (-not($HostPool)) {
    Write-Warning -Message "No Pooled HostPool found in the '$HostPoolResourceGroupName' ResourceGroup"
}
else {
    if ($AzureLocalResourceGroup.count -gt 1) {
        $AzureLocalResourceGroup = $AzureLocalResourceGroup | Out-GridView -OutputMode Single
    }
    if ($HostPool.count -gt 1) {
        $HostPool = $HostPool | Out-GridView -OutputMode Single
    }

    <#
    $ClusterName = "localboxcluster"
    #$Cluster = Get-AzResource -ResourceType "microsoft.azurestackhci/clusters"
    $Cluster = Get-AzStackHciCluster -ResourceGroupName $ResourceGroupName -Name $ClusterName
    if ($Cluster.count -gt 1) {
        $Cluster = $Cluster | Out-GridView -OutputMode Single
    }
    #>

    $StackHciClusterVMs = Get-AzStackHciClusterVM -ResourceGroupName $AzureLocalResourceGroup.ResourceGroupName -Verbose
    if ($StackHciClusterVMs) {
        $SelectedStackHciClusterVMs = $StackHciClusterVMs | Out-GridView -PassThru
        $SelectedStackHciClusterVMs | Register-AzVMEntraIDJoin -PassThru -Verbose | Add-AzVMAVDHybridExtension -HostPool $HostPool -Verbose

        #region Grant VM sign-in access at resource group scope
        $ResourceGroupNames = $SelectedStackHciClusterVMs.ResourceGroupName | Select-Object -Unique
        foreach ($ResourceGroupName in $ResourceGroupNames) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
            #region Ensure application group principals have the Virtual Machine User Login role
            $RoleDefinition = Get-AzRoleDefinition -Name "Virtual Machine User Login"
            foreach ($DesktopVirtualizationUserRoleAssignment in $DesktopVirtualizationUserRoleAssignments) {
                $Parameters = @{
                    ObjectId           = $DesktopVirtualizationUserRoleAssignment.ObjectId
                    ResourceGroupName  = $ResourceGroupName
                    RoleDefinitionName = $RoleDefinition.Name
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

                # Retry without a timeout; suppressed creation errors can cause an indefinite wait.
                while (-not(Get-AzRoleAssignment @Parameters)) {
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' Identity on the '$($Parameters.ResourceGroupName)' ResourceGroup"
                    $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
                    Start-Sleep -Seconds 30
                }
            }
            #endregion
        }
    }
    #endregion
}
