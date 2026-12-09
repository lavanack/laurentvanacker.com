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
Onboards Azure Local VMs to Microsoft Entra ID and an Azure Virtual Desktop host pool.

.DESCRIPTION
Discovers Azure Local VMs in resource groups matching the configured name pattern
and lets you select VMs interactively. Enables the VM agent, installs the
AADLoginForWindows extension, and installs the CloudDeviceExtension using a
host pool registration token that expires after one day.

Grants Virtual Machine User Login at the selected VMs' resource group scope to
principals with the Desktop Virtualization User role on the host pool's application
groups. This scope covers all VMs in each affected resource group, not just the
selected VMs. Opens the host pool in the Azure portal to inspect session host status.

.EXAMPLE
PS> & '.\New-AzAvdLocalEntraIDOnBoarding.ps1' -Verbose

Runs interactive VM selection and onboarding in the current Azure context, with
diagnostic output. Review the resource group name patterns in the script first.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
System.Object
Extension operation results emitted by the onboarding commands.

.NOTES
Sample code; review and test before use. Requires Windows PowerShell 5.1 or later
on Windows with Out-GridView, a browser, and the Az.Accounts, Az.Resources,
Az.StackHCIVM, Az.ConnectedMachine, and Az.DesktopVirtualization modules.

Authenticate with Connect-AzAccount and select the intended subscription with
Set-AzContext before running. The target host pool and Azure Local VMs must already
exist and meet the extensions' prerequisites. The signed-in identity needs
permissions to update VMs, manage extensions and host pool registration information,
read role assignments, and create role assignments at resource group scope.

The script changes the current location to its directory and prompts for guest
administrator credentials, but does not currently use those credentials.
It has no WhatIf mode and does not roll back changes if a later step fails.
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
    specified resource group. Filters for machines whose Kind is HCI, then queries
    their Microsoft.AzureStackHCI virtual machine instances.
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
    skipped with a warning.

    .PARAMETER VM
    Azure Local VM objects with Name, Location, and ResourceGroupName note
    properties, as returned by Get-AzStackHciClusterVM. Pipe one VM at a time.

    .PARAMETER PassThru
    Emits the input VM after issuing the update and extension installation commands
    so it can be piped to Add-AzVMAVDHybridExtension.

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
            # The sign-in extension requires the mdmId key even when no MDM ID is supplied.
            mdmId = ""   
        }
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region Validate required VM note properties
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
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
    properties. Pipe one VM at a time, optionally from Register-AzVMEntraIDJoin.

    .PARAMETER PooledHostPool
    Existing pooled Azure Virtual Desktop host pool returned by Get-AzWvdHostPool.
    Its Name and ResourceGroupName identify where registration information is created.

    .EXAMPLE
    PS> $HostPool = Get-AzWvdHostPool -ResourceGroupName 'rg-avd-demo' -Name 'hp-demo'
    PS> Get-AzStackHciClusterVM -ResourceGroupName 'rg-az-local-demo' |
    >> Add-AzVMAVDHybridExtension -PooledHostPool $HostPool -Verbose

    Installs the AVD extension and opens the host pool for status inspection.
    The VMs must already satisfy the sign-in and VM agent prerequisites.

    .INPUTS
    System.Management.Automation.PSCustomObject
    VM objects can be supplied through the pipeline.

    .OUTPUTS
    System.Object
    Results from creating and retrieving the connected machine extension.

    .NOTES
    Creating registration information updates the host pool registration token.
    Treat this token as a secret; it is supplied through protected extension settings.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [ValidateScript({
                $DifferenceObject = ($_.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
                $ReferenceObject = "Name", "Location", "ResourceGroupName"
                # Require the note properties consumed by the extension commands.
                $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
                return $Succeeded
            })]
        [PSCustomObject[]] $VM,
        [Parameter(Mandatory = $True)]
        [Microsoft.Azure.PowerShell.Cmdlets.DesktopVirtualization.Models.HostPool] $PooledHostPool
    )

    begin {
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region Validate required VM note properties
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            #region Create a host pool registration token valid for one day
            $ExpiresUtc = (Get-Date).ToUniversalTime().AddDays(1).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
            $RegistrationInfo = New-AzWvdRegistrationInfo -ResourceGroupName $PooledHostPool.ResourceGroupName -HostPoolName $PooledHostPool.Name -ExpirationTime $ExpiresUtc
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
            #region Open the host pool for manual session host status inspection
            $subscriptionId = (Get-AzContext).Subscription.Id
            Start-Process $("https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.DesktopVirtualization/hostpools/{3}" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $PooledHostPool.ResourceGroupName, $PooledHostPool.Name)
            #endregion 
            #endregion
        }
    }
    end {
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
$PooledHostPoolResourceGroupName = "rg-avdhp-np-ei-azlocal-demo-*"
$PooledHostPoolResourceGroup = Get-AzResourceGroup -Name $PooledHostPoolResourceGroupName
$PooledHostPool = Get-AzWvdHostPool -ResourceGroupName $PooledHostPoolResourceGroup.ResourceGroupName -ErrorAction Ignore
# Reuse application group access principals for the VM sign-in role assignments below.
$DesktopVirtualizationUserRoleAssignments = foreach ($ApplicationGroupReference in $PooledHostPool.ApplicationGroupReference) {
    $ApplicationGroup = $ApplicationGroupReference | Get-AzWvdApplicationGroup
    Get-AzRoleAssignment -Scope $ApplicationGroup.Id | Where-Object { $_.RoleDefinitionName -eq "Desktop Virtualization User" }
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DesktopVirtualizationUserRoleAssignments:`r`n$($DesktopVirtualizationUserRoleAssignments | Out-String)"

if (-not($AzureLocalResourceGroup)) {
    Write-Warning -Message "No '$AzureLocalResourceGroupName' ResourceGroup found"
}
elseif (-not($PooledHostPoolResourceGroupName)) {
    Write-Warning -Message "No '$PooledHostPoolResourceGroupName' ResourceGroup found"
}
elseif (-not($PooledHostPool)) {
    Write-Warning -Message "No Pooled HostPool found in the '$PooledHostPoolResourceGroupName' ResourceGroup"
}
else {
    if ($AzureLocalResourceGroup.count -gt 1) {
        $AzureLocalResourceGroup = $AzureLocalResourceGroup | Out-GridView -OutputMode Single
    }
    if ($PooledHostPool.count -gt 1) {
        $PooledHostPool = $PooledHostPool | Out-GridView -OutputMode Single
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
        $Credential = Get-Credential -Message "Guest OS administrator credentials" -UserName $env:USERNAME
        $SelectedStackHciClusterVMs | Register-AzVMEntraIDJoin -PassThru -Verbose | Add-AzVMAVDHybridExtension -PooledHostPool $PooledHostPool -Verbose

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

                # Retry until the role assignment is visible to subsequent reads.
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
