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
Creates a pooled Azure Virtual Desktop environment for Entra-joined Azure Local VMs.

.DESCRIPTION
Connects to Azure interactively if no access token is available and registers the
DesktopVirtualization, HybridCompute, and HybridConnectivity resource providers
in the current subscription.

Creates separate host pool and VM resource groups, a pooled host pool with a
system-assigned managed identity, a desktop application group, an AVD workspace,
and a Log Analytics workspace. Configures diagnostic logs and role assignments.
Does not create, join, or onboard session host VMs. The VM resource group is
newly created; existing Azure Local VMs are not moved into it.

.EXAMPLE
PS> & '.\New-AzAvdLocalEntraIDPooledHostPoolSetup.ps1'

Runs setup using the location configured in the main section and the function's
default Entra ID group name, AVD Users. Review both values before running.

.INPUTS
None. This script does not accept pipeline input or expose script parameters.

.OUTPUTS
System.Management.Automation.PSCustomObject
Resource provider registration results containing ProviderNamespace and
RegistrationState. Interactive sign-in can also emit Azure context information.
The host pool returned by the setup function is captured by the main section.

.NOTES
Sample code; review and test before use. Requires the following modules:
Az.Accounts: Azure authentication, access tokens, and context.
Az.DesktopVirtualization: host pools, application groups, desktops, and workspaces.
Az.Monitor: diagnostic settings and log settings objects.
Az.OperationalInsights: Log Analytics workspace creation.
Az.Resources: resource groups, locations, providers, Entra ID lookups, and Azure RBAC.

Select the intended subscription with Set-AzContext after signing in with
Connect-AzAccount. The script otherwise uses the current Azure context.
Use an interactive user identity with permissions to register resource providers,
create the resources, read Entra ID groups and users, and create role assignments
at the affected scopes. The configured Entra ID group should already exist for the VM sign-in role
assignment. If no group is found, the desktop-access assignment attempts a
signed-in user lookup, but the VM sign-in assignment has no equivalent fallback.

Requires HTTPS access to Azure and raw.githubusercontent.com for Azure Naming Tool
metadata. Changes the current location to the script directory. Each run generates
new resource names and can incur Azure charges, including Log Analytics charges.
There is no WhatIf mode or automatic rollback. Role assignment retries suppress
creation errors and have no timeout, so persistent permission or lookup failures
can leave the script waiting. Dot-sourcing the script also executes its main
workflow.

.LINK
https://learn.microsoft.com/en-us/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid
#>

#requires -Modules Az.Accounts, Az.DesktopVirtualization, Az.Monitor, Az.OperationalInsights, Az.Resources

#region Function definitions
function New-AzAvdLocalEntraIDPooledHostPoolSetup {
    <#
    .SYNOPSIS
    Creates the AVD resources and access assignments for Azure Local session hosts.

    .DESCRIPTION
    Generates resource names from Azure Naming Tool metadata and a random
    three-digit suffix. Creates host pool and VM resource groups, a pooled host
    pool using breadth-first load balancing and Microsoft Entra authentication,
    a desktop application group, an AVD workspace, and a Log Analytics workspace.
    Sends the allLogs diagnostic category group for the host pool, application
    group, and AVD workspace to Log Analytics. Enables Entra RDP authentication
    and disables COM port, location, printer, drive, and USB device redirection.

    Grants Desktop Virtualization Contributor to the signed-in user on the host
    pool resource group and Reader to the host pool's managed identity on the VM
    resource group. Grants the configured group Desktop Virtualization User on
    the application group and Virtual Machine User Login on the VM resource group.
    These resource group assignments apply to resources throughout their scope.

    .PARAMETER Location
    Azure region used for the created resources. Defaults to centralus and is
    validated against Get-AzLocation in the current Azure context.

    .PARAMETER EntraIDGroupName
    Display name of an existing Entra ID group to receive desktop access and VM
    sign-in permissions. Defaults to AVD Users. Use a uniquely named group.
    If no group is found, the application group assignment attempts to look up
    the signed-in user; the later VM sign-in assignment has no such fallback.

    .EXAMPLE
    PS> New-AzAvdLocalEntraIDPooledHostPoolSetup -Location 'centralus' -EntraIDGroupName 'AVD Users' -Verbose

    Creates a new environment in the current subscription for the existing group.
    This example assumes the function has been loaded, Azure sign-in is complete,
    and the required resource providers have been registered.

    .INPUTS
    None. This function does not accept pipeline input.

    .OUTPUTS
    Microsoft.Azure.PowerShell.Cmdlets.DesktopVirtualization.Models.HostPool
    The created pooled host pool.

    .NOTES
    Enables Start VM on Connect and a system-assigned host pool identity, but does
    not deploy VMs or configure all prerequisites or permissions for that feature.
    Reader is assigned only on the newly created VM resource group, not on other
    groups containing existing Azure Local VMs. The host pool registration
    expiration is set to one day.
    Each invocation creates a new environment rather than updating an existing one.
    Role assignment retries have no timeout, and failures do not roll back resources.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [ValidateScript({ $_ -in (Get-AzLocation).Location })]
        [string] $Location = "centralus",
        [string] $EntraIDGroupName = "AVD Users"
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Map Azure locations to Azure Naming Tool abbreviations
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Load resource type prefixes from Azure Naming Tool metadata
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Generate resource names not already used by either resource group
    $AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
    $LocationShortName = $shortNameHT[$Location].shortName
    $ResourceGroupNamePrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
    $HostPoolNamePrefix = $ResourceTypeShortNameHT["DesktopVirtualization/hostPools"].ShortName
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $DigitNumber = 3
    Do {
        $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
        $HostPoolName = "{0}-np-ei-azlocal-demo-{1}-{2:D3}" -f $HostPoolNamePrefix, $LocationShortName, $Instance
        $LogAnalyticsWorkSpaceName = "log{0}" -f $($HostPoolName -replace "\W")
        $HostPoolResourceGroupName = "{0}-{1}" -f $ResourceGroupNamePrefix, $HostPoolName
        $VMResourceGroupName = $HostPoolResourceGroupName -replace "-$($HostPoolNamePrefix)-", "-$($VirtualMachinePrefix)-"
    } while ((Get-AzResourceGroup -ResourceGroupName $HostPoolResourceGroupName -ErrorAction Ignore) -or (Get-AzResourceGroup -ResourceGroupName $VMResourceGroupName -ErrorAction Ignore))
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPoolName: $HostPoolName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPoolResourceGroupName: $HostPoolResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMResourceGroupName: $VMResourceGroupName"
    #endregion 

    #region Create separate resource groups for AVD resources and session host VMs
    $HostPoolResourceGroup = Get-AzResourceGroup -Name $HostPoolResourceGroupName -ErrorAction Ignore 
    if ($null -eq $HostPoolResourceGroup) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating the '$HostPoolResourceGroupName' ResourceGroup"
        $HostPoolResourceGroup = New-AzResourceGroup -Name $HostPoolResourceGroupName -Location $Location -Force
    }
    $VMResourceGroup = Get-AzResourceGroup -Name $VMResourceGroupName -ErrorAction Ignore 
    if ($null -eq $VMResourceGroup) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating the '$VMResourceGroupName' ResourceGroup"
        $VMResourceGroup = New-AzResourceGroup -Name $VMResourceGroupName -Location $Location -Force
    }
    #endregion

    #region Grant the signed-in user access to manage AVD resources
    #region 'Desktop Virtualization Contributor' RBAC Assignment
    $RoleDefinition = Get-AzRoleDefinition -Name "Desktop Virtualization Contributor"
    $Parameters = @{
        SignInName         = (Get-AzContext).Account.Id
        RoleDefinitionName = $RoleDefinition.Name
        Scope              = $HostPoolResourceGroup.ResourceId
    }
    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.SignInName)' Identity on the '$($Parameters.Scope)' scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
        Start-Sleep -Seconds 30
    }
    #endregion 

    #endregion

    #region Create the shared Log Analytics destination for AVD diagnostic logs
    $LogAnalyticsWorkSpace = New-AzOperationalInsightsWorkspace -Location $Location -Name $LogAnalyticsWorkSpaceName -Sku pergb2018 -ResourceGroupName $HostPoolResourceGroup.ResourceGroupName -Force
    #endregion

    #region Host pool setup
    #region Create a pooled host pool with Microsoft Entra authentication
    $CurrentHostPool = [PSCustomObject] @{
        Name                  = $HostPoolName
        LoadBalancerType      = "BreadthFirst"
        PreferredAppGroupType = "Desktop"
        Location              = $Location
        ResourceGroupName     = $HostPoolResourceGroupName
        WorkSpaceName         = $HostPoolResourceGroupName -replace "^rg", "ws"
    }

    # Enable Entra authentication; disable COM port, location, printer, drive, and USB redirection.
    $CustomRdpProperty = "enablerdsaadauth:i:1;redirectcomports:i:0;redirectlocation:i:0;redirectprinters:i:0;drivestoredirect:s:;usbdevicestoredirect:s:;"
    $Parameters = @{
        Name                  = $CurrentHostPool.Name
        FriendlyName          = "{0} (HostPool Friendly Name)" -f $CurrentHostPool.Name
        ResourceGroupName     = $HostPoolResourceGroupName
        HostPoolType          = 'Pooled'
        LoadBalancerType      = $CurrentHostPool.LoadBalancerType
        PreferredAppGroupType = $CurrentHostPool.PreferredAppGroupType
        Location              = $CurrentHostPool.Location
        StartVMOnConnect      = $true
        ExpirationTime        = (Get-Date).ToUniversalTime().AddDays(1).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
        CustomRdpProperty     = $CustomRdpProperty
        IdentityType          = "SystemAssigned"
        #ValidationEnvironment = $true
        #Verbose               = $true
    }
    $CurrentAzWvdHostPool = New-AzWvdHostPool @Parameters
    #endregion

    #region Grant the host pool identity read access to the VM resource group
    #region 'Reader' RBAC Assignment
    $RoleDefinition = Get-AzRoleDefinition -Name "Reader"
    $Parameters = @{
        ObjectId           = $CurrentAzWvdHostPool.IdentityPrincipalId
        RoleDefinitionName = $RoleDefinition.Name
        Scope              = $VMResourceGroup.ResourceId
    }
    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' ObjectId on the '$($Parameters.Scope)' Scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
        Start-Sleep -Seconds 30
    }
    #endregion 
    #endregion

    #region Send all host pool diagnostic log categories to Log Analytics
    $Log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -CategoryGroup allLogs 
    $HostPoolDiagnosticSetting = New-AzDiagnosticSetting -Name $CurrentAzWvdHostPool.Name -ResourceId $CurrentAzWvdHostPool.Id -WorkspaceId $LogAnalyticsWorkSpace.ResourceId -Log $Log
    #endregion
    #endregion

    #region Desktop Application Group Setup
    #region Create a Desktop Application Group
    $Parameters = @{
        Name                 = "{0}-DAG" -f $CurrentHostPool.Name
        FriendlyName         = "{0}(DAG Friendly Name)" -f $CurrentHostPool.Name
        ResourceGroupName    = $CurrentHostPool.ResourceGroupName
        Location             = $CurrentHostPool.Location
        HostPoolArmPath      = $CurrentAzWvdHostPool.Id
        ApplicationGroupType = 'Desktop'
        ShowInFeed           = $true
        #Verbose              = $true
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating the Desktop Application Group for the '$($CurrentHostPool.Name)' Host Pool (in the '$($CurrentHostPool.ResourceGroupName)' Resource Group)"
    $CurrentAzDesktopApplicationGroup = New-AzWvdApplicationGroup @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] The Desktop Application Group for the '$($CurrentHostPool.Name)' Host Pool (in the '$($CurrentHostPool.ResourceGroupName)' Resource Group) is created"

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Updating the friendly name of the Desktop for the Desktop Application Group of the '$($CurrentHostPool.Name)' Host Pool (in the '$($CurrentHostPool.ResourceGroupName)' Resource Group) to '$($CurrentHostPool.Name)'"
    $Parameters = @{
        ApplicationGroupName = $CurrentAzDesktopApplicationGroup.Name
        ResourceGroupName    = $CurrentHostPool.ResourceGroupName
    }
    $FriendlyName = "{0} (Desktop Friendly Name)" -f $Parameters["ApplicationGroupName"]
    $null = Get-AzWvdDesktop @parameters | Update-AzWvdDesktop -FriendlyName $CurrentHostPool.Name
    #endregion

    #region Grant desktop application group access
    #region 'Desktop Virtualization User' RBAC Assignment
    # The user fallback applies only to desktop access, not to the later VM sign-in assignment.
    $EntraIDGroup = Get-AzADGroup -DisplayName $EntraIDGroupName

    if ($EntraIDGroup) {
        $ObjectId = $EntraIDGroup.Id
    }
    else {
        $ObjectId = (Get-AzADUser -ObjectId  $((Get-AzContext).Account.Id)).Id
    }
    #region 'Desktop Virtualization User' RBAC Assignment
    $RoleDefinition = Get-AzRoleDefinition -Name "Desktop Virtualization User"

    $Parameters = @{
        ObjectId           = $ObjectId
        ResourceName       = $CurrentAzDesktopApplicationGroup.Name
        ResourceGroupName  = $CurrentHostPool.ResourceGroupName
        RoleDefinitionName = $RoleDefinition.Name
        ResourceType       = 'Microsoft.DesktopVirtualization/applicationGroups'
    }

    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' Identity on the '$($Parameters.Scope)' Scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        $Seconds = 30
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping $Seconds Seconds"
        Start-Sleep -Seconds $Seconds
    }
    #endregion
    #endregion 
    #endregion

    #region Send all application group diagnostic log categories to Log Analytics
    $Log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -CategoryGroup allLogs 
    $DesktopApplicationGroupDiagnosticSetting = New-AzDiagnosticSetting -Name $CurrentAzDesktopApplicationGroup.Name -ResourceId $CurrentAzDesktopApplicationGroup.Id -WorkspaceId $LogAnalyticsWorkSpace.ResourceId -Log $Log
    #endregion
    #endregion

    #region AVD workspace setup
    #region Publish the desktop application group through an AVD workspace
    $ApplicationGroupReference = $CurrentAzDesktopApplicationGroup.Id
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ApplicationGroupReference: $($ApplicationGroupReference -join ', ')"

    $Parameters = @{
        Name                      = $CurrentHostPool.WorkSpaceName
        FriendlyName              = "{0} (Workspace Friendly Name)" -f $CurrentHostPool.WorkSpaceName
        ResourceGroupName         = $CurrentHostPool.ResourceGroupName
        ApplicationGroupReference = $ApplicationGroupReference
        Location                  = $CurrentHostPool.Location
        #Verbose                   = $true
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating the WorkSpace for the '$($CurrentHostPool.Name)' Host Pool (in the '$($CurrentHostPool.ResourceGroupName)' Resource Group)"
    $CurrentAzWvdWorkspace = New-AzWvdWorkspace @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] The WorkSpace for the '$($CurrentHostPool.Name)' Host Pool (in the '$($CurrentHostPool.ResourceGroupName)' Resource Group) is created"
    #endregion

    #region Send all AVD workspace diagnostic log categories to Log Analytics
    $Log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -CategoryGroup allLogs 
    $WorkSpaceDiagnosticSetting = New-AzDiagnosticSetting -Name $CurrentAzWvdWorkspace.Name -ResourceId $CurrentAzWvdWorkspace.Id -WorkspaceId $LogAnalyticsWorkSpace.ResourceId -Log $Log
    #endregion
    #endregion

    #region Grant the existing Entra ID group sign-in access across the VM resource group
    #region "Virtual Machine User Login"
    $RoleDefinition = Get-AzRoleDefinition -Name "Virtual Machine User Login"
    $EntraIDGroup = Get-AzADGroup -DisplayName $EntraIDGroupName

    $Parameters = @{
        ObjectId           = $EntraIDGroup.Id
        RoleDefinitionName = $RoleDefinition.Name
        Scope              = $VMResourceGroup.ResourceId
        #Verbose            = $true
    }

    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' Identity on the '$($Parameters.Scope)' Scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        $Seconds = 30
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping $Seconds Seconds"
        Start-Sleep -Seconds $Seconds
    }
    #endregion
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"

    return $CurrentAzWvdHostPool
}
#endregion

#region Main code
Clear-Host
$Error.Clear()
$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve relative paths from the script's directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir

#region Sign in interactively if the current context cannot provide an access token
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount
}
#endregion

$SubscriptionId = (Get-AzContext).Subscription.Id
$Location = "centralus"

#region Register providers required for Azure Virtual Desktop on Azure Local
$AzResourceProviders = "Microsoft.DesktopVirtualization", "Microsoft.HybridCompute", "Microsoft.HybridConnectivity"
$Jobs = foreach ($AzResourceProvider in $AzResourceProviders) {
    Register-AzResourceProvider -ProviderNamespace $AzResourceProvider -AsJob
}
$Jobs | Receive-Job -Wait -AutoRemoveJob | Select-Object -Property ProviderNamespace, RegistrationState

# The function's default EntraIDGroupName is used unless added to this parameter set.
$Parameters = @{
    Location = $Location 
    Verbose  = $true
}
$PersonalHostPool = New-AzAvdLocalEntraIDPooledHostPoolSetup @Parameters
#endregion