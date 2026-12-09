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
    Creates Azure resources for a personal AVD hybrid host pool using AD DS-joined hosts.
.DESCRIPTION
    Signs in to Azure if needed, registers the DesktopVirtualization, HybridCompute,
    and HybridConnectivity resource providers, and creates a personal host pool in
    centralus using the configuration in the main code.

    Creates separate resource groups for host pool resources and Azure Arc machines,
    a Log Analytics workspace, a desktop application group, and an AVD workspace.
    Configures diagnostics and role assignments for the signed-in user, host pool
    managed identity, and the configured Microsoft Entra group.

    Does not create session hosts, an AD DS domain, network connectivity, or Azure Arc
    machines. Deploy and onboard the guests separately after preparing these resources.
.EXAMPLE
    & '.\New-AzAvdHybridADPersonalHostPoolSetup.ps1'

    Creates the Azure resources using centralus and the existing AVD Users group.
.EXAMPLE
    Get-Help '.\New-AzAvdHybridADPersonalHostPoolSetup.ps1' -Full

    Displays script help without deploying resources.
.INPUTS
    None. The script has no parameters; edit the main code to change its defaults.
.OUTPUTS
    Resource provider registration status. The created host pool is assigned to the
    script's PersonalHostPool variable rather than explicitly returned by the main code.
.NOTES
    Non-production sample. Requires the modules declared by #requires, Internet access
    to Azure and the Azure Naming Tool repository, and an interactive Azure user context
    in the intended subscription. Permissions must cover resource provider registration,
    resource creation, directory reads, and role assignment creation at the relevant scopes.

    The AVD Users group must exist for the final Virtual Machine User Login assignment.
    Only the desktop application group assignment falls back to the signed-in user when
    the group is absent. Role assignment loops retry every 30 seconds without a timeout.

    Each invocation chooses new resource group names with a random three-digit suffix;
    this is not an update-in-place deployment. Resources can incur charges and are not
    removed automatically. Dot-sourcing this file also executes its main deployment code.

    Names generated here contain pd-ad-azlocal-demo. The companion AD Joined AutomatedLab
    script currently searches for pd-ad-hybrid-demo. Align that script's resource group
    search pattern with the generated names before using the scripts together.
.LINK
    https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid
#>
#requires -Modules Az.Accounts, Az.DesktopVirtualization, Az.Monitor, Az.OperationalInsights, Az.Resources
# Based on the AVD hybrid deployment workflow linked in the script help.

#region function definitions 
function New-AzAvdHybridADPersonalHostPoolSetup {
    <#
    .SYNOPSIS
        Creates a personal host pool and supporting Azure resources for an AD DS hybrid lab.
    .DESCRIPTION
        Uses Azure Naming Tool data to generate names and selects a random suffix until
        neither target resource group exists. Creates the host pool and VM resource groups,
        a Log Analytics workspace, desktop application group, and AVD workspace. Enables
        allLogs diagnostics on the host pool, application group, and AVD workspace.

        Assigns Desktop Virtualization Contributor and Azure Connected Machine Onboarding
        to the current user at their respective resource group scopes. Gives the host
        pool's system-assigned identity Reader access to the VM resource group. Assigns
        Desktop Virtualization User on the application group and Virtual Machine User Login
        on the VM resource group to the configured group, subject to the fallback below.
    .PARAMETER Location
        Azure region name, validated against Get-AzLocation. Defaults to centralus.
        Validation requires an existing Azure context; resource availability is not checked.
    .PARAMETER EntraIDGroupName
        Display name of the existing Microsoft Entra group receiving desktop access and
        Virtual Machine User Login. Defaults to AVD Users. Use a uniquely named group.
        If absent, only desktop access falls back to the current user; the later VM login
        assignment still requires the group.
    .EXAMPLE
        New-AzAvdHybridADPersonalHostPoolSetup -Location 'centralus' -EntraIDGroupName 'AVD Users' -Verbose

        Creates a new deployment for the existing AVD Users group after the function has
        been loaded and Azure authentication and provider registration have been completed.
    .INPUTS
        None. Neither parameter accepts pipeline input.
    .OUTPUTS
        Microsoft.Azure.PowerShell.Cmdlets.DesktopVirtualization.Models.IHostPool
        The newly created host pool.
    .NOTES
        Requires an authenticated Azure user context and permissions to create resources
        and role assignments. The caller must register the required resource providers.
        Retries role assignments without a timeout. Does not deploy or register session
        hosts, configure AD DS, or clean up resources. Repeated calls create new deployments.

        Enables StartVMOnConnect on the host pool; this setting alone does not establish
        all permissions or infrastructure needed to power on hybrid session hosts.
    .LINK
        https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [ValidateScript({ $_ -in (Get-AzLocation).Location })]
        [string] $Location = "centralus",
        [string] $EntraIDGroupName = "AVD Users"
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Map Azure region names to Azure Naming Tool abbreviations
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Load resource naming prefixes from the Azure Naming Tool repository
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Resource Naming
    $AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
    $LocationShortName = $shortNameHT[$Location].shortName
    # Use Azure Naming Tool prefixes and a random suffix shared by related resources.
    $ResourceGroupNamePrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
    $HostPoolNamePrefix = $ResourceTypeShortNameHT["DesktopVirtualization/hostPools"].ShortName
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $DigitNumber = 3
    Do {
        $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
        $HostPoolName = "{0}-pd-ad-azlocal-demo-{1}-{2:D3}" -f $HostPoolNamePrefix, $LocationShortName, $Instance
        $LogAnalyticsWorkSpaceName = "log{0}" -f $($HostPoolName -replace "\W")
        $HostPoolResourceGroupName = "{0}-{1}" -f $ResourceGroupNamePrefix, $HostPoolName
        $VMResourceGroupName = $HostPoolResourceGroupName -replace "-$($HostPoolNamePrefix)-", "-$($VirtualMachinePrefix)-"
    } while ((Get-AzResourceGroup -ResourceGroupName $HostPoolResourceGroupName -ErrorAction Ignore) -or (Get-AzResourceGroup -ResourceGroupName $VMResourceGroupName -ErrorAction Ignore))
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPoolName: $HostPoolName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPoolResourceGroupName: $HostPoolResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMResourceGroupName: $VMResourceGroupName"
    #endregion 

    #region ResourceGroup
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

    #region Assign resource management roles to the signed-in Azure user
    # These loops wait for visible role assignments, not a fixed propagation interval.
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

    #region 'Azure Connected Machine Onboarding' RBAC Assignment
    $RoleDefinition = Get-AzRoleDefinition -Name "Azure Connected Machine Onboarding"
    $Parameters = @{
        SignInName         = (Get-AzContext).Account.Id
        RoleDefinitionName = $RoleDefinition.Name
        Scope              = $VMResourceGroup.ResourceId
    }
    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.SignInName)' Identity on the '$($Parameters.Scope)' Scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
        Start-Sleep -Seconds 30
    }
    #endregion 
    #endregion

    #region Log Analytics WorkSpace
    $LogAnalyticsWorkSpace = New-AzOperationalInsightsWorkspace -Location $Location -Name $LogAnalyticsWorkSpaceName -Sku pergb2018 -ResourceGroupName $HostPoolResourceGroup.ResourceGroupName -Force
    #endregion

    #region HostPool Setup
    #region Create a HostPool
    $CurrentHostPool = [PSCustomObject] @{
        Name                  = $HostPoolName
        LoadBalancerType      = "Persistent"
        PreferredAppGroupType = "Desktop"
        Location              = $Location
        ResourceGroupName     = $HostPoolResourceGroupName
        WorkSpaceName         = $HostPoolResourceGroupName -replace "^rg", "ws"
    }

    # Disable COM port, location, printer, drive, and USB device redirection.
    $CustomRdpProperty = "redirectcomports:i:0;redirectlocation:i:0;redirectprinters:i:0;drivestoredirect:s:;usbdevicestoredirect:s:;"
    $Parameters = @{
        Name                  = $CurrentHostPool.Name
        FriendlyName          = "{0} (HostPool Friendly Name)" -f $CurrentHostPool.Name
        ResourceGroupName     = $HostPoolResourceGroupName
        HostPoolType          = 'Personal'
        LoadBalancerType      = $CurrentHostPool.LoadBalancerType
        PreferredAppGroupType = $CurrentHostPool.PreferredAppGroupType
        Location              = $CurrentHostPool.Location
        StartVMOnConnect      = $true
        # From https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/rdp-files?context=%2Fazure%2Fvirtual-desktop%2Fcontext%2Fcontext#device-redirection
        # Set the initial host pool registration expiry to one day from now in UTC.
        ExpirationTime        = (Get-Date).ToUniversalTime().AddDays(1).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
        CustomRdpProperty     = $CustomRdpProperty
        IdentityType          = "SystemAssigned"
        #ValidationEnvironment = $true
        #Verbose               = $true
    }
    $CurrentAzWvdHostPool = New-AzWvdHostPool @Parameters
    #endregion

    #region RBAC Assignments for the HostPool System-Assigned Managed Identity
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

    #region Enabling Diagnostics Setting for the HostPool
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

    #region RBAC Assignments for the end-users
    #region 'Desktop Virtualization User' RBAC Assignment
    # Desktop access falls back to the current user if the configured group is absent.
    $EntraIDGroup = Get-AzADGroup -DisplayName $EntraIDGroupName

    if ($EntraIDGroup) {
        $ObjectId = $EntraIDGroup.Id
    }
    else {
        $ObjectId = (Get-AzADUser -ObjectId  $((Get-AzContext).Account.Id)).Id
    }
    # Grant access to the desktop application group, not to an individual session host.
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

    #region Enabling Diagnostics Setting for the Desktop Application Group
    $Log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -CategoryGroup allLogs 
    $DesktopApplicationGroupDiagnosticSetting = New-AzDiagnosticSetting -Name $CurrentAzDesktopApplicationGroup.Name -ResourceId $CurrentAzDesktopApplicationGroup.Id -WorkspaceId $LogAnalyticsWorkSpace.ResourceId -Log $Log
    #endregion
    #endregion

    #region Workspace Setup
    #region Create a Workspace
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

    #region Enabling Diagnostics Setting for the WorkSpace
    $Log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -CategoryGroup allLogs 
    $WorkSpaceDiagnosticSetting = New-AzDiagnosticSetting -Name $CurrentAzWvdWorkspace.Name -ResourceId $CurrentAzWvdWorkspace.Id -WorkspaceId $LogAnalyticsWorkSpace.ResourceId -Log $Log
    #endregion
    #endregion

    #region RBAC Assignments for the end-users
    #region "Virtual Machine User Login"
    # Unlike desktop access above, this assignment requires the configured group to exist.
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

#region Login to your Azure subscription.
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount
}
#endregion

$SubscriptionId = (Get-AzContext).Subscription.Id
$Location = "centralus"

#region Registering required Providers
# Register providers in the current subscription before creating host pool resources.
$AzResourceProviders = "Microsoft.DesktopVirtualization", "Microsoft.HybridCompute", "Microsoft.HybridConnectivity"
$Jobs = foreach ($AzResourceProvider in $AzResourceProviders) {
    Register-AzResourceProvider -ProviderNamespace $AzResourceProvider -AsJob
}
$Jobs | Receive-Job -Wait -AutoRemoveJob | Select-Object -Property ProviderNamespace, RegistrationState

$Parameters = @{
    Location = $Location 
    Verbose  = $true
}
$PersonalHostPool = New-AzAvdHybridADPersonalHostPoolSetup @Parameters
#endregion