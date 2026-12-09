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

<#
.SYNOPSIS
    Builds two AD DS-joined Azure Virtual Desktop hybrid session hosts in a Hyper-V lab.
.DESCRIPTION
    Creates two Windows 11 Enterprise VMs with AutomatedLab, installs the Telnet client,
    applies Windows optimizations, and saves a FullInstall checkpoint before domain join
    and Azure Arc onboarding. Generates an RDCMan connection file and configures peering
    between the Azure virtual networks of the lab host and an existing domain controller.

    Finds an existing personal host pool and its associated VM resource group by naming
    convention. Copies an Azure Arc onboarding and AD DS join script to each guest, then
    opens RDCMan and waits for the operator to run that script in each guest. Once both
    guests are domain joined and represented in Azure Arc, creates a one-day host pool
    registration token and installs the CloudDevice extension to register the session hosts.
.EXAMPLE
    & '.\AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1'

    Runs the lab deployment from an elevated PowerShell session after the configuration
    values and prerequisites below have been reviewed.
.EXAMPLE
    Get-Help '.\AutomatedLab - AVD Hybrid - AD Joined Session Hosts.ps1' -Full

    Displays the deployment workflow, prerequisites, and operational warnings.
.INPUTS
    None. This script does not accept pipeline input or script parameters.
.OUTPUTS
    Deployment progress and objects returned by the invoked commands. Also writes a
    timestamped transcript beside this script, AVDHybrid.rdg in the Documents folder,
    and AzureArcOnboardingADJoin.ps1 at the system drive root of each guest.
.NOTES
    This is an interactive, non-production sample. Run as administrator on an Azure VM
    configured for nested Hyper-V virtualization. AutomatedLab must have access to the
    Windows 11 Enterprise installation media. The modules declared by #requires, plus
    the Az compute, network, resources, and authentication commands used below, must be
    available. RDCMan and Out-GridView are needed for the interactive workflow.

    Authenticate to the intended Azure subscription before running: VNet peering occurs
    before the script's Azure sign-in loop. The existing domain controller, personal host
    pool, and resource groups must already exist, with permissions to manage peering,
    Azure Arc machines and extensions, and host pool registration information.

    Review the lab name, VM names, credentials, Wi-Fi adapter, IP ranges, domain controller
    VM name, resource group pattern, and guest DNS address before execution. Ensure the
    guests have Internet access and routed connectivity to AD DS; peering alone does not
    configure routing for the nested Hyper-V network.

    The companion New-AzAvdHybridADPersonalHostPoolSetup.ps1 creates resource names with
    pd-ad-azlocal-demo, whereas this script searches for pd-ad-hybrid-demo. Align the
    resource group search pattern before using those generated resources.

    The EntraID Joined variant shares this script's default lab name, guest names, and
    RDCMan file name. Change those values before treating the variants as separate labs.

    WARNING: An existing AutomatedLab lab named AVDHybrid is removed without confirmation.
    Guest onboarding also removes an existing Azure Arc machine resource with the same
    name in the selected VM resource group. Domain join restarts each guest.

    The sample uses a hard-coded lab password, stores guest credentials in Windows
    Credential Manager, and writes a machine-protected password to the RDCMan file.
    Credential deletion is commented out. Protect the generated files and transcript.
    The transcript covers lab deployment only; it ends before cloud onboarding.

    In each guest, run the generated script from elevated PowerShell with -DomainName
    and -ADDomainJoinCredential (DOMAIN\samaccountname). The outer script waits without
    a timeout for domain membership and matching Azure Arc resource names; it does not
    verify Azure Arc agent connectivity or session host health before proceeding.
.LINK
    https://automatedlab.org/
.LINK
    https://learn.microsoft.com/azure/virtual-desktop/
#>
#requires -Version 5 -Modules AutomatedLab, @{ ModuleName='Az.DesktopVirtualization'; RequiredVersion="5.4.6" }, Az.ConnectedMachine -RunAsAdministrator 

<#
trap {
    Write-Host "Stopping Transcript ..."
    Stop-Transcript
    $VerbosePreference = $PreviousVerbosePreference
    $ErrorActionPreference = $PreviousErrorActionPreference
    [console]::beep(3000, 750)
    Send-ALNotification -Activity 'Lab started' -Message ('Lab deployment failed !') -Provider (Get-LabConfigurationItem -Name Notifications.SubscribedProviders)
    break
}
#>


#region Function definitions
function Get-AzVMCompute {
<#
.SYNOPSIS
    Gets Azure compute metadata for the VM running this function.
.DESCRIPTION
    Queries the Azure Instance Metadata Service (IMDS) at 169.254.169.254 with a
    five-second request timeout and returns the response's compute property. This
    includes the VM name, resource group, and location. No Azure sign-in is required
    for this request. A failed request is caught and returns $null.
.EXAMPLE
    Get-AzVMCompute

    Gets compute metadata for the current Azure VM.
.INPUTS
    None.
.OUTPUTS
    System.Management.Automation.PSCustomObject
    The IMDS compute metadata object, or $null if the request fails.
.LINK
    https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service
#>
    [CmdletBinding(PositionalBinding = $false)]
    param(
    )

    Get-CallerPreference -Cmdlet $PSCmdlet -SessionState $ExecutionContext.SessionState
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    $uri = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"

    try {
        $response = Invoke-RestMethod -Uri $uri -Headers @{"Metadata" = "true" } -Method GET -TimeoutSec 5
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] VM Compute Object:`r`n$($response.compute | Out-String)"
        return $response.compute
    }
    catch {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        return $null
    }
}

# Adapted from:
# https://github.com/sdoubleday/GetCallerPreference/blob/master/GetCallerPreference.psm1
# https://www.powershellgallery.com/packages/AsgGroup/2.0.6/Content/Private%5CGet-CallerPreference.ps1
function Get-CallerPreference {
    <#
        .SYNOPSIS
        Fetches "Preference" variable values from the caller's scope.
        .DESCRIPTION
        Script module functions do not automatically inherit their caller's variables, but they can be obtained
        through the $PSCmdlet variable in Advanced Functions. This function is a helper function for any script
        module Advanced Function; by passing in the values of $ExecutionContext.SessionState and $PSCmdlet,
        Get-CallerPreference will set the caller's preference variables locally. Preference
        variables associated with explicitly bound common parameters are not overwritten.
        .PARAMETER Cmdlet
        The $PSCmdlet object from a script module Advanced Function.
        .PARAMETER SessionState
        The $ExecutionContext.SessionState object from a script module Advanced Function. This is how the
        Get-CallerPreference function sets variables in its callers' scope, even if that caller is in a different
        script module.
        .PARAMETER Name
        Optional array of variable names to retrieve from the caller's scope. Default is to retrieve all preference
        variables as defined in the about_Preference_Variables help file (as of PowerShell 4.0). This parameter may
        also specify names of variables that are not in the about_Preference_Variables help file, and the function
        will retrieve and set those as well.
        .EXAMPLE
        Get-CallerPreference -Cmdlet $PSCmdlet -SessionState $ExecutionContext.SessionState
        Imports the default PowerShell preference variables from the caller into the local scope.
        .EXAMPLE
        Get-CallerPreference -Cmdlet $PSCmdlet -SessionState $ExecutionContext.SessionState -Name 'ErrorActionPreference', 'SomeOtherVariable'
        Imports only the ErrorActionPreference and SomeOtherVariable variables into the local scope.
        .EXAMPLE
        'ErrorActionPreference','SomeOtherVariable' | Get-CallerPreference -Cmdlet $PSCmdlet -SessionState $ExecutionContext.SessionState
        Same as Example 2, but sends variable names to the Name parameter via pipeline input.
        .INPUTS
        System.String
        Variable names can be piped to the Name parameter.
        .OUTPUTS
        None.
        This function does not produce pipeline output.
        .LINK
        about_Preference_Variables
    #>
    [CmdletBinding(DefaultParameterSetName = 'AllVariables')]
    param (
        [Parameter(Mandatory)]
        [ValidateScript( { $PSItem.GetType().FullName -eq 'System.Management.Automation.PSScriptCmdlet' })]
        $Cmdlet,
        [Parameter(Mandatory)][System.Management.Automation.SessionState]$SessionState,
        [Parameter(ParameterSetName = 'Filtered', ValueFromPipeline)][string[]]$Name
    )
    begin {
        $FilterHash = @{ }
    }
    
    process {
        if ($null -ne $Name) {
            foreach ($String in $Name) {
                $FilterHash[$String] = $true
            }
        }
    }
    end {
        # List of preference variables taken from the about_Preference_Variables help file in PowerShell version 4.0
        $Vars = @{
            'ErrorView'                     = $null
            'FormatEnumerationLimit'        = $null
            'LogCommandHealthEvent'         = $null
            'LogCommandLifecycleEvent'      = $null
            'LogEngineHealthEvent'          = $null
            'LogEngineLifecycleEvent'       = $null
            'LogProviderHealthEvent'        = $null
            'LogProviderLifecycleEvent'     = $null
            'MaximumAliasCount'             = $null
            'MaximumDriveCount'             = $null
            'MaximumErrorCount'             = $null
            'MaximumFunctionCount'          = $null
            'MaximumHistoryCount'           = $null
            'MaximumVariableCount'          = $null
            'OFS'                           = $null
            'OutputEncoding'                = $null
            'ProgressPreference'            = $null
            'PSDefaultParameterValues'      = $null
            'PSEmailServer'                 = $null
            'PSModuleAutoLoadingPreference' = $null
            'PSSessionApplicationName'      = $null
            'PSSessionConfigurationName'    = $null
            'PSSessionOption'               = $null
            'ErrorActionPreference'         = 'ErrorAction'
            'DebugPreference'               = 'Debug'
            'ConfirmPreference'             = 'Confirm'
            'WhatIfPreference'              = 'WhatIf'
            'VerbosePreference'             = 'Verbose'
            'WarningPreference'             = 'WarningAction'
        }
        foreach ($Entry in $Vars.GetEnumerator()) {
            if (([string]::IsNullOrEmpty($Entry.Value) -or -not $Cmdlet.MyInvocation.BoundParameters.ContainsKey($Entry.Value)) -and
                ($PSCmdlet.ParameterSetName -eq 'AllVariables' -or $FilterHash.ContainsKey($Entry.Name))) {
                $Variable = $Cmdlet.SessionState.PSVariable.Get($Entry.Key)
                
                if ($null -ne $Variable) {
                    if ($SessionState -eq $ExecutionContext.SessionState) {
                        Set-Variable -Scope 1 -Name $Variable.Name -Value $Variable.Value -Force -Confirm:$false -WhatIf:$false
                    }
                    else {
                        $SessionState.PSVariable.Set($Variable.Name, $Variable.Value)
                    }
                }
            }
        }
        if ($PSCmdlet.ParameterSetName -eq 'Filtered') {
            foreach ($VarName in $FilterHash.Keys) {
                if (-not $Vars.ContainsKey($VarName)) {
                    $Variable = $Cmdlet.SessionState.PSVariable.Get($VarName)
                
                    if ($null -ne $Variable) {
                        if ($SessionState -eq $ExecutionContext.SessionState) {
                            Set-Variable -Scope 1 -Name $Variable.Name -Value $Variable.Value -Force -Confirm:$false -WhatIf:$false
                        }
                        else {
                            $SessionState.PSVariable.Set($Variable.Name, $Variable.Value)
                        }
                    }
                }
            }
        }
    }
}

<#
.SYNOPSIS
    Gets the virtual network associated with an Azure VM's first network interface.
.DESCRIPTION
    Resolves the first IP configuration on the VM's first network interface to its subnet,
    then retrieves the parent virtual network. Does not enumerate additional interfaces
    or IP configurations. Requires an authenticated Azure context with read access to
    the VM's network resources.
.PARAMETER VM
    Azure VM returned by Get-AzVM. When omitted, uses Get-AzVMCompute and Get-AzVM
    to resolve the Azure VM running this function. The default requires IMDS access.
.EXAMPLE
    Get-AzVMVirtualNetwork

    Gets the current Azure VM's virtual network using instance metadata.
.EXAMPLE
    Get-AzVMVirtualNetwork -VM (Get-AzVM -ResourceGroupName 'rg-ad' -Name 'dc01')

    Gets the virtual network associated with dc01's first NIC and IP configuration.
.INPUTS
    None. The VM parameter does not accept pipeline input.
.OUTPUTS
    Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork
    The virtual network containing the selected IP configuration's subnet.
#>
function Get-AzVMVirtualNetwork {
    [CmdletBinding(PositionalBinding = $false)]
    param(
        [Microsoft.Azure.Commands.Compute.Models.PSVirtualMachine] $VM = $(Get-AzVMCompute | Get-AzVM)
    )

    Get-CallerPreference -Cmdlet $PSCmdlet -SessionState $ExecutionContext.SessionState
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    # Use the first NIC and IP configuration, not necessarily those marked as primary.
    $VMNetworkInterfaceId = $VM.NetworkProfile.NetworkInterfaces[0].Id
    $VMNetworkInterface = Get-AzNetworkInterface -ResourceId $VMNetworkInterfaceId
    $VMSubnetId = $VMNetworkInterface.IpConfigurations[0].Subnet.Id
    $VMSubnet = Get-AzVirtualNetworkSubnetConfig -ResourceId $VMSubnetId
    # Remove the subnet suffix to resolve the parent virtual network resource.
    $VMVirtualNetwork = Get-AzResource -ResourceId $($VMSubnetId -replace "/subnets/.+$") | Get-AzVirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMVirtualNetwork:`r`n$($VMVirtualNetwork | Out-String)"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
    return $VMVirtualNetwork
}

<#
.SYNOPSIS
    Creates a directional virtual network peering if its generated name does not exist.
.DESCRIPTION
    Creates peer-<local network name>-<remote network name> on the local virtual network
    with forwarded traffic allowed. Existing peerings with that name are left unchanged
    and produce a warning. A newly created peering whose state is neither Initiated nor
    Connected produces an error.

    This function creates only one direction. Call it again with the networks reversed
    to establish the reciprocal peering. Requires an authenticated Azure context with
    permissions to configure peering on the participating networks.
.PARAMETER VirtualNetwork
    Local virtual network on which to create the peering, as returned by Get-AzVirtualNetwork.
.PARAMETER RemoteVirtualNetwork
    Destination virtual network whose resource ID is used by the local peering.
.EXAMPLE
    Add-PsAvdVirtualNetworkPeering -VirtualNetwork $DCVNet -RemoteVirtualNetwork $ThisMachineVNet
    Add-PsAvdVirtualNetworkPeering -VirtualNetwork $ThisMachineVNet -RemoteVirtualNetwork $DCVNet

    Creates both directions of peering between the domain controller and lab host networks.
.INPUTS
    None. Neither parameter accepts pipeline input.
.OUTPUTS
    None. Peering status is written to the verbose stream.
#>
function Add-PsAvdVirtualNetworkPeering {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true)]
        [Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork] $VirtualNetwork,

        [Parameter(Mandatory = $true)]
        [Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork] $RemoteVirtualNetwork
    )
    #$VirtualNetworkPeeringName = "$($VirtualNetwork.Name)-$($RemoteVirtualNetwork.Name)"
    $VirtualNetworkPeeringName = "peer-{0}-{1}" -f $VirtualNetwork.Name, $RemoteVirtualNetwork.Name
    if (-not(Get-AzVirtualNetworkPeering -Name $VirtualNetworkPeeringName -VirtualNetworkName $VirtualNetwork.Name -ResourceGroupName $VirtualNetwork.ResourceGroupName -ErrorAction Ignore)) {
        $vNetPeeringStatus = Add-AzVirtualNetworkPeering -Name $VirtualNetworkPeeringName -VirtualNetwork $VirtualNetwork -RemoteVirtualNetworkId $RemoteVirtualNetwork.Id -AllowForwardedTraffic
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating '$VirtualNetworkPeeringName': '$($VirtualNetwork.Name)' <==> '$($RemoteVirtualNetwork.Name)'"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$vNetPeeringStatus: $($vNetPeeringStatus.PeeringState)"
        if ($vNetPeeringStatus.PeeringState -notin 'Initiated' , 'Connected') {
            Write-Error "The '$VirtualNetworkPeeringName' peering state is '$($vNetPeeringStatus.PeeringState)'" #-ErrorAction Stop
        }
    }
    else {
        Write-Warning "The '$VirtualNetworkPeeringName' peering already exists"
    }
}
#endregion

Import-Module -Name AutomatedLab -Verbose
try { while (Stop-Transcript) {} } catch {}
Clear-Host
$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve relative paths from the script's directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir

$PreviousVerbosePreference = $VerbosePreference
$VerbosePreference = 'SilentlyContinue'
$PreviousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'SilentlyContinue'
$Now = Get-Date
$TranscriptFile = $CurrentScript -replace ".ps1$", "_$("{0:yyyyMMddHHmmss}.txt" -f $Now)"
Start-Transcript -Path $TranscriptFile -IncludeInvocationHeader

#region AutomatedLab
#region Global variables definition
$Logon = 'Administrator'
$ClearTextPassword = 'P@ssw0rd'
$SecurePassword = ConvertTo-SecureString -String $ClearTextPassword -AsPlainText -Force

$NetworkID = '192.168.100.0/24' 
$AVDHybrid01IPv4Address = '192.168.100.101'
$AVDHybrid02IPv4Address = '192.168.100.102'

$LabName = 'AVDHybrid'
#endregion

# Destructive: remove any existing lab with this name before rebuilding it.
if ($LabName -in (Get-Lab -List)) {
    Remove-Lab -Name $LabName -Confirm:$false -ErrorAction SilentlyContinue
}

# Create the lab definition using AutomatedLab's default storage locations.
New-LabDefinition -Name $LabName -DefaultVirtualizationEngine HyperV

# Separate the private lab network from the Wi-Fi-backed external network.
Add-LabVirtualNetworkDefinition -Name $LabName -HyperVProperties @{ SwitchType = 'Internal' } -AddressSpace $NetworkID
Add-LabVirtualNetworkDefinition -Name 'Default Switch' -HyperVProperties @{ SwitchType = 'External'; AdapterName = 'Wi-Fi' }


# Lab-only credentials; these are also used in the generated RDP connection settings.
Set-LabInstallationCredential -Username $Logon -Password $ClearTextPassword

# Share the guest hardware and operating system defaults across both session hosts.
$PSDefaultParameterValues = @{
    'Add-LabMachineDefinition:Network'         = $LabName
    'Add-LabMachineDefinition:MinMemory'       = 4GB
    'Add-LabMachineDefinition:MaxMemory'       = 8GB
    'Add-LabMachineDefinition:Memory'          = 4GB
    'Add-LabMachineDefinition:OperatingSystem' = 'Windows 11 Enterprise'
    'Add-LabMachineDefinition:Processors'      = 2
}

$AVDHybrid01NetAdapter = @()
$AVDHybrid01NetAdapter += New-LabNetworkAdapterDefinition -VirtualSwitch $LabName -Ipv4Address $AVDHybrid01IPv4Address -InterfaceName Corp
# Give the first session host Internet access, including access to PowerShell Gallery.
$AVDHybrid01NetAdapter += New-LabNetworkAdapterDefinition -VirtualSwitch 'Default Switch' -UseDhcp -InterfaceName Internet

$AVDHybrid02NetAdapter = @()
$AVDHybrid02NetAdapter += New-LabNetworkAdapterDefinition -VirtualSwitch $LabName -Ipv4Address $AVDHybrid02IPv4Address -InterfaceName Corp
# Give the second session host Internet access, including access to PowerShell Gallery.
$AVDHybrid02NetAdapter += New-LabNetworkAdapterDefinition -VirtualSwitch 'Default Switch' -UseDhcp -InterfaceName Internet


#region server definitions
<#
$AvdHybrid01Name = "AH01-{0:yyMMddHHmm}" -f $Now
$AvdHybrid02Name = "AH02-{0:yyMMddHHmm}" -f $Now
#>
$AvdHybrid01Name = "AvdHybrid-01"
$AvdHybrid02Name = "AvdHybrid-02"
# Define the first session host with private and external network adapters.
Add-LabMachineDefinition -Name $AvdHybrid01Name -NetworkAdapter $AVDHybrid01NetAdapter
# Define the second session host with private and external network adapters.
Add-LabMachineDefinition -Name $AvdHybrid02Name -NetworkAdapter $AVDHybrid02NetAdapter
#endregion

# Deploy the two Windows 11 session hosts.
Install-Lab -Verbose
#Checkpoint-LabVM -SnapshotName FreshInstall -All -Verbose

#region Installing Required Windows Features
$Machines = Get-LabVM -All
Install-LabWindowsFeature -FeatureName Telnet-Client -ComputerName $Machines -IncludeManagementTools -AsJob
#endregion

#region Renaming NICs
# These names are used by the generated guest script when configuring DNS.
Invoke-LabCommand -ActivityName "Renaming NICs" -ComputerName $Machines -ScriptBlock {
    Rename-NetAdapter -Name "Ethernet 2" -NewName 'Corp' -PassThru -ErrorAction SilentlyContinue
    Rename-NetAdapter -Name "Ethernet" -NewName 'Internet' -PassThru -ErrorAction SilentlyContinue
}
#endregion


<#
Invoke-LabCommand -ActivityName 'Windows Virtual Desktop Optimization Tool (VDOT)' -ComputerName $Machines -ScriptBlock {
    winget install --id Git.Git -e --source winget
    $GitHubRootDir = Join-Path -Path $env:SystemDrive -ChildPath "Source Control\GitHub"
    $GitHubRepoURI = "https://github.com/The-Virtual-Desktop-Team/Virtual-Desktop-Optimization-Tool"
    $GitHubRepoName = Split-Path -Path $GitHubRepoURI -Leaf
    $GitHubRepoDir = Join-Path -Path $GitHubRootDir -ChildPath $GitHubRepoName

    $null = New-Item -Path $GitHubRootDir -ItemType Directory -Force
    Start-Process -FilePath "$env:comspec" -ArgumentList "/c", "git clone $GitHubRepoURI ""$GitHubRepoDir""" -Wait -WorkingDirectory "$env:ProgramFiles\Git\cmd"

    #Set-Location -Path $GitHubRepoDir
    #.\Windows_VDOT.ps1 -Optimizations All -AdvancedOptimizations All -AcceptEULA -Verbose

    $ScriptFile = Join-Path -Path $GitHubRepoDir -ChildPath "Windows_VDOT.ps1"
    & $ScriptFile -Optimizations All -AdvancedOptimizations All -AcceptEULA -Verbose -ErrorAction Ignore
    #Restart-Computer -Force
}
#>

# Download and execute the Azure-hosted optimization script in each guest.
Invoke-LabCommand -ActivityName 'Windows Optimization' -ComputerName $Machines -ScriptBlock {
    Invoke-Expression -Command "& { $(Invoke-RestMethod https://raw.githubusercontent.com/Azure/RDS-Templates/refs/heads/master/CustomImageTemplateScripts/CustomImageTemplateScripts_2024-03-27/WindowsOptimization.ps1) } -All" -Verbose
}

Restart-LabVM -ComputerName $Machines -Wait

Get-Job -Name 'Installation of*' | Wait-Job | Out-Null

# Capture the optimized guests before Azure Arc onboarding and domain join.
Checkpoint-LabVM -SnapshotName 'FullInstall' -All

Show-LabDeploymentSummary

$VerbosePreference = $PreviousVerbosePreference
$ErrorActionPreference = $PreviousErrorActionPreference
#Restore-LabVMSnapshot -SnapshotName 'FullInstall' -All -Verbose

Stop-Transcript
#endregion

#region RDCMan Setup
$Servers = foreach ($Machine in $Machines) {
    @"
        <server>
            <properties>
            <name>{0}</name>
            </properties>
        </server>
"@ -f $Machine
}


# Protect the RDCMan password with local-machine DPAPI, not a portable encryption key.
$PasswordBytes = [System.Text.Encoding]::Unicode.GetBytes($ClearTextPassword)
$SecurePassword = [Security.Cryptography.ProtectedData]::Protect($PasswordBytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
$SecurePasswordStr = [System.Convert]::ToBase64String($SecurePassword)
$RDCManFileContent = @"
<?xml version="1.0" encoding="utf-8"?>
<RDCMan programVersion="3.12" schemaVersion="3">
  <file>
    <credentialsProfiles />
    <properties>
      <expanded>True</expanded>
      <name>AVDHybrid</name>
    </properties>
    <logonCredentials inherit="None">
    </logonCredentials>
    <remoteDesktop inherit="None">
      <sameSizeAsClientArea>True</sameSizeAsClientArea>
      <fullScreen>False</fullScreen>
      <colorDepth>24</colorDepth>
    </remoteDesktop>
    <group>
      <properties>
        <expanded>True</expanded>
        <name>AVD</name>
      </properties>
      <group>
        <properties>
          <expanded>True</expanded>
          <name>Hybrid</name>
        </properties>
        <logonCredentials inherit="None">
          <profileName scope="Local">Custom</profileName>
          <userName>{0}</userName>
          <password>{1}</password>
          <domain />
        </logonCredentials>
{2}
      </group>
    </group>
  </file>
  <favorites />
  <recentlyUsed />
</RDCMan>
"@ -f $Logon, $SecurePasswordStr, $($Servers | Out-String)
$RDCManFilePath = Join-Path -Path $([Environment]::GetFolderPath("MyDocuments")) -ChildPath "AVDHybrid.rdg"
$RDCManFileContent | Out-File -FilePath $RDCManFilePath -Encoding utf8
#endregion

#region VNet Peering: AD VNet <-> This Machine VNet
# Requires an existing Azure context; the interactive sign-in loop appears later.
$DCVM = Get-AzVM -Name vmavdadusc002
$DCVNet = Get-AzVMVirtualNetwork -VM $DCVM
$ThisMachineVNet = Get-AzVMVirtualNetwork

Add-PsAvdVirtualNetworkPeering -VirtualNetwork $DCVNet -RemoteVirtualNetwork $ThisMachineVNet
Add-PsAvdVirtualNetworkPeering -VirtualNetwork $ThisMachineVNet -RemoteVirtualNetwork $DCVNet
#endregion

#region Azure & AVD Hybrid
#Install-Module -Name 'Az.DesktopVirtualization', 'Az.ConnectedMachine' -Scope AllUsers -AllowClobber -Force -Verbose 
#Install-Module -Name 'Microsoft.Graph.Beta.Identity.DirectoryManagement' -MaximumVersion 2.25.0 -Scope AllUsers -AllowClobber -Force -Verbose 

#region Login to your Azure subscription.
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount -UseDeviceAuthentication
}
#endregion

#region Store guest credentials in Windows Credential Manager for RDP connections
foreach ($Machine in $Machines) {
    # Escape non-word password characters for the cmd.exe invocation.
    Start-Process -FilePath "$env:comspec" -ArgumentList "/c", "cmdkey /generic:$Machine /user:$Logon /pass:$($ClearTextPassword -replace "(\W)", '^$1')" -Wait
}
#endregion

#region Load resource naming prefixes from the Azure Naming Tool repository
$Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
$ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
#endregion

#region Host Pool Management
# Select the existing host pool resource group; prompt if the pattern matches several.
$ResourceGroupName = "rg-*hp-pd-ad-hybrid-demo-*"
$HostPoolResourceGroup = Get-AzResourceGroup -Name $ResourceGroupName
if ($HostPoolResourceGroup) {
    if ($HostPoolResourceGroup.count -gt 1) {
        $HostPoolResourceGroup = $HostPoolResourceGroup | Out-GridView -OutputMode Single
    }
    # Derive the VM resource group name by replacing the host pool resource prefix.
    $HostPoolNamePrefix = $ResourceTypeShortNameHT["DesktopVirtualization/hostPools"].ShortName
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $VMResourceGroupName = $HostPoolResourceGroup.ResourceGroupName -replace "-$($HostPoolNamePrefix)-", "-$($VirtualMachinePrefix)-"
    $VMResourceGroup = Get-AzResourceGroup -Name $VMResourceGroupName -ErrorAction Ignore
    if (-not($VMResourceGroup)) {
        Write-Error -Message "'$VMResourceGroupName' ResourceGroup NOT found !!!" -ErrorAction Stop
    }
    $PersonalHostPool = Get-AzWvdHostPool -ResourceGroupName $HostPoolResourceGroup.ResourceGroupName
    if ($PersonalHostPool -and $PersonalHostPool.HostPoolType -eq 'Personal') {
        if ($PersonalHostPool.count -gt 1) {
            $PersonalHostPool = $PersonalHostPool | Out-GridView -OutputMode Single
        }
        #$PersonalHostPool = Get-AzWvdHostPool -ResourceGroupName $HostPoolResourceGroup.ResourceGroupName | Select-Object -First 1
        $Location = $HostPoolResourceGroup.Location
        $Context = Get-AzContext
        $SubscriptionId = $Context.Subscription.Id
        $TenantId = $Context.Tenant.Id

        #region Azure Arc Onboarding
        # Expand Azure resource values now; escape variables that must be evaluated in the guest.
        $ScriptBlockContent = @"
<#
.SYNOPSIS
    Onboards this session host to Azure Arc and joins an existing AD DS domain.
.DESCRIPTION
    Run this generated script manually in an elevated PowerShell session inside each
    lab guest. Installs missing Az modules and signs in with device authentication
    when no access token is available. The destination subscription and VM resource
    group are embedded when the parent deployment script generates this file.

    Removes an existing Azure Arc machine resource with this computer's name in the
    destination resource group, then connects the guest to Azure Arc. Configures DNS
    on the Internet adapter to use 10.0.1.4, resets DNS on the Corp adapter, and joins
    the specified domain with an immediate restart.
.PARAMETER DomainName
    AD DS DNS domain name. The current validation accepts only two word-character
    labels separated by a period, for example contoso.com.
.PARAMETER ADDomainJoinCredential
    Credential authorized to join computers to the domain. The user name must use
    DOMAIN\samaccountname format; the current validation allows only word characters
    in each component and does not accept a user principal name.
.EXAMPLE
    .\AzureArcOnboardingADJoin.ps1 -DomainName 'contoso.com' -ADDomainJoinCredential (Get-Credential -UserName 'CONTOSO\LabAdmin')

    Prompts for domain join credentials, onboards the guest to Azure Arc, and joins
    contoso.com. A successful domain join restarts the guest.
.INPUTS
    None. Neither parameter accepts pipeline input.
.OUTPUTS
    Module installation, Azure authentication, and Azure Arc command output.
.NOTES
    Requires administrator rights, Internet access, Azure onboarding permissions,
    and network connectivity to the domain controller. Confirm the embedded Azure
    destination and DNS address before running. Existing     Azure Arc resources with
    the same computer name can be deleted when this script runs.
#>
[CmdletBinding(PositionalBinding = `$false)]
param(
    [Parameter(Mandatory = `$true)]
    [ValidateScript({`$_ -match "^\w+\.\w+$"})]
    [string] `$DomainName,
    # Use a domain-qualified account name rather than a user principal name.
    [Parameter(Mandatory = `$true)]
    [ValidateScript({`$_.UserName -match "^\w+\\\w+$"})]
    [PSCredential] `$ADDomainJoinCredential
)
Clear-Host
#Set-WinUserLanguageList -LanguageList fr-fr -Force
`$null = Get-PackageProvider -Name Nuget -ForceBootstrap -Force
#Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
`$RequiredModules = 'Az.Accounts', 'Az.Compute', 'Az.Resources', 'Az.ConnectedMachine'
`$InstalledModule = Get-InstalledModule -Name `$RequiredModules -ErrorAction Ignore
if (-not([String]::IsNullOrEmpty(`$InstalledModule))) {
    `$MissingModules = (Compare-Object -ReferenceObject `$RequiredModules -DifferenceObject (Get-InstalledModule -Name `$RequiredModules -ErrorAction Ignore).Name).InputObject
}
else {
    `$MissingModules = `$RequiredModules
}
if (-not([String]::IsNullOrEmpty(`$MissingModules))) {
    Install-Module -Name `$MissingModules -AllowClobber -Force -Verbose 
}

`$VMResourceGroupName = "$($VMResourceGroup.ResourceGroupName)"
`$SubscriptionId = "$((Get-AzContext).Subscription.Id)"

#region Login to your Azure subscription.
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount -Subscription `$SubscriptionId -UseDeviceAuthentication
}
#endregion

`$Location = (Get-AzResourceGroup -ResourceGroupName `$VMResourceGroupName).Location

#region Azure Arc Join
# Replace an existing Azure Arc machine resource with this guest's computer name.
`$Parameters = @{
    ResourceGroupName = `$VMResourceGroupName
    Name = `$env:COMPUTERNAME
}
if (Get-AzConnectedMachine @Parameters -ErrorAction Ignore) {
    Remove-AzConnectedMachine @Parameters -ErrorAction Ignore
    Start-Sleep -Seconds 30
}
# Register this guest with Azure Arc in the selected resource group.
Connect-AzConnectedMachine @Parameters -Location `$Location -ErrorAction SilentlyContinue

# Display the resulting Azure Arc machine resource.
Get-AzConnectedMachine @Parameters
#endregion

#region AD Join
# Use the existing domain controller for DNS on the routed external connection.
Set-DnsClientServerAddress -InterfaceAlias "Internet" -ServerAddresses "10.0.1.4"
Clear-DnsClientCache
Set-DnsClientServerAddress -InterfaceAlias "Corp" -ResetServerAddresses

`$Result = Add-Computer -DomainName `$DomainName -Credential `$ADDomainJoinCredential -PassThru -Force -Restart -Verbose
Write-Verbose -Message "[`$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][`$(`$MyInvocation.MyCommand)] ``${Result}:``r``n`$(`$Result | Out-String)"
#endregion
#endregion

Write-Host -Object "``r``nDone ..." -ForegroundColor Green
"@

        $FilePath = Join-Path -Path $env:SystemDrive -ChildPath "AzureArcOnboardingADJoin.ps1"
        # Copy the generated script to each guest; this does not execute it.
        Invoke-LabCommand -ActivityName 'Copying Azure Arc Onboarding Script Locally' -ComputerName $Machines -ScriptBlock {
            $using:ScriptBlockContent | Out-File -FilePath $using:FilePath
        } #-AsJob

        <#
        foreach ($Machine in $Machines) {
            Start-Process -FilePath "$env:comspec" -ArgumentList "/c", "mstsc /v:$Machine" #-Wait
        }
        #>
        # Copy the guest-local path for the operator, then open the RDP connection file.
        $FilePath | Set-ClipBoard
        & $RDCManFilePath

        #region Wait for manual guest onboarding and domain join
        <#
		#Write-Host -Object "Run the '$FilePath' PowerShell script from $($Machines -join ', ') ..."
        Do {
            $Continue = Read-Host -Prompt "Connect via RDP to $($Machines.Name -join ', ') and run the '$FilePath' script before continuing ...`r`nPress Y to continue"
        } While ($Continue -ne 'Y')
        #>

        Write-Host -Object "Waiting the AD join and the Azure Arc Onboarding complete ..."
        Do {
            $Seconds = 30
            Start-Sleep -Seconds $Seconds
            #region AD Join
            $Results = Invoke-LabCommand -ActivityName 'Testing AD Join' -ComputerName $Machines -ScriptBlock {
                Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain
            } -PassThru
            
            #endregion

            # Look up the expected Azure Arc resources by guest computer name.
            $ConnectedMachines = foreach ($MachineName in $Machines.Name) {
                $Parameters = @{
                    ResourceGroupName = $VMResourceGroup.ResourceGroupName
                    Name              = $MachineName
                }
                # Query only; onboarding is performed by the script run inside each guest.
                Get-AzConnectedMachine @Parameters -ErrorAction Ignore
            }
            # A null comparison means the names match only when resources were found.
            if ($ConnectedMachines) {
                $CompareAzureArcOnBoarding = Compare-Object -ReferenceObject $Machines.Name -DifferenceObject $ConnectedMachines.Name
            }
            else {
                $CompareAzureArcOnBoarding = $null
            }
            #endregion
        } While ((($Results.PartOfDomain -eq $true).count -ne $Machines.count) -or ($null -eq $ConnectedMachines) -or ($null -ne $CompareAzureArcOnBoarding))
        #endregion

        #region Azure Portal Checking
        #region Checking the registration of the Azure Arc Machines
        Start-Process "https://portal.azure.com/#servicemenu/Microsoft_Azure_ArcCenterUX/AzureArcCenterHub/servers"
        #endregion 
        #endregion 

        #region Generate a host pool registration key
        # Use a UTC expiry one day from now; pass the token as an extension protected setting.
        $ExpiresUtc = (Get-Date).ToUniversalTime().AddDays(1).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
        $RegistrationInfo = New-AzWvdRegistrationInfo -ResourceGroupName $PersonalHostPool.ResourceGroupName -HostPoolName $PersonalHostPool.Name -ExpirationTime $ExpiresUtc
        $RegistrationToken = $RegistrationInfo.Token
        #endregion

        #region Installing the CloudDevice Extension
        # AD DS-joined hosts use isCloudDevice = false.
        $settings = @{ isCloudDevice = $false }
        $protectedSettings = @{ registrationToken = $RegistrationToken }

        # Install the extension on each Azure Arc machine to register it with the host pool.
        foreach ($Machine in $Machines) {
            Write-Host "Install the CloudDevice Extension on '$($Machine.Name)' ..."
            New-AzConnectedMachineExtension -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension' -ResourceGroupName $VMResourceGroup.ResourceGroupName -MachineName $Machine.Name -Location $Location -Publisher 'Microsoft.AzureVirtualDesktop' -ExtensionType 'CloudDeviceExtension' -Setting $settings -ProtectedSetting $protectedSettings -verbose
            Get-AzConnectedMachineExtension -ResourceGroupName $VMResourceGroup.ResourceGroupName -MachineName $Machine.Name -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension'
        }
        #region Checking status of the Session Hosts
        Start-Process $("https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.DesktopVirtualization/hostpools/{3}" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $PersonalHostPool.ResourceGroupName, $PersonalHostPool.Name)
        #endregion 
        #endregion
    }
}
else {
    Write-Warning -Message "No '$ResourceGroupName' ResourceGroup found ..." 
}

#endregion

#region Removing VM Credentials
# Optional cleanup only: credential deletion is disabled in this sample.
foreach ($Machine in $Machines) {
    #Start-Process -FilePath "$env:comspec" -ArgumentList "/c", "cmdkey /delete:$Machine" -Wait
}
#endregion

#region Testing AVD with the Web Client
Start-Process "https://windows.cloud.microsoft"
#endregion

#endregion