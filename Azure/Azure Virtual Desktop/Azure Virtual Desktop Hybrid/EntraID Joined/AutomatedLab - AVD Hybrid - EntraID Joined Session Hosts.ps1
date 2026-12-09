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
    Builds two Microsoft Entra-joined AVD hybrid session hosts in a Hyper-V lab.
.DESCRIPTION
    Creates two Windows 11 Enterprise VMs with AutomatedLab, installs the Telnet client,
    applies Windows optimizations, and saves a FullInstall checkpoint before onboarding.
    Writes an RDCMan connection file and removes existing Microsoft Entra device objects
    whose display names match the guest names.

    Finds an existing personal host pool and its VM resource group by naming convention.
    Copies an Azure Arc onboarding and Microsoft Entra join script into each guest, opens
    RDCMan, and waits for the operator to run the guest script manually. After matching
    device and Azure Arc resource names appear, creates a one-day host pool registration
    token and installs the CloudDevice extension on each Azure Arc machine.
.EXAMPLE
    & '.\AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1'

    Runs the interactive deployment from an elevated PowerShell session after reviewing
    the lab configuration, Azure context, and Microsoft Graph context.
.EXAMPLE
    Get-Help '.\AutomatedLab - AVD Hybrid - EntraID Joined Session Hosts.ps1' -Full

    Displays the workflow, prerequisites, and destructive-operation warnings.
.INPUTS
    None. This script does not accept pipeline input or script parameters.
.OUTPUTS
    Deployment progress and objects returned by the invoked commands. Also writes a
    timestamped transcript beside this script, AVDHybrid.rdg in the Documents folder,
    and AzureArcOnboardingEntraIDJoin.ps1 at the system drive root of each guest.
.NOTES
    Interactive, non-production sample. Requires administrator rights, a Hyper-V host
    (with nested virtualization enabled when applicable), AutomatedLab installation
    media for Windows 11 Enterprise, and the modules declared by #requires. RDCMan,
    Out-GridView, Internet access, and Azure resource management commands must be available.

    Review the lab name, guest names, credentials, Wi-Fi adapter, IP ranges, and resource
    group search pattern. The personal host pool and associated VM resource group must
    already exist. Use the intended Azure subscription and Microsoft Graph tenant;
    existing authenticated contexts are reused without checking that their tenants match.

    Microsoft Graph sign-in requests Device.ReadWrite.All. Device cleanup requires
    appropriate consent and directory permissions. Azure permissions must allow Arc
    onboarding, extension management, and host pool registration token creation.

    WARNING: Removes an existing AutomatedLab lab named AVDHybrid without confirmation.
    Deletes every Entra device object matching either guest display name, not only
    objects created by this lab. Guest onboarding also removes an existing same-named
    Azure Arc machine resource in the selected VM resource group.

    Run the generated script manually in an elevated PowerShell session in each guest.
    The parent waits without a timeout for matching Entra display names and Azure Arc
    resource names; it does not validate device join state, agent health, or AVD readiness.

    The AD Joined variant uses the same default lab name, guest names, and RDCMan file
    name. Do not treat the two configurations as independent deployments without changing
    those values. This sample stores a hard-coded password in Credential Manager and a
    local-machine DPAPI-protected password in RDCMan. Credential deletion is disabled.
    Protect generated files and the transcript; the transcript ends before cloud onboarding.
.LINK
    https://automatedlab.org/
.LINK
    https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid
#>
#requires -Version 5 -Modules AutomatedLab, @{ ModuleName='Az.DesktopVirtualization'; RequiredVersion="5.4.6" }, Az.ConnectedMachine, @{ ModuleName='Microsoft.Graph.Beta.Identity.DirectoryManagement'; MaximumVersion="2.25.0" } -RunAsAdministrator 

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

$NetworkID = '10.0.0.0/16' 
$AVDHybrid01IPv4Address = '10.0.0.101'
$AVDHybrid02IPv4Address = '10.0.0.102'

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
$Machines = Get-LabVM

Install-LabWindowsFeature -FeatureName Telnet-Client -ComputerName $Machines -IncludeManagementTools -AsJob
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

# Capture the optimized guests before Azure Arc onboarding and Entra join.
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

#region Azure & AVD Hybrid
#Install-Module -Name 'Az.DesktopVirtualization', 'Az.ConnectedMachine' -Scope AllUsers -AllowClobber -Force -Verbose 
#Install-Module -Name 'Microsoft.Graph.Beta.Identity.DirectoryManagement' -MaximumVersion 2.25.0 -Scope AllUsers -AllowClobber -Force -Verbose 

#region Microsoft Graph
#region Microsoft Graph Connection
try {
    $null = Get-MgBetaDevice -All -ErrorAction Stop
}
catch {
    Connect-MgGraph -Scopes "Device.ReadWrite.All" -NoWelcome -UseDeviceCode
}
#endregion

#region Delete existing Entra device objects with matching guest display names
# Display names are not unique; all matches are deleted in the current Graph tenant.
foreach ($Machine in $Machines) {
    $Devices = Get-MgBetaDevice -Filter "displayName eq '$($Machine.Name)'" -ErrorAction Ignore
    foreach ($Device in $Devices) {
        Remove-MgBetaDevice -DeviceId $Device.Id -ErrorAction Ignore
    }
}
#endregion
#Disconnect-MgGraph
#Get-Module Microsoft.Graph.* | Remove-Module -Force
#endregion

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
$ResourceGroupName = "rg-*hp-pd-ei-hybrid-demo-*"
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
        # Expand Azure resource values now; escape variables evaluated inside the guest.
        $ScriptBlockContent = @"
<#
.SYNOPSIS
    Onboards this guest to Azure Arc and installs the Microsoft Entra login extension.
.DESCRIPTION
    Run manually in an elevated PowerShell session inside each lab guest. Installs missing
    Az modules and signs in with device authentication if no access token is available.
    The destination subscription and VM resource group are embedded by the parent script.

    Removes an existing Azure Arc resource with this computer's name in the destination
    resource group, connects the guest to Azure Arc, and installs AADLoginForWindows as
    the aadlogin extension. Displays extension details and dsregcmd /status for inspection.
.EXAMPLE
    .\AzureArcOnboardingEntraIDJoin.ps1

    Onboards this guest and installs the login extension using the embedded Azure destination.
.INPUTS
    None. This generated script has no parameters.
.OUTPUTS
    Module installation, Azure authentication, Azure Arc and extension command output,
    and device registration status from dsregcmd.
.NOTES
    Requires administrator rights, Internet access, and Azure permissions for onboarding
    and extension management. Verify the embedded subscription and resource group before
    running. Existing Azure authentication is reused rather than explicitly switched.
    A same-named Azure Arc resource can be deleted. Fixed 30-second waits do not guarantee
    provisioning completion; review extension status and device registration output.
#>
Clear-Host
#Set-WinUserLanguageList -LanguageList fr-fr -Force
`$null = Get-PackageProvider -Name Nuget -ForceBootstrap -Force
#Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
`$RequiredModules = 'Az.Accounts', 'Az.Resources', 'Az.ConnectedMachine'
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
Connect-AzConnectedMachine @Parameters -Location `$Location -ErrorAction Ignore

# Wait briefly before displaying the Azure Arc machine resource.
Start-Sleep -Seconds 30
Get-AzConnectedMachine @Parameters
#endregion

#region EntraID Join
`$settings = @{
    # Keep mdmId present even when no MDM identifier is configured.
    mdmId = ""   
}
# Install the Entra login extension on the Azure Arc machine.
`$Parameters = @{
    Name = "aadlogin"
    ResourceGroupName = `$VMResourceGroupName
    MachineName = `$env:COMPUTERNAME
    Location = `$Location
    Publisher = "Microsoft.Azure.ActiveDirectory" 
    ExtensionType = "AADLoginForWindows" 
    Settings = `$settings
}
New-AzConnectedMachineExtension @Parameters

# Inspect extension provisioning after a fixed delay; this is not a completion poll.
Start-Sleep -Seconds 30
`$Parameters = @{
    Name = "aadlogin"
    ResourceGroupName = `$VMResourceGroupName
    MachineName = `$env:COMPUTERNAME
}
Get-AzConnectedMachineExtension @Parameters

dsregcmd /status
#endregion

Write-Host -Object "``r``nDone ..." -ForegroundColor Green
"@

        $FilePath = Join-Path -Path $env:SystemDrive -ChildPath "AzureArcOnboardingEntraIDJoin.ps1"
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

        #region Wait for matching Entra device and Azure Arc resource names
        <#
		#Write-Host -Object "Run the '$FilePath' PowerShell script from $($Machines -join ', ') ..."
        Do {
            $Continue = Read-Host -Prompt "Connect via RDP to $($Machines.Name -join ', ') and run the '$FilePath' script before continuing ...`r`nPress Y to continue"
        } While ($Continue -ne 'Y')
        #>

        Write-Host -Object "Waiting the EntraID join and the Azure Arc Onboarding complete ..."
        Do {
            $Seconds = 30
            Start-Sleep -Seconds $Seconds
            #region EntraID Join
            $Filter = ($Machines.Name | ForEach-Object -Process { "displayName eq '$_'" }) -join " or "
            $EntraIDDevices = Get-MgBetaDevice -Filter $Filter -All
            # Matching display names do not by themselves prove the guests are Entra joined.
            if ($EntraIDDevices) {
                $CompareEntraIDJoin = Compare-Object -ReferenceObject $Machines.Name -DifferenceObject $EntraIDDevices.DisplayName
            }
            else {
                $CompareEntraIDJoin = $null
            }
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
        } While (($null -eq $ConnectedMachines) -or ($null -eq $EntraIDDevices) -or ($null -ne $CompareEntraIDJoin) -or ($null -ne $CompareAzureArcOnBoarding))
        #endregion

        #region Azure Portal Checking
        #region Checking the registration of Devices in EntraID
        Start-Process "https://portal.azure.com/#view/Microsoft_AAD_Devices/DevicesList.ReactView/mezzoEnabled~/true"
        #endregion 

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
        # Preserve the sample's hybrid-host setting; the Entra login extension is separate.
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