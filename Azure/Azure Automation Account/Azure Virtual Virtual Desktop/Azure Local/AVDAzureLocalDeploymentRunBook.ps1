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

#region Function Definitions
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
    Azure Local VM objects with Name, Location, and ResourceGroupName properties,
    as returned by Get-AzStackHciClusterVM. The parameter accepts
    an array, pipeline input, and one object at a time.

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
    Additional note properties are optional. Nonterminating command errors can
    still allow the input to be passed through. PassThru is an operation flag,
    not a success or readiness check.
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
            $AvailableMembers = ($CurrentVM.PSObject.Properties | Select-Object -ExpandProperty Name)
            $RequiredMembers = "Name", "Location", "ResourceGroupName"
            $MissingMembers = $RequiredMembers | Where-Object { $_ -notin $AvailableMembers }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Missing members: $($MissingMembers -join ', ')"
            if ($MissingMembers) {
                Write-Warning -Message "Skipping '$($CurrentVM.Name)' because it is missing these required properties: $($MissingMembers -join ', ')"
                continue
            }
            #endregion

            # Provision the VM agent before requesting installation of the sign-in extension.
            $Parameters = @{
                ResourceGroupName = $CurrentVM.ResourceGroupName
                Name              = $CurrentVM.Name
                ProvisionVMAgent  = $true
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)" 
            $Result = Update-AzStackHCIVMVirtualMachine @Parameters
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)" 
            
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Registering '($CurrentVM.Name)' into EntraID ..."
            $Parameters = @{
                Name              = "aadlogin"
                ResourceGroupName = $CurrentVM.ResourceGroupName
                MachineName       = $CurrentVM.Name
                Location          = $CurrentVM.Location
                Publisher         = "Microsoft.Azure.ActiveDirectory" 
                ExtensionType     = "AADLoginForWindows" 
                Settings          = $Settings
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)" 
            $Result = New-AzConnectedMachineExtension @Parameters
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)" 
            if ($PassThru) {
                $CurrentVM
            }

            <#
            # Optional manual check of the sign-in extension's provisioning status.
            $Parameters = @{
                Name = "aadlogin"
                ResourceGroupName = $CurrentVM.ResourceGroupName
                MachineName = $CurrentVM.Name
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
    Reuses an unexpired host pool registration token or creates one valid for one day,
    then passes it to CloudDeviceExtension as a protected setting. Sets isCloudDevice
    to false for Azure Local session hosts, retrieves the extension resource, and opens
    the host pool in the Azure portal. Does not wait for session host availability.

    .PARAMETER VM
    Azure Local VM objects with Name, Location, and ResourceGroupName properties.
    The parameter accepts pipeline input and arrays, optionally
    from Register-AzVMEntraIDJoin.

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
    Objects emitted by the connected machine extension creation and retrieval commands.

    .NOTES
    The begin block creates or retrieves one host pool registration token for the
    complete pipeline invocation. Treat tokens as secrets; they are passed only
    through protected extension settings and are masked in verbose output.
    Extension output and opening the portal do not prove registration or guest
    readiness.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [PSCustomObject[]] $VM,
        [Parameter(Mandatory = $True)]
        [Microsoft.Azure.PowerShell.Cmdlets.DesktopVirtualization.Models.HostPool] $HostPool
    )

    begin {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPool: `r`n$($HostPool | Out-String)"

        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Checking for an existing Registration Token "
        $RegistrationToken = Get-AzWvdRegistrationInfo -ResourceGroupName $HostPool.ResourceGroupName -HostPoolName $HostPool.Name

        if (-not($RegistrationToken) -or ($RegistrationToken.ExpirationTime -le [system.datetime]::Now)) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating a new Registration Token "
            #region Create a host pool registration token valid for one day
            $RegistrationInfoExpirationTime = (Get-Date).ToUniversalTime().AddDays(1)
            try {
                $RegistrationToken = New-AzWvdRegistrationInfo -ResourceGroupName $HostPool.ResourceGroupName -HostPoolName $HostPool.Name -ExpirationTime $RegistrationInfoExpirationTime -ErrorAction Stop
            }
            catch {
                Write-Error -ErrorRecord $_
                throw
            }
            #endregion
        }
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CurrentVM: `r`n$($CurrentVM | Out-String)"
            #region Validate required VM note properties
            $AvailableMembers = ($CurrentVM.PSObject.Properties | Select-Object -ExpandProperty Name)
            $RequiredMembers = "Name", "Location", "ResourceGroupName"
            $MissingMembers = $RequiredMembers | Where-Object { $_ -notin $AvailableMembers }
            if ($MissingMembers) {
                Write-Warning -Message "Skipping '$($CurrentVM.Name)' because it is missing these required properties: $($MissingMembers -join ', ')"
                continue
            }
            #endregion

            #region Install the CloudDeviceExtension for Azure Local session hosts
            # Keep the registration token in protected settings rather than public settings.
            $settings = @{ isCloudDevice = $false }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$settings: `r`n$($settings | Out-String)"
            $protectedSettings = @{ registrationToken = $RegistrationToken.Token }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Protected settings configured for '$($CurrentVM.Name)' with a registration token."

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Installing the CloudDevice Extension on '$($CurrentVM.Name)' ..."
            New-AzConnectedMachineExtension -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension' -ResourceGroupName $CurrentVM.ResourceGroupName -MachineName $CurrentVM.Name -Location $CurrentVM.Location -Publisher 'Microsoft.AzureVirtualDesktop' -ExtensionType 'CloudDeviceExtension' -Setting $settings -ProtectedSetting $protectedSettings -verbose
            Get-AzConnectedMachineExtension -ResourceGroupName $CurrentVM.ResourceGroupName -MachineName $CurrentVM.Name -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension'
            #endregion
        }
    }
    end {
        #region Open the host pool for manual session host status inspection
        $subscriptionId = (Get-AzContext).Subscription.Id
        Start-Process $("https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.DesktopVirtualization/hostpools/{3}" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $HostPool.ResourceGroupName, $HostPool.Name)
        #endregion 
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
    }
}

#endregion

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
    Write-Verbose -Message "$Index/$VMNumberToBeCreated"
    
    #region Template Management
    $TimeStamp = "{0:yyMMddHHmmss}" -f ([System.DateTime]::UtcNow) 
    Write-Verbose -Message "`$TimeStamp: $TimeStamp"
    $VMName = "vm{0}" -f $TimeStamp
    $VMNames += $VMName
    Write-Verbose -Message "`$VMName: $VMName"

    $TemplateParameterObject = @{ 
        name             = $VMName
        location         = $Location
        customLocationId = $customLocationId
        adminUsername    = $adminUsername
        adminPassword    = $adminPassword
        securityType     = $SecurityType
    }
    Write-Verbose -Message "`$TemplateParameterObject:`r`n$($TemplateParameterObject | Out-String)"

    $SourceTemplateFilePath = "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/master/Azure/Azure%20Virtual%20Desktop/Azure%20Local/EntraID%20Joined/template.json"
    Write-Verbose -Message "`$SourceTemplateFilePath: $SourceTemplateFilePath"
    $TemplateFilePath = Join-Path -Path $env:TEMP -ChildPath $((Split-Path -Path $SourceTemplateFilePath -Leaf) -replace ".json$", "_$TimeStamp.json")
    Write-Verbose -Message "`$TemplateFilePath: $TemplateFilePath"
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
    Write-Verbose -Message "Starting Resource Group Deployment from '$templateFilePath' ..."
    New-AzResourceGroupDeployment -ResourceGroupName $ResourceGroup.ResourceGroupName -TemplateFile $templateFilePath -TemplateParameterObject $TemplateParameterObject -AsJob #-Tag $Tags
    #$null = Remove-Item -Path $TemplateFilePath -Force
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