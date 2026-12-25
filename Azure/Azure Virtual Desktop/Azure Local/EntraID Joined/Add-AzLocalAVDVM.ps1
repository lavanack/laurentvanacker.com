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
Creates Azure Local virtual machines and registers them as Azure Virtual Desktop session hosts.

.DESCRIPTION
Runs an interactive provisioning workflow that selects an Azure Local resource group,
logical network, host pool, and image, then deploys VMs from the adjacent template.json.
It creates or reuses a Key Vault for local administrator credentials, enables the VM
agent and Microsoft Entra sign-in extension, and installs the AVD CloudDeviceExtension.

The script uses fixed resource-name patterns and the logical network name
localbox-vm-lnet-vlan200. If multiple candidate resource groups or host pools are found,
it uses Out-GridView to prompt for a selection. If multiple suitable images are found,
one is selected at random.

This script has side effects: it changes the process location and Az configuration,
may create Azure resources and assign a Key Vault role, copies a generated password to
the clipboard, and opens Azure portal pages. When no matching Key Vault exists, an
existing resource group with the generated name is removed before that group is created.
Review the selected subscription and resources before running this sample.

.EXAMPLE
PS> .\Add-AzLocalAVDVM.ps1 -Verbose

Runs the interactive provisioning workflow with verbose output.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
System.Object
Objects emitted by Azure deployment and extension commands. The script does not define
a stable output contract.

.NOTES
Requires PowerShell 5.0 or later, the Az modules listed in #requires, an authenticated
Az context with permissions to manage the target Azure resources, outbound internet
access, and template.json in the same directory as this script. Password screening
uses the Have I Been Pwned Pwned Passwords range API. The Azure Naming Tool location
and resource type data are also retrieved from GitHub.
#>

#requires -Version 5 -Modules Az.Accounts, Az.Compute, Az.ConnectedMachine, Az.DesktopVirtualization, Az.KeyVault, Az.Resources, Az.StackHCI, Az.StackHCIVM

[CmdletBinding(PositionalBinding = $false)]
param
(
    [uint16] $LimitVMNb = 5,
    [uint16] $FreeVMNb = 3,
    [ValidateSet("Standard", "TrustedLaunch")]
    [string] $SecurityType = "Standard",
    [uint16] $VMMemoryInMB = $(8GB / 1MB),
    [uint16] $VMProcessor = 4
)

#region Function Definitions
function New-RandomPassword {
    <#
    .SYNOPSIS
    Generates an Azure-compatible administrator password.

    .DESCRIPTION
    Generates a password locally or requests one from DinoPass when Online is specified.
    Each candidate must include upper- and lowercase letters, a digit, and a symbol; must
    not match the built-in list of prohibited passwords; and must not appear in the Have
    I Been Pwned Pwned Passwords database. The range API receives only the first five
    characters of the candidate's SHA-1 hash; the complete hash and password are checked
    locally.

    The minimum length is inclusive and the maximum length is exclusive. Candidate
    generation continues until an acceptable password is returned. Use AsSecureString to
    return a SecureString. ClipBoard copies the generated plain-text password to the
    clipboard even when AsSecureString is also specified.

    .PARAMETER minLength
    Minimum password length, inclusive. Valid values are 12 through 122. Defaults to 12.

    .PARAMETER maxLength
    Exclusive upper bound for password length; must be greater than minLength and between
    13 and 123. Defaults to 15, so the default generated length is 12 through 14.

    .PARAMETER AsSecureString
    Returns the generated password as a SecureString instead of a plain-text string.

    .PARAMETER ClipBoard
    Copies the generated plain-text password to the clipboard.

    .PARAMETER nonAlphaChars
    Number of non-alphanumeric characters requested by the local password generator.
    Defaults to 3. This parameter is not used with Online.

    .PARAMETER Online
    Requests a candidate password from the DinoPass service. Requires outbound internet
    access; password screening also requires access to the Have I Been Pwned API.

    .EXAMPLE
    PS> New-RandomPassword

    Generates a plain-text password with a length from 12 through 14 characters.

    .EXAMPLE
    PS> New-RandomPassword -AsSecureString -ClipBoard

    Returns a SecureString and copies the generated password to the clipboard.

    .INPUTS
    None. This function does not accept pipeline input.

    .OUTPUTS
    System.String or System.Security.SecureString
    Returns a plain-text password unless AsSecureString is specified.

    .NOTES
    The password is always screened against the Have I Been Pwned Pwned Passwords API.
    The Online switch additionally sends a password-generation request to DinoPass.

    .LINK
    https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange
    #>
    [CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'GeneratePassword')]
    param
    (
        [ValidateRange(12, 122)]
        [int] $minLength = 12,
        [ValidateRange(13, 123)]
        [ValidateScript({ $_ -gt $minLength })]
        [int] $maxLength = 15,
        [switch] $AsSecureString,
        [switch] $ClipBoard,
        [Parameter(ParameterSetName = 'GeneratePassword')]
        [int] $nonAlphaChars = 3,
        [Parameter(ParameterSetName = 'DinoPass')]
        [switch] $Online
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
    # Check candidate passwords using the Pwned Passwords range API without sending the password or full hash.
    function Test-PwnedPassword {
        [CmdletBinding(PositionalBinding = $false)]
        param(
            [Parameter(Mandatory = $true)]
            [string]$Password
        )

        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
        # Calculate the SHA-1 hash required by the Pwned Passwords range API.
        $sha1 = [System.BitConverter]::ToString([System.Security.Cryptography.SHA1]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Password))).Replace('-', '').ToUpper()

        # Only the five-character prefix is sent; compare candidate suffixes locally.
        $prefix = $sha1.Substring(0, 5)
        $suffix = $sha1.Substring(5)

        try {
            $response = Invoke-RestMethod -Uri "https://api.pwnedpasswords.com/range/$prefix" -Method Get -Headers @{ "User-Agent" = "PowerShell" }

            foreach ($line in $response -split "`n") {
                $parts = $line.Trim() -split ':'

                if ($parts[0] -eq $suffix) {
                    return [PSCustomObject]@{
                        PasswordCompromised = $true
                        Occurrences         = [int64]$parts[1]
                    }
                }
            }

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            return [PSCustomObject]@{
                PasswordCompromised = $false
                Occurrences         = 0
            }
        }
        catch {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw "Error when calling the API : $_"
        }
    }

    # Azure password requirements:
    # https://learn.microsoft.com/azure/virtual-machines/windows/faq#what-are-the-password-requirements-when-creating-a-vm-
    # Azure rejects these commonly used passwords even when they satisfy complexity rules.
    $ProhibitedPasswords = @('abc@123', 'iloveyou!', 'P@$$w0rd', 'P@ssw0rd', 'P@ssword123', 'Pa$$word', 'pass@word1', 'Password!', 'Password1', 'Password22')
    $length = Get-Random -Minimum $minLength -Maximum $maxLength
    # Candidate retries have no limit; case-insensitive letter checks do not enforce mixed case.
    Do {
        if ($Online) {
            $URI = "https://www.dinopass.com/password/custom?length={0}&useSymbols=true&useNumbers=true&useCapitals=true" -f $length
            $RandomPassword = Invoke-RestMethod -Uri $URI
        }
        else {
            Add-Type -AssemblyName 'System.Web'
            $RandomPassword = [System.Web.Security.Membership]::GeneratePassword($length, $nonAlphaChars)
        }
    } Until (($RandomPassword -notin $ProhibitedPasswords) -and (($RandomPassword -match '[A-Z]') -and ($RandomPassword -match '[a-z]') -and ($RandomPassword -match '\d') -and ($RandomPassword -match '\W') -and (-not((Test-PwnedPassword -Password $RandomPassword).PasswordCompromised))))

    if ($ClipBoard) {
        $RandomPassword | Set-Clipboard
    }
    if ($AsSecureString) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        ConvertTo-SecureString -String $RandomPassword -AsPlainText -Force
    }
    else {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        $RandomPassword
    }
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

function Add-AzLocalAVDVM {
    <#
    .SYNOPSIS
    Deploys Azure Local VMs to meet an Azure Virtual Desktop host pool target.

    .DESCRIPTION
    Compares the host pool's current session hosts with the requested unassigned-host
    target and total-host limit, then deploys the smaller required number of VMs from
    the adjacent ARM template.json. After deployment, it enables the VM agent,
    installs the Microsoft Entra sign-in extension, and installs the AVD
    CloudDeviceExtension for each VM that can be retrieved.

    The function starts deployments as jobs, waits for them, and opens the Azure
    portal deployment page. It does not wait for guest provisioning or verify that
    the new VMs become available session hosts. A negative or zero calculated count
    results in no VM deployments.

    .PARAMETER LimitVMNb
    Maximum total number of session hosts allowed in the host pool. Defaults to 10.

    .PARAMETER FreeVMNb
    Target number of unassigned session hosts to maintain. Defaults to 3.

    .PARAMETER HostPoolId
    Resource ID of the Azure Virtual Desktop host pool.

    .PARAMETER CustomLocationId
    Resource ID of the Azure Local custom location.

    .PARAMETER LogicalNetworkId
    Resource ID of the Azure Local logical network used by the VM template.

    .PARAMETER ImageId
    Resource ID of the Azure Local VM image used by the VM template.

    .PARAMETER KeyVaultId
    Resource ID of the Key Vault containing the adminUsername and adminPassword secrets.

    .PARAMETER ResourceGroupId
    Resource ID of the target resource group for the VM deployments.

    .PARAMETER gatewayResourceId
    Optional resource ID of the gateway resource passed to the VM template.

    .PARAMETER SecurityType
    VM security type. Valid values are Standard and TrustedLaunch. Defaults to Standard.

    .PARAMETER VMMemoryInMB
    VM memory size in megabytes. Defaults to 8192.

    .PARAMETER VMProcessor
    Number of virtual processors assigned to each VM. Defaults to 4.

    .EXAMPLE
    PS> Add-AzLocalAVDVM -LimitVMNb 5 -FreeVMNb 3 -HostPoolId $hostPool.Id `
    >> -CustomLocationId $customLocation.Id -LogicalNetworkId $logicalNetwork.Id `
    >> -ImageId $image.Id -KeyVaultId $keyVault.ResourceId `
    >> -ResourceGroupId $resourceGroup.ResourceId

    Deploys enough VMs to reach the unassigned-host target without exceeding the
    total-host limit, then requests AVD extension installation.

    .INPUTS
    None. This function does not accept pipeline input.

    .OUTPUTS
    System.Object
    Objects emitted by extension creation and retrieval commands for successfully
    deployed VMs. The function does not define a stable output contract.

    .NOTES
    Requires template.json beside this script and the Az modules specified by the
    script-level #requires statement. The Key Vault must contain adminUsername and
    adminPassword secrets. The supplied IDs and host pool must be in the active Az
    context's subscription or otherwise accessible to that context.
    #>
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

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$LimitVMNb: $LimitVMNb"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$FreeVMNb: $FreeVMNb"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPoolId: $HostPoolId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CustomLocationId: $CustomLocationId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$LogicalNetworkId: $LogicalNetworkId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ImageId: $ImageId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KeyVaultId: $KeyVaultId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupId: $ResourceGroupId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SecurityType: $SecurityType"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMMemoryInMB: $VMMemoryInMB"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMProcessor: $VMProcessor"

    #region Variables
    $AzResourceKeyVault = Get-AzResource -ResourceId $KeyVaultId
    $KeyVault = Get-AzKeyVault -VaultName $AzResourceKeyVault.Name
    $adminUsername = "adminUsername"
    $adminPassword = "adminPassword"
    $adminUsername = $KeyVault | Get-AzKeyVaultSecret -Name $adminUsername -AsPlainText
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$adminUsername: $adminUsername"
    $adminPassword = ($KeyVault | Get-AzKeyVaultSecret -Name $adminPassword).SecretValue
    #Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$adminPassword: $adminPassword"
    $ResourceGroup = Get-AzResourceGroup -Id $ResourceGroupId
    $SubscriptionId = (Get-AzContext).Subscription.Id
    $Location = (Get-AzResource -ResourceId $CustomLocationId).Location
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Location: $Location"
    $Gateway = (Get-AzStackHCIVMLogicalNetwork -ResourceId $LogicalNetworkId).Subnet.Route.NextHopIPAddress
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Gateway:`r`n$($Gateway | Out-String)"
    #endregion

    #region VM/sessionHost Management
    <#
    # Azure Local VMs are discovered through their Arc-enabled machine resources.
    $response = Invoke-AzRestMethod -Method GET -Path "/subscriptions/$subscriptionId/resourceGroups/$($ResourceGroup.ResourceGroupName)/providers/Microsoft.HybridCompute/machines?api-version=2026-07-15"
    $ExistingVMInResourceGroup = ($response.Content | ConvertFrom-Json).value
    $ExistingVMInResourceGroup = $ExistingVMInResourceGroup | Where-Object -FilterScript { $_.Kind -eq "HCI" }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ExistingVMInResourceGroup:`r`n$($ExistingVMInResourceGroup | Out-String)"
    #>
    $Hostpool = $HostPoolId | Get-AzWvdHostPool
    $ExistingSessionHost = Get-AzWvdSessionHost -ResourceGroupName $HostPool.ResourceGroupName -HostPoolName $HostPool.Name

    $UnassignedSessionHost = $ExistingSessionHost | Where-Object -FilterScript { [string]::IsNullOrEmpty($_.AssignedUser) }

    $VMNumberToBeCreated = [math]::Min(($FreeVMNb - $UnassignedSessionHost.Count), ($LimitVMNb - $ExistingSessionHost.Count))
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMNumberToBeCreated: $VMNumberToBeCreated"
    #endregion

    #region VM Creation
    $VMNames = @()
    $Jobs = for ($Index = 1; $Index -le $VMNumberToBeCreated; $Index++) {
        Start-Sleep -Seconds 1
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] $Index/$VMNumberToBeCreated"

        #region Template Management
        $TimeStamp = "{0:yyMMddHHmmss}" -f ([System.DateTime]::UtcNow) 
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TimeStamp: $TimeStamp"
        $VMName = "vm{0}" -f $TimeStamp
        $VMNames += $VMName
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMName: $VMName"

        $TemplateParameterObject = @{ 
            name             = $VMName
            location         = $Location
            customLocationId = $customLocationId
            adminUsername    = $adminUsername
            adminPassword    = $adminPassword
            securityType     = $SecurityType
        }
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TemplateParameterObject:`r`n$($TemplateParameterObject | Out-String)"

        $SourceTemplateFilePath = Join-Path -Path $PSScriptRoot -ChildPath "template.json"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SourceTemplateFilePath: $SourceTemplateFilePath"
        $TemplateFilePath = $SourceTemplateFilePath -replace ".json$", "_$TimeStamp.json"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TemplateFilePath: $TemplateFilePath"
        Copy-Item -Path $SourceTemplateFilePath -Destination $TemplateFilePath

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
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Starting Resource Group Deployment from '$templateFilePath' ..."
        New-AzResourceGroupDeployment -ResourceGroupName $ResourceGroup.ResourceGroupName -TemplateFile $templateFilePath -TemplateParameterObject $TemplateParameterObject -AsJob #-Tag $Tags
        #$null = Remove-Item -Path $TemplateFilePath -Force
        #endregion
    }
    if ($Jobs) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Jobs:`r`n$($Jobs | Out-String)"

        #region Open deployment status in the Azure portal
        $ResourceGroupDeploymentURI = "https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/deployments" -f $((Get-AzTenant).Domains[-1]), $SubscriptionId, $ResourceGroup.ResourceGroupName
        Start-Process $ResourceGroupDeploymentURI 
        #$ResourceGroupDeploymentURI | Set-ClipBoard
        #endregion

        $Result = $Jobs | Receive-Job -Wait -AutoRemoveJob
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"

        #region Adding VMs To HostPool
        foreach ($VMName in $VMNames) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VMName: $VMName"
            $StackHCIVM = Get-AzStackHCIVMVirtualMachine -ResourceGroupName $ResourceGroup.ResourceGroupName -Name $VMName
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$StackHCIVM:`r`n$($StackHCIVM | Out-String)"
            if ($StackHCIVM) {
                $StackHciClusterVM = $StackHCIVM | Select-Object -Property @{Name = "Name"; Expression = { $_.OSProfileComputerName } }, @{Name = "Location"; Expression = { $ResourceGroup.Location } }, ResourceGroupName
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$StackHciClusterVM:`r`n$($StackHciClusterVM | Out-String)"
                $StackHciClusterVM | Register-AzVMEntraIDJoin -PassThru -Verbose | Add-AzVMAVDHybridExtension -HostPool $HostPool
            }
        }
        #endregion
    }
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}
#endregion

#region Main
Clear-Host
$null = Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve paths relative to this script rather than the caller's working directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir 
$VerbosePreference = "continue"

#region Build a hashtable of Azure location short names from the Azure Naming Tool GitHub repository
$AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
$ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
$AzLocationShortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
#endregion

#region Build a hashtable of Azure resource short names from the Azure Naming Tool GitHub repository
$Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
$ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -in @('', 'Windows') } | Select-Object -Property resource, shortName, lengthMax | Group-Object -Property resource -AsHashTable -AsString
#endregion

#region Select an existing LocalBox lab
$AzLocalResourceGroup = Get-AzResourceGroup -ResourceGroupName "rg-az-local-*"
if ($AzLocalResourceGroup.Count -gt 1) {
    $Result = $AzLocalResourceGroup | Out-GridView -OutputMode Single | Select-Object -Property ResourceGroupName, Location, @{Name = "Succeeded"; Expression = { $true } }
}
else {
    $Result = $AzLocalResourceGroup | Select-Object -Property ResourceGroupName, Location, @{Name = "Succeeded"; Expression = { $true } }
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"
#$ResourceGroupName = $Result.ResourceGroupName
$LogicalNetworkName = "localbox-vm-lnet-vlan200"
$LogicalNetwork = Get-AzStackHCIVMLogicalNetwork -ResourceGroupName $Result.ResourceGroupName -Name $LogicalNetworkName -ErrorAction Ignore
#endregion

#region Resource Naming
$ResourceGroupPrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
$KeyVaultPrefix = $ResourceTypeShortNameHT["KeyVault/vaults"].ShortName
$Location = (Get-AzResource -ResourceId $LogicalNetwork.ExtendedLocationName).Location
$KeyVaultNamePattern = "{0}azlocalvm" -f $KeyVaultPrefix
#endregion

$KeyVault = Get-AzKeyVault -VaultName "$KeyVaultNamePattern*" | Sort-Object -Property VaultName | Select-Object -First 1
if ($KeyVault) {
    $ResourceGroupName = $KeyVault.ResourceGroupName
    $KeyVaultName = $KeyVault.VaultName
    $ResourceGroup = Get-AzResourceGroup -Name $ResourceGroupName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] We are going to reuse the '$KeyVaultName' KeyVault ..."
}
else {
    #region Resource Naming
    $Index = 0
    Do {
        $Index++
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Index: $Index"
        $KeyVaultName = "{0}{1}{2:D3}" -f $KeyVaultNamePattern, $AzLocationShortNameHT[$Location].ShortName, $Index
        $KeyVaultName = $KeyVaultName.ToLower()
        if ($Index -gt 999) {
            Write-Error "No name available for HostPool Credential Keyvault" -ErrorAction Stop
        }
    } while (-not(Test-AzKeyVaultNameAvailability -Name $KeyVaultName).NameAvailable)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KeyVaultName: $KeyVaultName"
    #endregion

    #region Resource Group Management
    $ResourceGroupName = "{0}-azlocal-vm-{1}-{2:D3}" -f $ResourceGroupPrefix, $AzLocationShortNameHT[$Location].ShortName, $Index
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
    $ResourceGroup = Get-AzResourceGroup -Name $ResourceGroupName -Location $Location -ErrorAction Ignore 
    if ($null -ne $ResourceGroup) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Removing '$($ResourceGroup.ResourceId)' ResourceGroup ..."
        $ResourceGroup | Remove-AzResourceGroup
    }
    $ResourceGroup = New-AzResourceGroup -Name $ResourceGroupName -Location $Location -Force
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroup:`r`n$($ResourceGroup | Out-String)"
    #endregion

    #region Create an Azure Key Vault
    #$KeyVault = New-AzKeyVault -VaultName $KeyVaultName -ResourceGroup $ResourceGroupName -Location $location -EnabledForDeployment -EnabledForTemplateDeployment -SoftDeleteRetentionInDays 7 -DisableRbacAuthorization #-EnablePurgeProtection
    #As the owner of the key vault, you automatically have access to create secrets. If you need to let another user create secrets, use:
    #$AccessPolicy = Set-AzKeyVaultAccessPolicy -VaultName $KeyVaultName -UserPrincipalName $UserPrincipalName -PermissionsToSecrets Get,Delete,List,Set -PassThru
    $KeyVault = New-AzKeyVault -VaultName $KeyVaultName -ResourceGroup $ResourceGroupName -Location $location -EnabledForDeployment -EnabledForTemplateDeployment #-SoftDeleteRetentionInDays 7 #-EnablePurgeProtection
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KeyVault:`r`n$($KeyVault | Out-String)"
    #endregion
}

#region 'Key Vault Administrator' RBAC Assignment
$RoleDefinition = Get-AzRoleDefinition -Name "Key Vault Administrator"
$Parameters = @{
    SignInName         = (Get-AzContext).Account.Id
    RoleDefinitionName = $RoleDefinition.Name
    Scope              = $KeyVault.ResourceId
}
while (-not(Get-AzRoleAssignment @Parameters)) {
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.SignInName)' Identity on the '$($Parameters.Scope)' scope"
    $RoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
    Start-Sleep -Seconds 30
}
#endregion 

#region Setting up the Key Vault for Credentials
#region Defining credential(s)
$adminUsername = "adminUsername"
if (-not($KeyVault | Get-AzKeyVaultSecret -Name $adminUsername)) {
    Write-Host -Object "Creating a secret in '$KeyVaultName' called '$adminUsername' ..."
    $secret = Set-AzKeyVaultSecret -VaultName $KeyVaultName -Name $adminUsername -SecretValue $(ConvertTo-SecureString -String $env:USERNAME -AsPlainText -Force)  -Verbose
}
else {
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Secret '$adminUsername' already exists in '$KeyVaultName' KeyVault ..."
}

$adminPassword = "adminPassword"
if (-not($KeyVault | Get-AzKeyVaultSecret -Name $adminPassword)) {
    Write-Host -Object "Creating a secret in '$KeyVaultName' called '$adminPassword' ..."
    $secret = Set-AzKeyVaultSecret -VaultName $KeyVaultName -Name $adminPassword -SecretValue $(New-RandomPassword -ClipBoard -AsSecureString -Verbose) -Verbose
}
else {
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Secret '$adminPassword' already exists in '$KeyVaultName' KeyVault ..."
}
#endregion
#endregion

#region HostPool Management
$HostPool = Get-AzWvdHostPool | Where-Object -FilterScript { $_.Name -like "avdhp-*-ei-azlocal-demo-*" }
if ($HostPool.Count -gt 1) {
    $HostPool = $HostPool | Out-GridView -OutputMode Single
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPool:`r`n$($HostPool | Out-String)"
#endregion

#region VMs/AVD Session Hosts
$SuccessfulImages = Get-AzStackHCIVMImage -ResourceGroupName $Result.ResourceGroupName | Where-Object -FilterScript { $_.ProvisioningState -eq "Succeeded" }
#$ImageId = $SuccessfulImages.Id | Out-GridView -OutputMode Single
$ImageId = $SuccessfulImages.Id | Get-Random
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ImageId: $ImageId"

$Parameters = @{
    LimitVMNb        = $LimitVMNb
    FreeVMNb         = $FreeVMNb
    HostPoolId       = $HostPool.Id 
    CustomLocationId = $LogicalNetwork.ExtendedLocationName 
    LogicalNetworkId = $LogicalNetwork.Id 
    ImageId          = $ImageId 
    KeyVaultId       = $KeyVault.ResourceId 
    ResourceGroupId  = $ResourceGroup.ResourceId 
    SecurityType     = $SecurityType
    VmMemoryInMB     = $VMMemoryInMB
    VmProcessor      = $VMProcessor
    Verbose          = $true
}

Add-AzLocalAVDVM @Parameters
#endregion

#endregion