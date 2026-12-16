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
Demonstrates certificate-authenticated Azure point-to-site VPN deployment.

.DESCRIPTION
Defines helpers to create a sample virtual network, add an IKEv2/OpenVPN gateway,
and optionally provision Azure DNS Private Resolver. Creates root and client
certificates, exports them locally, and downloads and runs the generated Windows
VPN profile setup script.

The main block targets an existing virtual network using hard-coded resource
names. Review those names, address ranges, and enabled switches before running.
Running or dot-sourcing this file executes the main block; it does not merely
load the functions.

.EXAMPLE
.\New-AzP2SVPN.ps1

Runs the main deployment after you have reviewed and updated its target network.
The supplied main block requests a DNS resolver and a local VPN connection.

.INPUTS
None. The script does not define parameters or accept pipeline input.

.OUTPUTS
System.Object
Emits results from Azure deployment and certificate export commands. There is no
single consolidated deployment result.

.NOTES
This is a Windows demonstration, not a production deployment tool. It requires
Az.Accounts, Az.Network, and Az.Resources; the optional resolver also requires
Az.DnsResolver. Local operations use the PKI, BitsTransfer, and VpnClient commands,
the current user's certificate store and clipboard, and rasdial.exe.

Requires Azure permissions to create and modify networking resources and local
permissions to install the downloaded VPN profile. Internet access is needed for
Azure APIs, Azure Naming Tool metadata on GitHub, DinoPass, Pwned Passwords, and
the VPN profile download.

Changes the working directory to the script directory. Certificate exports and
VPN profiles are saved in a timestamped subdirectory. Both PFX files contain
private keys; their shared password is copied to the clipboard. Protect these
files and clear the clipboard after securely retaining the password.

Resources, local certificates, and VPN profiles remain after execution. Cleanup
commands at the end of the file are commented examples and must be reviewed
before use. Azure resources can incur charges.

.LINK
https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-howto-point-to-site-rm-ps
#>
#requires -Version 5 -Modules Az.Accounts, Az.DnsResolver, Az.Network, Az.Resources

#region function definitions
<#
.SYNOPSIS
Generates and checks a random password.

.DESCRIPTION
Creates a random password locally or retrieves one from DinoPass. Retries until
the candidate passes the configured character-pattern and prohibited-password
checks and is not found by the Have I Been Pwned range API. The result can be
returned as plain text or as a SecureString and optionally copied to the clipboard.
This script uses the password to protect exported certificate private keys.

.PARAMETER minLength
Specifies the inclusive minimum length used when selecting a random password length.
Defaults to 12 characters.

.PARAMETER maxLength
Specifies the exclusive maximum length used when selecting a random password length.
Must exceed minLength. Defaults to 15 characters.

.PARAMETER AsSecureString
Returns the generated password as a SecureString instead of plain text.

.PARAMETER ClipBoard
Copies the generated password to the clipboard.

.PARAMETER nonAlphaChars
Specifies the minimum number of non-alphanumeric characters for the local
generator. Defaults to 3. Cannot be combined with Online.

.PARAMETER Online
Retrieves the password from DinoPass over HTTPS instead of generating it locally.
The service receives the requested length and character options.

.EXAMPLE
New-RandomPassword -Online -AsSecureString

Retrieves and checks a password, then returns it as a SecureString.

.EXAMPLE
New-RandomPassword -minLength 16 -maxLength 21 -nonAlphaChars 4 -AsSecureString

Generates and checks a local password of 16 through 20 characters.

.INPUTS
None. This function does not accept pipeline input.

.OUTPUTS
System.String
System.Security.SecureString
Returns plain text by default, or a SecureString when AsSecureString is specified.

.NOTES
Local generation uses System.Web.Security.Membership and requires .NET Framework.
Both generation modes call the Pwned Passwords service to check candidates.
Online generation obtains the password from a third-party service; that service
therefore knows the returned password. SecureString output does not prevent the
candidate from being held as plain text during generation and checking.
Retries have no fixed limit. A password absent from the breach data is not
guaranteed to be secure.
The letter-pattern checks use PowerShell's case-insensitive -match operator;
they do not independently enforce uppercase and lowercase characters.

.LINK
https://adamtheautomator.com/powershell-random-password/
#>
function New-RandomPassword {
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
    <#
    .SYNOPSIS
    Checks a password against the Have I Been Pwned Pwned Passwords service.

    .DESCRIPTION
    Uses the Pwned Passwords range API: sends only the first five hexadecimal
    characters of the password's SHA-1 hash, then compares the returned hash
    suffixes locally. Neither the password nor its complete hash is sent. A match
    reports the number of known breach occurrences; API failures raise an error.

    .PARAMETER Password
    Specifies the plain-text password to check.

    .EXAMPLE
    Test-PwnedPassword -Password $RandomPassword

    Checks a candidate password before New-RandomPassword returns it.

    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns a PSCustomObject with PasswordCompromised (Boolean) and Occurrences
    (integer count) properties. Occurrences is zero when the password was not found.

    .INPUTS
    None. This function does not accept pipeline input.

    .LINK
    https://haveibeenpwned.com/API/v3#PwnedPasswords
    #>
    function Test-PwnedPassword {
        [CmdletBinding(PositionalBinding = $false)]
        param(
            [Parameter(Mandatory = $true)]
            [string]$Password
        )

        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
        # Calculate the SHA-1 hash required by the Pwned Passwords range API.
        $sha1 = [System.BitConverter]::ToString([System.Security.Cryptography.SHA1]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Password))).Replace('-', '').ToUpper()

        # Split the hash so the API can return possible suffix matches for the prefix.
        $prefix = $sha1.Substring(0, 5)
        $suffix = $sha1.Substring(5)

        try {
            $response = Invoke-RestMethod -Uri "https://api.pwnedpasswords.com/range/$prefix" -Method Get -Headers @{ "User-Agent" = "PowerShell" }

            # A matching suffix indicates the password has appeared in a known breach.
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
    # Keep the chosen length for every retry; query breach status only after local checks pass.
    Do {
        if ($Online) {
            $URI = "https://www.dinopass.com/password/custom?length={0}&useSymbols=true&useNumbers=true&useCapitals=true" -f $length
            $RandomPassword = Invoke-RestMethod -Uri $URI
        }
        else {
            Add-Type -AssemblyName 'System.Web'
            $RandomPassword = [System.Web.Security.Membership]::GeneratePassword($length, $nonAlphaChars)
        }
        # Check either source identically; -match is case-insensitive for the letter patterns.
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

<#
.SYNOPSIS
Adds Azure DNS Private Resolver resources to an existing virtual network.

.DESCRIPTION
Creates or reuses named inbound and outbound subnets, a DNS private resolver,
its endpoints, a forwarding ruleset, and a ruleset link to the supplied network.
Uses Azure Naming Tool metadata to derive resource names and inherits naming
components from the network name when it matches the sample convention.

Derives subnet ranges from the first two IPv4 octets of the network prefixes:
x.y.254.0/28 for inbound and x.y.254.16/28 for outbound. Verify that these ranges
belong to the network and do not overlap existing subnets before calling.

.PARAMETER VirtualNetwork
Specifies the existing PSVirtualNetwork object to modify. Accepts pipeline input
by value, not by property name. Supply one virtual network per invocation.

.EXAMPLE
$vnet = Get-AzVirtualNetwork -Name 'vnet-p2s-vpn-eus2-001' -ResourceGroupName 'rg-p2s-vpn-eus2-001'
$vnet | Add-AzDnsResolver -Verbose

Provisions resolver resources and displays the inbound endpoint IP in verbose
output. Configure client DNS separately.

.INPUTS
Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork
Accepts a virtual network object from Get-AzVirtualNetwork.

.OUTPUTS
Microsoft.Azure.PowerShell.Cmdlets.DnsResolver.Models.IDnsResolver
Returns the created or existing DNS private resolver.

.NOTES
Requires Az.DnsResolver in addition to the script's required modules, an
authenticated Azure context, and access to Azure Naming Tool metadata on GitHub.
Existing resources are reused by name; their configuration is not reconciled.
The sample does not validate subnet suitability or configure subnet delegation.

Does not create forwarding rules, private DNS zones, or private DNS zone links,
and does not change virtual network or VPN client DNS settings. Configure the
required DNS zone links and client DNS servers separately.

.LINK
https://learn.microsoft.com/en-us/azure/dns/dns-private-resolver-overview
#>
function Add-AzDnsResolver {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $False)]
        [Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork] $VirtualNetwork
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
    #region Resource naming
    #region Map Azure locations to Azure Naming Tool abbreviations
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $ResourceLocationShortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Load resource abbreviations and name length limits
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -in @('', 'Windows') } | Select-Object -Property resource, shortName, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Variables

    # Use Azure Naming Tool abbreviations consistently with the VPN helpers.
    $AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
    $VirtualNetworkPrefix = $ResourceTypeShortNameHT["Network/virtualNetworks"].ShortName
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $SubnetPrefix = $ResourceTypeShortNameHT["Network/virtualnetworks/subnets"].ShortName

    $ResourceGroupName = $VirtualNetwork.ResourceGroupName
    $VirtualNetworkName = $VirtualNetwork.Name
    $Location = $VirtualNetwork.Location
    $LocationShortName = $ResourceLocationShortNameHT[$Location].shortName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetworkName: $VirtualNetworkName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Location: $Location"

    if ($VirtualNetworkName -match $("{0}-(?<Prefix>\w+)-(?<Environment>\w+)-(?<LocationShortName>\w+)-(?<Instance>\d+)" -f $VirtualNetworkPrefix)) {
        $Prefix = $Matches["Prefix"]
        $Environment = $Matches["Environment"]
        $Instance = $Matches["Instance"]
        $DigitNumber = $Instance.Length
    } 
    else {
        $Prefix = "poc"
        $Environment = "test"
        $DigitNumber = $AzureVMNameMaxLength - ($VirtualMachinePrefix + $Prefix + $Environment + $LocationShortName).Length
        $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Prefix: $Prefix"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Environment: $Environment"

    $InboundSubnetName = "{0}-dns-{1}-{2}-{3}-{4:D$DigitNumber}" -f $SubnetPrefix, $Prefix, "inbound", $LocationShortName, $Instance                       
    $OutboundSubnetName = "{0}-dns-{1}-{2}-{3}-{4:D$DigitNumber}" -f $SubnetPrefix, $Prefix, "outbound", $LocationShortName, $Instance                       
    $InboundSubnetName = $InboundSubnetName.ToLower()
    $OutboundSubnetName = $OutboundSubnetName.ToLower()

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundSubnetName: $InboundSubnetName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundSubnetName: $OutboundSubnetName"


    # Assumes IPv4 address space containing both fixed /28 ranges; no overlap check is performed.
    $InboundSubnetPrefix = $VirtualNetwork.AddressSpace.AddressPrefixes -replace "(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)", '$1.$2.254.0/28'
    $OutboundSubnetPrefix = $VirtualNetwork.AddressSpace.AddressPrefixes -replace "(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)", '$1.$2.254.16/28'
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundSubnetPrefix: $InboundSubnetPrefix"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundSubnetPrefix: $OutboundSubnetPrefix"


    $DnsResolverName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f "dnspr", $Prefix, $Environment, $LocationShortName, $Instance                       
    $DnsResolverName = $DnsResolverName.ToLower()
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DnsResolverName: $DnsResolverName"

    $InboundEndpointName  = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f "inbound", $Prefix, $Environment, $LocationShortName, $Instance                       
    $OutboundEndpointName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f "outbound", $Prefix, $Environment, $LocationShortName, $Instance                       
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundEndpointName: $InboundEndpointName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundEndpointName: $OutboundEndpointName"

    $RulesetName          = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f "ruleset", $Prefix, $Environment, $LocationShortName, $Instance                       
    $RulesetVnetLinkName  = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f "vnetlink", $Prefix, $Environment, $LocationShortName, $Instance                       
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RulesetName: $RulesetName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RulesetVnetLinkName: $RulesetVnetLinkName"
    #endregion
    #endregion

    #region Subnet Setup
    $InboundSubnet  = $VirtualNetwork.Subnets | Where-Object -FilterScript { $_.Name -eq $InboundSubnetName }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundSubnet: $($InboundSubnet | Out-String)"
    $OutboundSubnet = $VirtualNetwork.Subnets | Where-Object -FilterScript { $_.Name -eq $OutboundSubnetName }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundSubnet: $($OutboundSubnet | Out-String)"

    if (-not $InboundSubnet) {
        $InboundSubnet = Add-AzVirtualNetworkSubnetConfig -Name $InboundSubnetName -AddressPrefix $InboundSubnetPrefix -VirtualNetwork $VirtualNetwork
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundSubnet: $($InboundSubnet | Out-String)"
        $VirtualNetwork = Set-AzVirtualNetwork -VirtualNetwork $VirtualNetwork
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    }

    if (-not $OutboundSubnet) {
        $OutboundSubnet = Add-AzVirtualNetworkSubnetConfig -Name $OutboundSubnetName -AddressPrefix $OutboundSubnetPrefix -VirtualNetwork $VirtualNetwork
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundSubnet: $($OutboundSubnet | Out-String)"
        $VirtualNetwork = Set-AzVirtualNetwork -VirtualNetwork $VirtualNetwork
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    }

    # Reload persisted subnet IDs before creating the resolver endpoints.
    $VirtualNetwork = Get-AzVirtualNetwork -Name $VirtualNetworkName -ResourceGroupName $ResourceGroupName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    $InboundSubnet  = $VirtualNetwork.Subnets | Where-Object -FilterScript { $_.Name -eq $InboundSubnetName }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundSubnet: $($InboundSubnet | Out-String)"
    $OutboundSubnet = $VirtualNetwork.Subnets | Where-Object -FilterScript { $_.Name -eq $OutboundSubnetName }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$OutboundSubnet: $($OutboundSubnet | Out-String)"
    #endregion

    #region DNS Private Resolver
    $dnspr = Get-AzDnsResolver -Name $DnsResolverName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
    if (-not $dnspr) {
        $dnspr = New-AzDnsResolver -Name $DnsResolverName -ResourceGroupName $ResourceGroupName -Location $Location -VirtualNetworkId $VirtualNetwork.Id
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$dnspr: $($dnspr | Out-String)"
    #endregion

    #region Inbound Endpoint
    $inEp = Get-AzDnsResolverInboundEndpoint -DnsResolverName $DnsResolverName -Name $InboundEndpointName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
    if (-not $inEp) {
        $ipConfigIn = New-AzDnsResolverIPConfigurationObject -PrivateIPAllocationMethod Dynamic -SubnetId $InboundSubnet.Id
        $inEp = New-AzDnsResolverInboundEndpoint -DnsResolverName $DnsResolverName -Name $InboundEndpointName -ResourceGroupName $ResourceGroupName -Location $Location -IPConfiguration $ipConfigIn
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$inEp: $($inEp | Out-String)"

    # Reload the endpoint to obtain its dynamically allocated private IP address.
    $inEp = Get-AzDnsResolverInboundEndpoint -DnsResolverName $DnsResolverName -Name $InboundEndpointName -ResourceGroupName $ResourceGroupName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$inEp: $($inEp | Out-String)"
    $InboundIp = $inEp.IPConfiguration[0].PrivateIPAddress
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundIp: $($InboundIp | Out-String)"
    #endregion

    #region Outbound Endpoint
    $outEp = Get-AzDnsResolverOutboundEndpoint -DnsResolverName $DnsResolverName -Name $OutboundEndpointName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
    if (-not $outEp) {
        $outEp = New-AzDnsResolverOutboundEndpoint -DnsResolverName $DnsResolverName -Name $OutboundEndpointName -ResourceGroupName $ResourceGroupName -Location $Location -SubnetId $OutboundSubnet.Id
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$outEp: $($outEp | Out-String)"
    #endregion

    #region Forwarding ruleset and virtual network link
    $ruleset = Get-AzDnsForwardingRuleset -Name $RulesetName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
    if (-not $ruleset) {
        $ruleset = New-AzDnsForwardingRuleset -Name $RulesetName -ResourceGroupName $ResourceGroupName -Location $Location -DnsResolverOutboundEndpoint @(@{ Id = $outEp.Id })
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ruleset: $($ruleset | Out-String)"

    $link = Get-AzDnsForwardingRulesetVirtualNetworkLink -DnsForwardingRulesetName $RulesetName -Name $RulesetVnetLinkName -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue

    if (-not $link) {
        $link = New-AzDnsForwardingRulesetVirtualNetworkLink -DnsForwardingRulesetName $RulesetName -Name $RulesetVnetLinkName -ResourceGroupName $ResourceGroupName -VirtualNetworkId $VirtualNetwork.Id
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$link: $($link | Out-String)"
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] 👉 Use the inbound IP ($InboundIp) as DNS server for your P2S clients (Azure VPN Client) and/or as Custom DNS for the VNets that must resolve the Private Endpoints."
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"

    return $dnspr
}

<#
.SYNOPSIS
Creates a sample virtual network and adds a point-to-site VPN gateway.

.DESCRIPTION
Generates resource names using Azure Naming Tool metadata, creates a resource
group and a 10.1.0.0/16 virtual network with a 10.1.0.0/24 workload subnet, then
calls Add-AzP2SVPN to deploy the gateway, certificates, and local VPN profile.

.PARAMETER Location
Specifies the Azure region name, such as eastus2 (the default). Explicit values
are validated against Get-AzLocation using the current Azure context.

.PARAMETER Connect
Runs rasdial.exe to connect the local Windows VPN profile after setup.

.PARAMETER DnsResolver
Requests Azure DNS Private Resolver provisioning through Add-AzP2SVPN. Requires
Az.DnsResolver. DNS client configuration is not applied automatically; see the
limitations in Add-AzP2SVPN help.

.EXAMPLE
New-AzP2SVPN -Location 'eastus2' -Verbose

Creates the sample network and gateway, exports certificates, and installs the
Windows VPN profile without initiating a connection.

.EXAMPLE
New-AzP2SVPN -Connect -Verbose

Creates the sample deployment in eastus2 and attempts to connect locally.

.INPUTS
None. This function does not accept pipeline input.

.OUTPUTS
System.Object
Emits the persisted virtual network and results emitted by Add-AzP2SVPN.

.NOTES
Requires the Windows environment and Azure permissions described in script help.
Initialize the script-scoped CurrentDir variable to the desired export directory
if loading the function definitions without running the main block.

WARNING: If a resource group already has the generated name, it is deleted with
-Force, including its resources, before the new resource group is created.
There is no collision check or ShouldProcess/WhatIf support.

Verify that 10.1.0.0/16 and the VPN client pool 172.16.201.0/24 do not overlap
networks that clients must reach. Deployment creates billable Azure resources.

.LINK
Add-AzP2SVPN
#>
function New-AzP2SVPN {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [ValidateScript({ $_ -in (Get-AzLocation).Location })]
        [string] $Location = "eastus2",
        [switch] $Connect,
        [switch] $DnsResolver
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Location: $Location"
    #region Resource naming
    #region Map Azure locations to Azure Naming Tool abbreviations
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $ResourceLocationShortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion
    #endregion

    #region Load resource abbreviations and name length limits
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -in @('', 'Windows') } | Select-Object -Property resource, shortName, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Variables
    $LocationShortName = $ResourceLocationShortNameHT[$Location].shortName
    # Keep generated names consistent with the helpers that extend this network.
    $AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $VirtualNetworkPrefix = $ResourceTypeShortNameHT["Network/virtualNetworks"].ShortName
    $SubnetPrefix = $ResourceTypeShortNameHT["Network/virtualnetworks/subnets"].ShortName
    $ResourceGroupPrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
    $Project = "p2s"
    $Role = "vpn"
    $DigitNumber = $AzureVMNameMaxLength - ($VirtualMachinePrefix + $Project + $Role + $LocationShortName).Length
    $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
    $ResourceGroupName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $ResourceGroupPrefix, $Project, $Role, $LocationShortName, $Instance                       
    $VirtualNetworkName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $VirtualNetworkPrefix, $Project, $Role, $LocationShortName, $Instance                       
    $SubnetName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $SubnetPrefix, $Project, $Role, $LocationShortName, $Instance                       
    $ResourceGroupName = $ResourceGroupName.ToLower()
    $VirtualNetworkName = $VirtualNetworkName.ToLower()
    $SubnetName = $SubnetName.ToLower()
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DigitNumber: $DigitNumber"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Instance: $Instance"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetworkName: $VirtualNetworkName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubnetName: $SubnetName"

    $SubnetConfigFrontendName = $SubnetName
    $vnetAddressPrefix = "10.1.0.0/16"
    $SubnetConfigFrontendAddressPrefix = "10.1.0.0/24"
    #endregion

    #region Create a VNet
    # WARNING: A name collision deletes the existing resource group and all its resources.
    $null = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction Ignore | Remove-AzResourceGroup -Force
    $ResourceGroup = New-AzResourceGroup -Name $ResourceGroupName -Location $Location
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroup: $($ResourceGroup | Out-String)"
    $VirtualNetwork = New-AzVirtualNetwork -ResourceGroupName $ResourceGroupName -Location $Location -Name $VirtualNetworkName -AddressPrefix $vnetAddressPrefix
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    $SubnetConfigFrontend = Add-AzVirtualNetworkSubnetConfig -Name $SubnetConfigFrontendName -AddressPrefix $SubnetConfigFrontendAddressPrefix -VirtualNetwork $VirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubnetConfigFrontend: $($SubnetConfigFrontend | Out-String)"
    $VirtualNetwork | Set-AzVirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    #endregion

    Add-AzP2SVPN -VirtualNetwork $VirtualNetwork -Connect:$Connect -DnsResolver:$DnsResolver
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}

<#
.SYNOPSIS
Adds a certificate-authenticated point-to-site VPN gateway to a virtual network.

.DESCRIPTION
Adds GatewaySubnet and a static Standard public IP, then creates a route-based
VpnGw1AZ Generation1 gateway supporting IKEv2 and OpenVPN. Uses the fixed VPN
client address pool 172.16.201.0/24.

Creates a self-signed root certificate valid for 24 months and a client
authentication certificate valid for 18 months in Cert:\CurrentUser\My. Exports
the public root certificate and password-protected root and client PFX files
to a timestamped directory beneath CurrentDir, and uploads the public root
certificate to the gateway.

Downloads and extracts the generated EAP-TLS VPN configuration, then runs its
VpnProfileSetup.ps1 script with -Force. Optionally provisions a DNS resolver
and attempts a local VPN connection.

.PARAMETER VirtualNetwork
Specifies the existing PSVirtualNetwork object to modify. Accepts pipeline input
by value, not by property name. Supply one virtual network per invocation.
The network must not already contain GatewaySubnet.

.PARAMETER Connect
Runs rasdial.exe using the virtual network name as the VPN connection name.
Assumes the downloaded setup script created a profile with that name.

.PARAMETER DnsResolver
Calls Add-AzDnsResolver to provision resolver resources in the same network.
Requires Az.DnsResolver. Does not apply DNS settings to the VPN client.

.EXAMPLE
$vnet = Get-AzVirtualNetwork -Name 'vnet-p2s-vpn-eus2-001' -ResourceGroupName 'rg-p2s-vpn-eus2-001'
Add-AzP2SVPN -VirtualNetwork $vnet -Verbose

Deploys the gateway, exports certificates, and installs the local VPN profile
without connecting. Verify subnet and address-pool availability first.

.EXAMPLE
$vnet | Add-AzP2SVPN -Connect -Verbose

Adds VPN resources to a previously retrieved network and attempts to connect.

.INPUTS
Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork
Accepts a virtual network object from Get-AzVirtualNetwork.

.OUTPUTS
System.Object
Emits certificate export and root-certificate registration results, rather than
a consolidated gateway or connection status object.

.NOTES
Requires an authenticated Azure context and the Windows tools described in
script help. CurrentDir must identify an existing parent directory for exports;
the main block initializes it to the script directory.

GatewaySubnet is derived as x.y.255.0/27 from the network's first two IPv4 octets.
The sample does not validate containment, address overlap, or an existing gateway
and is not designed for repeated deployment to the same virtual network.

The PFX password is retrieved from DinoPass, checked against Pwned Passwords, and
copied to the clipboard. Protect both exported private keys, especially the root
key, which can sign additional client certificates. No local or Azure cleanup
is performed automatically.

The downloaded VPN setup script's output and errors are discarded by the current
implementation; a completed invocation is not proof of a working VPN profile.
The optional DNS branch references $resolver when reading the inbound endpoint,
rather than the resolver returned in $AzDnsResolver; review that reference before
using DnsResolver. DNS trigger configuration remains a commented example.

.LINK
New-AzP2SVPN

.LINK
Add-AzDnsResolver

.LINK
https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-howto-point-to-site-rm-ps
#>
function Add-AzP2SVPN {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $False)]
        [ValidateNotNull()]
        [Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork] $VirtualNetwork,
        [switch] $Connect,
        [switch] $DnsResolver
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
    #region Resource naming and deployment settings
    #region Map Azure locations to Azure Naming Tool abbreviations
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $ResourceLocationShortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Load resource abbreviations and name length limits
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -in @('', 'Windows') } | Select-Object -Property resource, shortName, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Variables
    $TimeStamp = "{0:yyyyMMddHHmmss}" -f (Get-Date)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TimeStamp: $TimeStamp"

    # Reuse naming components from the network when it follows the sample convention.
    $AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
    $VirtualMachinePrefix = $ResourceTypeShortNameHT["Compute/virtualMachines"].ShortName
    $VirtualNetworkPrefix = $ResourceTypeShortNameHT["Network/virtualNetworks"].ShortName
    $VirtualNetworkGatewayPrefix = $ResourceTypeShortNameHT["Network/virtualNetworkGateways"].ShortName
    $publicIPAddressPrefix = $ResourceTypeShortNameHT["Network/publicIPAddresses"].ShortName

    $ResourceGroupName = $VirtualNetwork.ResourceGroupName
    $VirtualNetworkName = $VirtualNetwork.Name
    $Location = $VirtualNetwork.Location
    $LocationShortName = $ResourceLocationShortNameHT[$Location].shortName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetworkName: $VirtualNetworkName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Location: $Location"

    if ($VirtualNetworkName -match $("{0}-(?<Project>\w+)-(?<Role>\w+)-(?<LocationShortName>\w+)-(?<Instance>\d+)" -f $VirtualNetworkPrefix)) {
        $Project = $Matches["Project"]
        $Role = $Matches["Role"]
        $Instance = $Matches["Instance"]
        $DigitNumber = $Instance.Length
        # Derive the fixed gateway range; containment and overlap are not validated.
        $SubnetConfigGatewayAddressPrefix = $VirtualNetwork.AddressSpace.AddressPrefixes -replace "(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)", '$1.$2.255.0/27'
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubnetConfigGatewayAddressPrefix: $($SubnetConfigGatewayAddressPrefix | Out-String)"
    } 
    else {
        $Project = "p2s"
        $Role = "vpn"
        $DigitNumber = $AzureVMNameMaxLength - ($VirtualMachinePrefix + $Project + $Role + $LocationShortName).Length
        $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DigitNumber: $DigitNumber"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Instance: $Instance"

    $VirtualNetworkGatewayName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $VirtualNetworkGatewayPrefix, $Project, $Role, $LocationShortName, $Instance                       
    $GatewayIpConfigName = "{0}-ipconfig-{1:D$DigitNumber}" -f $VirtualNetworkGatewayPrefix, $Instance         
    $PublicIpAddressName = "{0}-{1}" -f $publicIPAddressPrefix, $GatewayIpConfigName
    $VirtualNetworkGatewayName = $VirtualNetworkGatewayName.ToLower()
    $GatewayIpConfigName = $GatewayIpConfigName.ToLower()
    $PublicIpAddressName = $PublicIpAddressName.ToLower()
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetworkGatewayName: $VirtualNetworkGatewayName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$GatewayIpConfigName: $GatewayIpConfigName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$PublicIpAddressName: $PublicIpAddressName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetworkGatewayName: $VirtualNetworkGatewayName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$GatewayIpConfigName: $GatewayIpConfigName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$PublicIpAddressName: $PublicIpAddressName"

    $VPNClientAddressPool = "172.16.201.0/24"
    # Azure requires this exact subnet name for a virtual network gateway.
    $SubnetConfigGatewayName = "GatewaySubnet"
    $SubnetConfigGatewayAddressPrefix = $VirtualNetwork.AddressSpace.AddressPrefixes -replace "(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)", '$1.$2.255.0/27'
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubnetConfigGatewayAddressPrefix: $SubnetConfigGatewayAddressPrefix"
    # Use one password for both PFX exports and copy it to the local clipboard.
    $SecurePassword = New-RandomPassword -Online -ClipBoard -AsSecureString -Verbose

    #endregion
    #endregion

    $DestinationFolder = New-Item -Path $(Join-Path -Path $CurrentDir -ChildPath $TimeStamp) -ItemType Directory -Force
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DestinationFolder: $DestinationFolder"

    #region Create GatewaySubnet
    $SubnetConfigGateway = Add-AzVirtualNetworkSubnetConfig -Name $SubnetConfigGatewayName -AddressPrefix $SubnetConfigGatewayAddressPrefix -VirtualNetwork $VirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubnetConfigGateway: $($SubnetConfigGateway | Out-String)"
    $null = $VirtualNetwork | Set-AzVirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    #endregion

    #region Create the VPN gateway
    $GatewayPIP = New-AzPublicIpAddress -Name $PublicIpAddressName -ResourceGroupName $ResourceGroupName -Location $Location -AllocationMethod Static -Sku Standard -Force
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$GatewayPIP: $($GatewayPIP | Out-String)"
    $VirtualNetwork = Get-AzVirtualNetwork -Name $VirtualNetworkName -ResourceGroupName $ResourceGroupName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VirtualNetwork: $($VirtualNetwork | Out-String)"
    $GatewaySubnet = Get-AzVirtualNetworkSubnetConfig -Name $SubnetConfigGatewayName -VirtualNetwork $VirtualNetwork
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$GatewaySubnet: $($GatewaySubnet | Out-String)"
    $GatewayIPConfig = New-AzVirtualNetworkGatewayIpConfig -Name $GatewayIpConfigName -SubnetId $GatewaySubnet.Id -PublicIpAddressId $GatewayPIP.Id
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$GatewayIPConfig: $($GatewayIPConfig | Out-String)"
    $Gateway = New-AzVirtualNetworkGateway -Name $VirtualNetworkGatewayName -ResourceGroupName $ResourceGroupName -Location $Location -IpConfigurations $GatewayIPConfig -GatewayType Vpn -VpnType RouteBased -EnableBgp $false -GatewaySku VpnGw1AZ -VpnGatewayGeneration "Generation1" -VpnClientProtocol IkeV2, OpenVPN -VpnClientAddressPool $VPNClientAddressPool
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Gateway: $($Gateway | Out-String)"

    #endregion

    #region Generate certificates
    #region Root certificate
    $params = @{
        Type              = 'Custom'
        Subject           = 'CN=P2SRootCert'
        KeySpec           = 'Signature'
        KeyExportPolicy   = 'Exportable'
        KeyUsage          = 'CertSign'
        KeyUsageProperty  = 'Sign'
        KeyLength         = 2048
        HashAlgorithm     = 'sha256'
        NotAfter          = (Get-Date).AddMonths(24)
        CertStoreLocation = 'Cert:\CurrentUser\My'
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$params: $($params | Out-String)"
    $RootCert = New-SelfSignedCertificate @params
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RootCert: $($RootCert | Out-String)"
    #region Export the public root certificate as PEM text
    $RootCertFilePath = Join-Path -Path $DestinationFolder -ChildPath $("{0}_{1}.cer" -f $($params.Subject -replace "CN="), $TimeStamp)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RootCertFilePath: $RootCertFilePath"
    $content = @(
        '-----BEGIN CERTIFICATE-----'
        [System.Convert]::ToBase64String($RootCert.RawData, 'InsertLineBreaks')
        '-----END CERTIFICATE-----'
    )
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$content:`r`n$content"
    $content | Out-File -FilePath $RootCertFilePath -Encoding ascii
    #endregion
    #region Export the root certificate and private key as a password-protected PFX
    $RootCertPFXFilePath = Join-Path -Path $DestinationFolder -ChildPath $("{0}_{1}.pfx" -f $($params.Subject -replace "CN="), $TimeStamp)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RootCertPFXFilePath: $RootCertPFXFilePath"
    $RootCert | Export-PfxCertificate -FilePath $RootCertPFXFilePath -Password $SecurePassword -Force
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RootCert: $($RootCert | Out-String)"
    #endregion
    #endregion

    #region Client certificate
    $params = @{
        Type              = 'Custom'
        Subject           = 'CN=P2SChildCert'
        DnsName           = 'P2SChildCert'
        KeySpec           = 'Signature'
        KeyExportPolicy   = 'Exportable'
        KeyLength         = 2048
        HashAlgorithm     = 'sha256'
        NotAfter          = (Get-Date).AddMonths(18)
        CertStoreLocation = 'Cert:\CurrentUser\My'
        Signer            = $RootCert
        # Enhanced Key Usage: client authentication.
        TextExtension     = @('2.5.29.37={text}1.3.6.1.5.5.7.3.2')
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$params: $($params | Out-String)"
    $ClientCert = New-SelfSignedCertificate @params
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ClientCert: $($ClientCert | Out-String)"
    #region Export the client certificate and private key as a password-protected PFX
    $ClientCertPFXFilePath = Join-Path -Path $DestinationFolder -ChildPath $("{0}_{1}.pfx" -f $($params.Subject -replace "CN="), $TimeStamp)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ClientCertPFXFilePath: $ClientCertPFXFilePath"
    $ClientCert | Export-PfxCertificate -FilePath $ClientCertPFXFilePath -Password $SecurePassword -Force
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ClientCert: $($ClientCert | Out-String)"
    #endregion

    #endregion
    #endregion

    #region Register the public root certificate without its private key
    $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2($RootCertFilePath)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$cert: $($cert | Out-String)"
    $CertBase64 = [System.Convert]::ToBase64String($cert.RawData)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CertBase64: $($CertBase64 | Out-String)"

    $P2SRootCertName = Split-Path -Path $RootCertFilePath -Leaf
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$P2SRootCertName: $P2SRootCertName"
    Add-AzVpnClientRootCertificate -VpnClientRootCertificateName $P2SRootCertName -VirtualNetworkGatewayname $VirtualNetworkGatewayName -ResourceGroupName $ResourceGroupName -PublicCertData $CertBase64
    #endregion

    #region Generate and download the VPN client profile configuration package
    $profile = New-AzVpnClientConfiguration -ResourceGroupName $ResourceGroupName -Name $VirtualNetworkGatewayName -AuthenticationMethod "EapTls"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$profile: $($profile | Out-String)"
    # Strip the SAS query string from the local filename, not from the download URL.
    $DestinationFile = Join-Path -Path $DestinationFolder -ChildPath $((Split-Path $profile.VPNProfileSASUrl -Leaf) -replace "\?.*$")
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DestinationFile: $DestinationFile"
    # Timestamp the archive filename to distinguish exported profiles.
    $DestinationFile = $DestinationFile -replace "(\.\w*)$", $('_{0}$1' -f $TimeStamp)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DestinationFile: $DestinationFile"
    # Replace the archive extension with another timestamp to form the extraction directory.
    $DestinationPath = $DestinationFile -replace "(\.\w*)$", $('_{0}' -f $TimeStamp)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DestinationPath: $DestinationPath"

    Start-BitsTransfer -Source $profile.VPNProfileSASUrl -Destination $DestinationFile
    Expand-Archive -Path $DestinationFile -DestinationPath $DestinationPath

    $VpnProfileSetupPowerShellScript = (Get-ChildItem -Path $DestinationPath -Filter VpnProfileSetup.ps1 -Recurse).FullName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$VpnProfileSetupPowerShellScript: $VpnProfileSetupPowerShellScript"
    $AzureVpnConfig = (Get-ChildItem -Path $DestinationPath -Filter azurevpnconfig.xml -Recurse).FullName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureVpnConfig: $AzureVpnConfig"

    # The generated script can report a missing existing connection; all its output,
    # including errors, is discarded here, so verify profile installation separately.
    & $VpnProfileSetupPowerShellScript -Force 2>&1 | Out-Null
    #endregion

    if ($DnsResolver) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Adding DnsResolver to '$VirtualNetworkName' Virtual Network"
        $AzDnsResolver = $VirtualNetwork | Add-AzDnsResolver
        $InboundEndpointIPAddress = (Get-AzDnsResolverInboundEndpoint -DnsResolverName $resolver.Name -ResourceGroupName $resolver.ResourceGroupName | Select-Object -First 1).IPConfiguration.PrivateIPAddress
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$InboundEndpointIPAddress: $InboundEndpointIPAddress"
        #Add-VpnConnectionTriggerDnsConfiguration -ConnectionName $VirtualNetworkName -DnsSuffix ".wvd.microsoft.com" -DnsIPAddress $InboundEndpointIPAddress -PassThru
    }

    if ($Connect) {
        #region VPN connection
        rasdial $VirtualNetworkName
        #endregion

        #region VPN disconnection
        #rasdial $VirtualNetworkName /DISCONNECT
        #endregion
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}
#endregion 

#region Main deployment example (executes when run or dot-sourced)
Clear-Host
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve exports relative to this script, regardless of the caller's working directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir

#region Sign in if an Azure access token is unavailable
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
	Connect-AzAccount
}
#endregion

<#
#region Alternative: create a new virtual network and P2S VPN gateway
New-AzP2SVPN -Connect -Verbose
# Inspect the assigned client addresses after connecting.
Get-NetIPConfiguration -InterfaceAlias vnet-p2s*
#endregion
#>

#region Add a P2S VPN gateway to an existing virtual network
# Update these resource names before execution; only a network without GatewaySubnet is selected.
$VirtualNetworkName = "vnet-avd-avd-usc-002"
$ResourceGroupName = "rg-avd-ad-usc-002"
$GatewaySubnetName = "GatewaySubnet"
$VirtualNetwork = Get-AzVirtualNetwork -Name $VirtualNetworkName -ResourceGroupName $ResourceGroupName | Where-Object -FilterScript { $GatewaySubnetName -notin $_.Subnets.Name }
$VirtualNetwork | Add-AzP2SVPN -DnsResolver -Connect -Verbose 
#endregion

<#
#region Optional cleanup examples (destructive; review targets before running)
#region Remove Azure gateway resources
# Remove the gateway before removing its subnet.
Get-AzVirtualNetworkGateway -ResourceGroupName $ResourceGroupName | Remove-AzVirtualNetworkGateway -Force

# Remove GatewaySubnet and persist the updated network configuration.
$VirtualNetwork = Get-AzVirtualNetwork -Name $VirtualNetworkName 
$VirtualNetwork | Remove-AzVirtualNetworkSubnetConfig -Name $GatewaySubnetName
Set-AzVirtualNetwork -VirtualNetwork $VirtualNetwork
#endregion 

#region Remove local VPN profiles and sample resource groups
Get-VpnConnection  | Where-Object -FilterScript { $_.Name -match "^vnet-p2s-vpn" } | Remove-VpnConnection -Force -AsJob
# This wildcard targets all matching sample resource groups, not only the last deployment.
Get-AzResourceGroup rg-p2s-vpn-* | Remove-AzResourceGroup -AsJob -Force
#endregion
# This removes all matching P2S certificates from the current user's personal store.
Get-ChildItem Cert:\CurrentUser\My\ | Where-Object { $_.Subject -match "^CN=P2S"} | Remove-Item
#endregion
#>
#endregion