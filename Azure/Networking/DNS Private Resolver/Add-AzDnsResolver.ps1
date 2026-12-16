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
#requires -Version 5 -Modules Az.Accounts, Az.DnsResolver, Az.Network, Az.Resources


#region function definitions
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
#endregion

#region Main Code
Clear-Host
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
#Getting the current directory (where this script file resides)
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir

#region Sign in if an Azure access token is unavailable
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
	Connect-AzAccount
}
#endregion

#region Updating an existing Virtual Network by adding a DNS Resolver
$VirtualNetworkName = "vnet-avd-avd-usc-002"
$ResourceGroupName = "rg-avd-ad-usc-002"
Get-AzVirtualNetwork -Name $VirtualNetworkName -ResourceGroupName $ResourceGroupName | Add-AzDnsResolver -Verbose
#endregion
#endregion