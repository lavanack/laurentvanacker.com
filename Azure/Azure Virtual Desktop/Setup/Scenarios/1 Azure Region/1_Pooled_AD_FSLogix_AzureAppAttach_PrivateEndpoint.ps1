#Deploy 1 Pooled HostPool with FSLogix and AppAttach
$PrimaryRegionResourceGroupName = "rg-avd-ad-usc-002"
$PrimaryRegionVNetName = "vnet-avd-avd-usc-002"
$PrimaryRegionPESubnetName = "snet-avd-pe-usc-002"
$PrimaryRegionVNet = Get-AzVirtualNetwork -Name $PrimaryRegionVNetName -ResourceGroupName $PrimaryRegionResourceGroupName
$PrimaryRegionPESubnet = $PrimaryRegionVNet  | Get-AzVirtualNetworkSubnetConfig -Name $PrimaryRegionPESubnetName

[PooledHostPool]::new($HostPoolSessionCredentialKeyVault, $PrimaryRegionSubnet.Id, $PrimaryRegionPESubnet.Id).EnableScalingPlan().EnableAVDPrivateEndpoint()