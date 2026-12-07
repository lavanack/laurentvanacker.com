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

#requires -Version 5 #-Modules Az.Accounts, Az.Compute, Az.Resources, Az.StackHCI
[CmdletBinding(PositionalBinding = $false)]
param
(
)

#region Function Definitions

function Enable-GuestManagement {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [PSCustomObject[]] $VM,
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [PSCredential] $Credential,
        [switch] $PassThru
    )

    begin {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'" 
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region checking we have at least the "Name", "Location", "ResourceGroupName" members
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            # Azure Local Guest Agent resource
            $Path1 = "{0}/providers/Microsoft.AzureStackHCI/virtualMachineInstances/default/guestAgents/default?api-version=2024-01-01" -f $CurrentVM.MachineId
            $Path2 = "{0}/guestAgents/default?api-version=2024-01-01" -f $CurrentVM.VMInstanceId
            $Path = "/subscriptions/$subscriptionId/resourceGroups/$($CurrentVM.ResourceGroupName)/providers/Microsoft.HybridCompute/machines/$($CurrentVM.Name)/providers/Microsoft.AzureStackHCI/virtualMachineInstances/guestAgents?api-version=2024-01-01"

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Path:`t$Path" 
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Path1:`t$Path1" 
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Path2:`t$Path2" 

            $Body = @{
                properties = @{
                    provisioningAction = "install"
                    credentials        = @{
                        username = $Credential.UserName
                        password = $Credential.GetNetworkCredential().Password
                    }
                }
            } | ConvertTo-Json -Depth 10
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Body:`r`n$($Body | Out-String)" 

            # Enable Guest Management
            $Result = Invoke-AzRestMethod -Method PUT -Path $Path -Payload $Body

            if ($Result.StatusCode -notin @(200, 201, 202)) {
                throw "Guest Management activation failed: HTTP $($Result.StatusCode)"
            }

            # Check provisioning status
            $Status = Invoke-AzRestMethod -Method GET -Path $Path
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Status:`r`n$($Status | Out-String)" 

            if ($PassThru) {
                $VM
            }
        }
    }
    end {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'" 
    }

}

function Get-AzStackHciClusterVM {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $true)]
        [string] $ResourceGroupName
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'" 
    $subscriptionId = (Get-AzContext).Subscription.Id

    # All the Arc machines of the RG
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
            # This is an Arc-enabled machine, but not necessarily an Azure Local VM.
        }
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'" 
    return $vms
}

function Register-AzVMEntraIDJoin {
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
            # IMPORTANT: must be present even empty
            mdmId = ""   
        }
    }
    process {
        foreach ($CurrentVM in $VM) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing '$($CurrentVM.Name)' ..."
            #region checking we have at least the "Name", "Location", "ResourceGroupName" members
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            #Connecting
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
            #Checking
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
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $True, ValueFromPipeline = $True, ValueFromPipelineByPropertyName = $false)]
        [ValidateScript({
                $DifferenceObject = ($_.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
                $ReferenceObject = "Name", "Location", "ResourceGroupName"
                #Testing if the passed VM object has a Name, Location, ResourceGroupName members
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
            #region checking we have at least the "Name", "Location", "ResourceGroupName" members
            $DifferenceObject = ($CurrentVM.Psobject.Members | Where-Object -FilterScript { $_.MemberType -eq "NoteProperty" }).Name
            $ReferenceObject = "Name", "Location", "ResourceGroupName"
            $Succeeded = ((Compare-Object -ReferenceObject $ReferenceObject -DifferenceObject $DifferenceObject).SideIndicator | Select-Object -Unique) -eq "=>"
            if (-not($Succeeded)) {
                Write-Warning -Message "The following object doesn't have the Name, Location, ResourceGroupName members (We skip it):`r`n$($DifferenceObject | Out-String)"
                continue
            }
            #endregion

            #region Generate a host pool registration key
            $ExpiresUtc = (Get-Date).ToUniversalTime().AddDays(1).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
            $RegistrationInfo = New-AzWvdRegistrationInfo -ResourceGroupName $PooledHostPool.ResourceGroupName -HostPoolName $PooledHostPool.Name -ExpirationTime $ExpiresUtc
            $RegistrationToken = $RegistrationInfo.Token
            #endregion

            #region Installing the CloudDevice Extension
            # Settings
            $settings = @{ isCloudDevice = $false }
            $protectedSettings = @{ registrationToken = $RegistrationToken }

            #Installing the CloudDevice Extension
            foreach ($CurrentVM in $VM) {
                Write-Host "Install the CloudDevice Extension on '$($CurrentVM.Name)' ..."
                New-AzConnectedMachineExtension -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension' -ResourceGroupName $VMResourceGroup.ResourceGroupName -MachineName $CurrentVM.Name -Location $Location -Publisher 'Microsoft.AzureVirtualDesktop' -ExtensionType 'CloudDeviceExtension' -Setting $settings -ProtectedSetting $protectedSettings -verbose
                Get-AzConnectedMachineExtension -ResourceGroupName $VMResourceGroup.ResourceGroupName -MachineName $CurrentVM.Name -Name 'Microsoft.AzureVirtualDesktop.CloudDeviceExtension'
            }
            #region Checking status of the Session Hosts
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
#Getting the current directory (where this script file resides)
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir
$AzureLocalResourceGroupName = "rg-az-local-*"
$AzureLocalResourceGroup = Get-AzResourceGroup -Name $AzureLocalResourceGroupName
$PooledHostPoolResourceGroupName = "rg-avdhp-np-ei-azlocal-demo-*"
$PooledHostPoolResourceGroup = Get-AzResourceGroup -Name $PooledHostPoolResourceGroupName
$PooledHostPool = Get-AzWvdHostPool -ResourceGroupName $PooledHostPoolResourceGroup.ResourceGroupName -ErrorAction Ignore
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
        $SelectedStackHciClusterVMs | Enable-GuestManagement -PassThru -Credential $Credential -Verbose | Register-AzVMEntraIDJoin -PassThru -Verbose | Add-AzVMAVDHybridExtension -PooledHostPool $PooledHostPool -Verbose
    }
}
