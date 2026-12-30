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
param
(
    [uint16] $LimitVMNb = 5,
    [uint16] $FreeVMNb = 3,
    [ValidateSet("Standard", "TrustedLaunch")]
    [string] $SecurityType = "Standard",
    [uint16] $VMMemoryInMB = $(8GB / 1MB),
    [uint16] $VMProcessor = 4
)


#region function definitions 
#From https://learn.microsoft.com/en-us/rest/api/automation/runbook/get-content?view=rest-automation-2023-11-01&tabs=HTTP
function Get-AzAPIAutomationRunbookDefinition {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$ResourceGroupName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$AutomationAccountName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunbookName
    )
    #region Azure Context
    # Log in first with Connect-AzAccount if not using Cloud Shell

    $azContext = Get-AzContext
    $SubcriptionID = $azContext.Subscription.Id
    $azProfile = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile
    $profileClient = New-Object -TypeName Microsoft.Azure.Commands.ResourceManager.Common.RMProfileClient -ArgumentList ($azProfile)
    $token = $profileClient.AcquireAccessToken($azContext.Subscription.TenantId)
    $authHeader = @{
        'Content-Type'  = 'application/json'
        'Authorization' = 'Bearer ' + $token.AccessToken
    }
    #endregion

    $URI = "https://management.azure.com/subscriptions/$SubcriptionID/resourceGroups/$ResourceGroupName/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName/runbooks/$RunbookName/content?api-version=2023-11-01"
    try {
        # Invoke the REST API
        $Response = Invoke-RestMethod -Method GET -Headers $authHeader -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
    }
    catch [System.Net.WebException] {   
        # Dig into the exception to get the Response details.
        # Note that value__ is not a typo.
        Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
        Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
        $respStream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($respStream)
        $Response = $reader.ReadToEnd() | ConvertFrom-Json
        if (-not([string]::IsNullOrEmpty($Response.message))) {
            Write-Warning -Message $Response.message
        }
    }
    finally {
    }
    return $Response
}

#From https://learn.microsoft.com/en-us/rest/api/automation/runbook/get?view=rest-automation-2023-11-01&tabs=HTTP
function Get-AzAPIAutomationRunbook {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$ResourceGroupName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$AutomationAccountName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunbookName
    )
    #region Azure Context
    # Log in first with Connect-AzAccount if not using Cloud Shell

    $azContext = Get-AzContext
    $SubcriptionID = $azContext.Subscription.Id
    $azProfile = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile
    $profileClient = New-Object -TypeName Microsoft.Azure.Commands.ResourceManager.Common.RMProfileClient -ArgumentList ($azProfile)
    $token = $profileClient.AcquireAccessToken($azContext.Subscription.TenantId)
    $authHeader = @{
        'Content-Type'  = 'application/json'
        'Authorization' = 'Bearer ' + $token.AccessToken
    }
    #endregion

    $URI = "https://management.azure.com/subscriptions/$SubcriptionID/resourceGroups/$ResourceGroupName/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName/runbooks/$($RunbookName)?api-version=2023-11-01"
    try {
        # Invoke the REST API
        $Response = Invoke-RestMethod -Method GET -Headers $authHeader -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
    }
    catch [System.Net.WebException] {   
        # Dig into the exception to get the Response details.
        # Note that value__ is not a typo.
        Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
        Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
        $respStream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($respStream)
        $Response = $reader.ReadToEnd() | ConvertFrom-Json
        if (-not([string]::IsNullOrEmpty($Response.message))) {
            Write-Warning -Message $Response.message
        }
    }
    finally {
    }
    return $Response
}

#From https://learn.microsoft.com/en-us/rest/api/automation/runbook/create-or-update?view=rest-automation-2023-11-01&tabs=HTTP#create-or-update-runbook-and-publish-it
function New-AzAPIAutomationPowerShellRunbook {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$ResourceGroupName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$AutomationAccountName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunbookName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$Location,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunBookPowerShellScriptURI,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$Description
    )
    #region Azure Context
    # Log in first with Connect-AzAccount if not using Cloud Shell

    $azContext = Get-AzContext
    $SubcriptionID = $azContext.Subscription.Id
    $azProfile = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile
    $profileClient = New-Object -TypeName Microsoft.Azure.Commands.ResourceManager.Common.RMProfileClient -ArgumentList ($azProfile)
    $token = $profileClient.AcquireAccessToken($azContext.Subscription.TenantId)
    $authHeader = @{
        'Content-Type'  = 'application/json'
        'Authorization' = 'Bearer ' + $token.AccessToken
    }
    #endregion

    $wc = [System.Net.WebClient]::new()
    $ContentHash = Get-FileHash -InputStream ($wc.OpenRead($RunBookPowerShellScriptURI)) -Algorithm SHA256

    $Body = [ordered]@{ 
        properties = [ordered]@{
            description        = $Description
            logVerbose         = $false
            logProgress        = $false
            logActivityTrace   = 0
            runbookType        = "PowerShell"
            publishContentLink = @{
                uri         = $RunBookPowerShellScriptURI
                contentHash = [ordered]@{
                    "algorithm" = $ContentHash.Algorithm
                    "value"     = $ContentHash.Hash
                }
            }
        }
        name       = $RunbookName
        location   = $Location
    }

    $URI = "https://management.azure.com/subscriptions/$SubcriptionID/resourceGroups/$ResourceGroupName/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName/runbooks/$($RunbookName)?api-version=2023-11-01"
    try {
        # Invoke the REST API
        $Response = Invoke-RestMethod -Method PUT -Headers $authHeader -Body $($Body | ConvertTo-Json -Depth 100) -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
        $Runbook = Get-AzAutomationRunbook -AutomationAccountName $AutomationAccountName -ResourceGroupName $ResourceGroupName -Name $RunbookName
        return $Runbook
    }
    catch [System.Net.WebException] {   
        # Dig into the exception to get the Response details.
        # Note that value__ is not a typo.
        Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
        Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
        $respStream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($respStream)
        $Response = $reader.ReadToEnd() | ConvertFrom-Json
        if (-not([string]::IsNullOrEmpty($Response.message))) {
            Write-Warning -Message $Response.message
        }
        return $Response
    }
    finally {
    }
}

function New-AzAPIAutomationAccountRuntimeEnvironment {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Microsoft.Azure.Commands.Automation.Model.AutomationAccount] $AutomationAccount,
        [Parameter(Mandatory = $false)]
        [string] $RuntimeEnvironment = "PowerShell-76",
        [Parameter(Mandatory = $false)]
        [ValidateSet('5.1', '7.2', '7.4', '7.6')]
        [string] $Version = '7.6',
        [Parameter(Mandatory = $false)]
        [string[]] $Modules = @("Az.Accounts", "Az.Compute", "Az.ConnectedMachine", "Az.DesktopVirtualization", "Az.KeyVault", "Az.Resources", "Az.StackHCI", "Az.StackHCIVM"),
        [Parameter(Mandatory = $false)]
        [hashtable] $DefaultPackages = @{"Az" = "15.1.0" },
        [Parameter(Mandatory = $false)]
        [string] $API = "2024-10-23"
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Azure Context
    # Log in first with Connect-AzAccount if not using Cloud Shell
    $azContext = Get-AzContext
    $SubscriptionID = $azContext.Subscription.Id
    $azProfile = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile
    $profileClient = New-Object -TypeName Microsoft.Azure.Commands.ResourceManager.Common.RMProfileClient -ArgumentList ($azProfile)
    $token = $profileClient.AcquireAccessToken($azContext.Subscription.TenantId)
    $authHeader = @{
        'Content-Type'  = 'application/json'
        'Authorization' = 'Bearer ' + $token.AccessToken
    }
    #endregion

    #region Creating the Runtime Environment
    $Body = @{
        Properties = @{
            Runtime         = @{
                language = "PowerShell"
                version  = $Version
            }
            defaultPackages = $DefaultPackages
        }
        name       = $RuntimeEnvironment
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Creating the '$RuntimeEnvironment' Runtime Environment ..."
    $URI = "https://management.azure.com/subscriptions/$($AutomationAccount.SubscriptionId)/resourceGroups/$($AutomationAccount.ResourceGroupName)/providers/Microsoft.Automation/automationAccounts/$($AutomationAccount.AutomationAccountName)/runtimeEnvironments/$($RuntimeEnvironment)?api-version=$API"
    try {
        # Invoke the REST API
        $Response = Invoke-RestMethod -Method PUT -Headers $authHeader -ContentType "application/json" -Body $($Body | ConvertTo-Json -Depth 100) -Uri $URI -ErrorVariable ResponseError
        Write-Verbose -Message "`$Response: $($Response | Select-Object -Property * | Out-String)"
    }
    catch [System.Net.WebException] {   
        # Dig into the exception to get the Response details.
        # Note that value__ is not a typo.
        Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
        Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
        $respStream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($respStream)
        $Response = $reader.ReadToEnd() | ConvertFrom-Json
        if (-not([string]::IsNullOrEmpty($Response.message))) {
            Write-Warning -Message $Response.message
        }
    }
    finally {
    }
    #endregion

    #region Importing PowerShell Modules
    foreach ($Module in $Modules) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Adding the '$Module' PowerShell Module to the Runtime Environment ..."
        $LatestPowerShellGalleryModule = Find-Module -Name $Module -Repository PSGallery
        $NugetPackageName = "{0}.{1}.nupkg" -f $LatestPowerShellGalleryModule.Name.ToLower(), $LatestPowerShellGalleryModule.Version
        $Body = @{
            Properties = @{
                contentLink = @{
                    uri = "https://cdn.powershellgallery.com/packages/{0}" -f $NugetPackageName
                    
                }
            }
        }
    
        $URI = "https://management.azure.com/subscriptions/$($AutomationAccount.SubscriptionId)/resourceGroups/$($AutomationAccount.ResourceGroupName)/providers/Microsoft.Automation/automationAccounts/$($AutomationAccount.AutomationAccountName)/runtimeEnvironments/$RuntimeEnvironment/packages/$($LatestPowerShellGalleryModule.Name)?api-version=$API"
        try {
            # Invoke the REST API
            $Response = Invoke-RestMethod -Method PUT -Headers $authHeader -ContentType "application/json" -Body $($Body | ConvertTo-Json -Depth 100) -Uri $URI -ErrorVariable ResponseError
            Write-Verbose -Message "`$Response: $($Response | Select-Object -Property * | Out-String)"
        }
        catch [System.Net.WebException] {   
            # Dig into the exception to get the Response details.
            # Note that value__ is not a typo.
            Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
            Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
            $respStream = $_.Exception.Response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($respStream)
            $Response = $reader.ReadToEnd() | ConvertFrom-Json
            if (-not([string]::IsNullOrEmpty($Response.message))) {
                Write-Warning -Message $Response.message
            }
        }
        finally {
        }
    }
    #endregion

    #region Waiting the PowerShell Module Imports Complete
    $URI = "https://management.azure.com/subscriptions/$($AutomationAccount.SubscriptionId)/resourceGroups/$($AutomationAccount.ResourceGroupName)/providers/Microsoft.Automation/automationAccounts/$($AutomationAccount.AutomationAccountName)/runtimeEnvironments/$RuntimeEnvironment/packages?api-version=$API"
    Do {
        Write-Verbose -Message "Sleeping 30 seconds"
        Start-Sleep -Seconds 30
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Waiting the PowerShell Module Imports Complete ..."
        try {
            # Invoke the REST API
            $Response = Invoke-RestMethod -Method GET -Headers $authHeader -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
            Write-Verbose -Message "`$Response: $($Response.value.properties | Select-Object -Property name, @{Name="version";Expression={$_.properties.version}}, @{Name="provisioningState";Expression={$_.properties.provisioningState}})"
        }
        catch [System.Net.WebException] {   
            # Dig into the exception to get the Response details.
            # Note that value__ is not a typo.
            Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
            Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
            $respStream = $_.Exception.Response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($respStream)
            $Response = $reader.ReadToEnd() | ConvertFrom-Json
            if (-not([string]::IsNullOrEmpty($Response.message))) {
                Write-Warning -Message $Response.message
            }
        }
        finally {
        }
    } While ($Response.value.properties.provisioningState -match "ing$")
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}

function Set-AzAPIAutomationRunbookRuntimeEnvironment {
    [CmdletBinding(PositionalBinding = $false)]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Microsoft.Azure.Commands.Automation.Model.Runbook] $Runbook,
        [Parameter(Mandatory = $true)]
        [string] $RuntimeEnvironment,
        [string] $API = "2024-10-23"
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Azure Context
    # Log in first with Connect-AzAccount if not using Cloud Shell
    $azContext = Get-AzContext
    $SubscriptionID = $azContext.Subscription.Id
    $azProfile = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile
    $profileClient = New-Object -TypeName Microsoft.Azure.Commands.ResourceManager.Common.RMProfileClient -ArgumentList ($azProfile)
    $token = $profileClient.AcquireAccessToken($azContext.Subscription.TenantId)
    $authHeader = @{
        'Content-Type'  = 'application/json'
        'Authorization' = 'Bearer ' + $token.AccessToken
    }
    #endregion

    #region Creating the Runtime Environment
    $AutomationAccount = $Runbook | Get-AzAutomationAccount
    $Body = @{
        Properties = @{
            runtimeEnvironment = $RuntimeEnvironment
        }
    }

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Setting the '$RuntimeEnvironment' Runtime Environment to the '$($Runbook.Name)' Runbook ..."
    $URI = "https://management.azure.com/subscriptions/$($AutomationAccount.SubscriptionId)/resourceGroups/$($AutomationAccount.ResourceGroupName)/providers/Microsoft.Automation/automationAccounts/$($AutomationAccount.AutomationAccountName)/runbooks/$($Runbook.Name)?api-version=$API"
    try {
        # Invoke the REST API
        $Response = Invoke-RestMethod -Method PATCH -Headers $authHeader -ContentType "application/json" -Body $($Body | ConvertTo-Json -Depth 100) -Uri $URI -ErrorVariable ResponseError
        Write-Verbose -Message "`$Response: $($Response | Select-Object -Property * | Out-String)"
    }
    catch [System.Net.WebException] {   
        # Dig into the exception to get the Response details.
        # Note that value__ is not a typo.
        Write-Warning -Message "StatusCode: $($_.Exception.Response.StatusCode.value__ )"
        Write-Warning -Message "StatusDescription: $($_.Exception.Response.StatusDescription)"
        $respStream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($respStream)
        $Response = $reader.ReadToEnd() | ConvertFrom-Json
        if (-not([string]::IsNullOrEmpty($Response.message))) {
            Write-Warning -Message $Response.message
        }
    }
    finally {
    }
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}
#endregion

Clear-Host
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
#Getting the current directory (where this script file resides)
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir 

#region Defining variables 
#region Building an Hashtable to get the shortname of every Azure location based on a JSON file on the Github repository of the Azure Naming Tool
$AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
$ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
$shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
#endregion

#region Building an Hashtable to get the shortname of every Azure resource based on a JSON file on the Github repository of the Azure Naming Tool
$Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
$ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
#endregion

# Login to your Azure subscription.
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount
    Get-AzSubscription | Out-GridView -OutputMode Single -Title "Select your Azure Subscription" | Select-AzSubscription
    #$Subscription = Get-AzSubscription -SubscriptionName $SubscriptionName -ErrorAction Ignore
    #Select-AzSubscription -SubscriptionName $SubscriptionName | Select-Object -Property *
}

$Location = "CentralUS"
$LocationShortName = $shortNameHT[$Location].shortName
#Naming convention based on https://github.com/microsoft/CloudAdoptionFramework/tree/master/ready/AzNamingTool
$AzureVMNameMaxLength = $ResourceTypeShortNameHT["Compute/virtualMachines"].lengthMax
$LocationShortName = $shortNameHT[$Location].shortName
#Naming convention based on https://github.com/microsoft/CloudAdoptionFramework/tree/master/ready/AzNamingTool
$AccountResourceGroupPrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
$KeyVaultPrefix = $ResourceTypeShortNameHT["KeyVault/vaults"].ShortName
$RunBookPrefix = $ResourceTypeShortNameHT["Automation/automationAccounts/runbooks"].ShortName
$AutomationAccountPrefix = $ResourceTypeShortNameHT["Automation/automationAccounts"].ShortName

$Project = "azlocal"
$Role = "avd"
$DigitNumber = 3
$Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))


$AutomationAccountResourceGroupName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $AccountResourceGroupPrefix, $Project, $Role, $LocationShortName, $Instance                       
$AutomationAccountName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $AutomationAccountPrefix, $Project, $Role, $LocationShortName, $Instance                       
$SubscriptionId = $((Get-AzContext).Subscription.Id)
$TimeStamp = Get-Date -Format 'yyyyMMddHHmmss'
#endregion

#region Resource Group Setup
$AutomationAccountResourceGroup = Get-AzResourceGroup -Name $AutomationAccountResourceGroupName -ErrorAction Ignore 
if ($AutomationAccountResourceGroup) {
    #Step 0: Remove previously existing Azure Resource Group with the same name
    $AutomationAccountResourceGroup | Remove-AzResourceGroup -Force -Verbose
}
Write-Verbose "`$AutomationAccountResourceGroupName: $AutomationAccountResourceGroupName"
Write-Verbose "`$AutomationAccountName: $AutomationAccountName"


#Step 1: Create Azure Resource Group
# Create Resource Groups
$AutomationAccountResourceGroup = New-AzResourceGroup -Name $AutomationAccountResourceGroupName -Location $Location -Force
#endregion

#region Automation Account Setup
$AutomationAccount = New-AzAutomationAccount -Name $AutomationAccountName -Location $Location -ResourceGroupName $AutomationAccountResourceGroupName -AssignSystemIdentity
$RuntimeEnvironment = "PowerShell-76-AvdAzLocal" 
$AutomationAccount | New-AzAPIAutomationAccountRuntimeEnvironment -RuntimeEnvironment $RuntimeEnvironment -Verbose
#endregion

#region New-AVDAzureLocalDeploymentRunBook
#region Schedule Setup
#region Azure Virtual Machine - Daily Start
$TimeZone = ([System.TimeZoneInfo]::Local).Id
# Run at the next full hour, at least 5 minutes into the future (a minimum required by Azure)
$StartTime = (Get-Date -Minute 0 -Second 0 -Millisecond 0).AddHours(1)
if ($StartTime -lt (Get-Date).AddMinutes(6)) { 
    $StartTime = $StartTime.AddHours(1)
}
$Schedule = New-AzAutomationSchedule -AutomationAccountName $AutomationAccount.AutomationAccountName -Name "Azure Virtual Desktop - Personal Session Host Creation - Hourly Start" -StartTime $StartTime -HourInterval 1 -ResourceGroupName $AutomationAccountResourceGroupName  -TimeZone $TimeZone
#endregion 
#endregion

#region RunBook Setup
$RunbookName = "{0}-AVDAzureLocalDeploymentRunBook" -f $RunBookPrefix
#$Runbook = New-AzAutomationRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -Name $RunbookName -ResourceGroupName $AutomationAccountResourceGroupName -Type PowerShell
# Publish the runbook
#Publish-AzAutomationRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -Name $RunbookName -ResourceGroupName $AutomationAccountResourceGroupName

$Runbook = New-AzAPIAutomationPowerShellRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -runbookName $RunBookName -ResourceGroupName $AutomationAccountResourceGroupName -Location $Location -RunBookPowerShellScriptURI "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/master/Azure/Azure%20Automation%20Account/Azure%20Virtual%20Virtual%20Desktop/Azure%20Local/AVDAzureLocalDeploymentRunBook.ps1" -Description "PowerShell Azure Automation Runbook for Creating AVD Personal Session Hosts" -Verbose 
$Runbook | Set-AzAPIAutomationRunbookRuntimeEnvironment -RuntimeEnvironment $RuntimeEnvironment
#endregion 


#region Parameters
#region Select an existing LocalBox lab
$AutomationAccountResourceGroupNamePattern = "rg-az-local-*"
$AzLocalResourceGroup = Get-AzResourceGroup -ResourceGroupName $AutomationAccountResourceGroupNamePattern
if ($AzLocalResourceGroup.Count -gt 1) {
    $AzLocalResourceGroupData = $AzLocalResourceGroup | Out-GridView -OutputMode Single | Select-Object -Property ResourceGroupName, Location, @{Name = "Succeeded"; Expression = { $true } }
}
else {
    $AzLocalResourceGroupData = $AzLocalResourceGroup | Select-Object -Property ResourceGroupName, ResourceId, Location, @{Name = "Succeeded"; Expression = { $true } }
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzLocalResourceGroupData:`r`n$($AzLocalResourceGroupData | Out-String)"
#$AutomationAccountResourceGroupName = $AzLocalResourceGroupData.ResourceGroupName
$LogicalNetworkName = "localbox-vm-lnet-vlan200"
$LogicalNetwork = Get-AzStackHCIVMLogicalNetwork -ResourceGroupName $AzLocalResourceGroupData.ResourceGroupName -Name $LogicalNetworkName -ErrorAction Ignore
if ($null -eq $LogicalNetwork) {
    throw "No '$LogicalNetworkName' Logical Network found in a '$AutomationAccountResourceGroupNamePattern' ResourceGroup"
}
#endregion

#region KeyVault Management
$KeyVaultNamePattern = "{0}azlocalvm" -f $KeyVaultPrefix
$KeyVault = Get-AzKeyVault -VaultName "$KeyVaultNamePattern*" | Sort-Object -Property VaultName | Select-Object -First 1
if ($KeyVault) {
    $VMResourceGroupName = $KeyVault.ResourceGroupName
    $KeyVaultName = $KeyVault.VaultName
    $VMResourceGroup = Get-AzResourceGroup -Name $VMResourceGroupName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] We are going to reuse the '$KeyVaultName' KeyVault ..."
}
else {
    throw "No '$KeyVaultNamePattern' KeyVault found"
}
#endregion

#region HostPool Management
$HostPoolNamePattern = "avdhp-*-ei-azlocal-demo-*"
$HostPool = Get-AzWvdHostPool | Where-Object -FilterScript { $_.Name -like $HostPoolNamePattern }
if ($HostPool.Count -gt 1) {
    $HostPool = $HostPool | Out-GridView -OutputMode Single
}
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HostPool:`r`n$($HostPool | Out-String)"
if ($null -eq $HostPool) {
    throw "No HostPool found in a '$HostPoolNamePattern' ResourceGroup"
}
#endregion

#region Image Management
$SuccessfulImages = Get-AzStackHCIVMImage -ResourceGroupName $AzLocalResourceGroupData.ResourceGroupName | Where-Object -FilterScript { $_.ProvisioningState -eq "Succeeded" }
#$ImageId = $SuccessfulImages.Id | Out-GridView -OutputMode Single
$ImageId = $SuccessfulImages.Id | Get-Random
Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ImageId: $ImageId"
if ([string]::IsNullOrEmpty($ImageId)) {
    throw "No Successful Images found in a '$($AzLocalResourceGroupData.ResourceGroupName)' ResourceGroup"
}
#endregion
#endregion


# Link the schedule to the runbook
$Parameters = @{
    LimitVMNb        = $LimitVMNb
    FreeVMNb         = $FreeVMNb
    HostPoolId       = $HostPool.Id 
    CustomLocationId = $LogicalNetwork.ExtendedLocationName 
    LogicalNetworkId = $LogicalNetwork.Id 
    ImageId          = $ImageId 
    KeyVaultId       = $KeyVault.ResourceId 
    ResourceGroupId  = $VMResourceGroup.ResourceId 
    SecurityType     = $SecurityType
    VmMemoryInMB     = $VMMemoryInMB
    VmProcessor      = $VMProcessor
}
$Params = @{
    AutomationAccountName = $AutomationAccount.AutomationAccountName
    ResourceGroupName     = $AutomationAccount.ResourceGroupName
    Name                  = $RunbookName 
}
Register-AzAutomationScheduledRunbook @Params -ScheduleName $Schedule.Name -Parameters $Parameters
#endregion

#region RBAC Assignments
#region Automation Account System Assigned Identity
$RoleAssignments = @(
    [PSCustomObject]@{RoleDefinitionName = "Azure Stack HCI VM Contributor"; Scope = @($VMResourceGroup.ResourceId, $AzLocalResourceGroupData.ResourceId) }
    [PSCustomObject]@{RoleDefinitionName = "Azure Connected Machine Resource Administrator"; Scope = @($VMResourceGroup.ResourceId) }
    [PSCustomObject]@{RoleDefinitionName = "Desktop Virtualization Host Pool Contributor"; Scope = @($HostPool.Id) }
    [PSCustomObject]@{RoleDefinitionName = "Reader"; Scope = @($KeyVault.ResourceId) }
    [PSCustomObject]@{RoleDefinitionName = "Key Vault Secrets User"; Scope = @($KeyVault.ResourceId) }
    
)

foreach ($RoleAssignment in $RoleAssignments) {
    $RoleDefinition = Get-AzRoleDefinition -Name $RoleAssignment.RoleDefinitionName
    foreach ($Scope in $RoleAssignment.Scope) {
        $Parameters = @{
            ObjectId           = $AutomationAccount.Identity.PrincipalId
            RoleDefinitionName = $RoleDefinition.Name
            Scope              = $Scope
        }
        while (-not(Get-AzRoleAssignment @Parameters)) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' ObjectId on the '$($Parameters.Scope)' scope"
            $AzRoleAssignment = New-AzRoleAssignment @Parameters -ErrorAction Ignore
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzRoleAssignment:`r`n$($AzRoleAssignment | Out-String)"
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
            Start-Sleep -Seconds 30
        }
    }
}
#endregion
#endregion

#region Disabling/Enabling Log Verbose Records 
$Params = @{
    AutomationAccountName = $AutomationAccount.AutomationAccountName
    ResourceGroupName     = $AutomationAccount.ResourceGroupName
    Name                  = $RunbookName 
}
$null = Set-AzAutomationRunbook @Params -LogVerbose $false # <-- Verbose stream
#endregion

break 

#region Test
#Start-Sleep -Seconds 30
#region PowerShell
$Parameters = @{
    LimitVMNb        = $LimitVMNb
    FreeVMNb         = $FreeVMNb
    HostPoolId       = $HostPool.Id 
    CustomLocationId = $LogicalNetwork.ExtendedLocationName 
    LogicalNetworkId = $LogicalNetwork.Id 
    ImageId          = $ImageId 
    KeyVaultId       = $KeyVault.ResourceId 
    ResourceGroupId  = $VMResourceGroup.ResourceId 
    SecurityType     = $SecurityType
    VmMemoryInMB     = $VMMemoryInMB
    VmProcessor      = $VMProcessor
}
$Params = @{
    AutomationAccountName = $AutomationAccount.AutomationAccountName
    ResourceGroupName     = $AutomationAccount.ResourceGroupName
    Name                  = $RunbookName 
}
$Result = Start-AzAutomationRunbook @Params -Parameters $Parameters

$Params = @{
    AutomationAccountName = $AutomationAccount.AutomationAccountName
    ResourceGroupName     = $AutomationAccount.ResourceGroupName
    Id                    = $Result.JobId
}

While ((Get-AzAutomationJob @Params).Status -notin @("Completed", "Failed")) {
    Start-Sleep -Seconds 30
}

#All outputs except Verbose
(Get-AzAutomationJobOutput @Params | Where-Object -FilterScript { $_.Type -ne "Verbose" }).Summary
#All useful Verbose outputs
#(Get-AzAutomationJobOutput @Params | Where-Object -FilterScript { ($_.Type -eq "Verbose") -and ($_.Summary -notmatch "^Importing|^Exporting|^Loading module")}).Summary
#endregion
#endregion
