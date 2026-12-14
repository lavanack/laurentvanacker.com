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
#requires -Version 5 -Modules Az.Automation, Az.Resources

<#
.SYNOPSIS
Deploys and schedules the SetSSDDisk Azure Automation runbook.

.DESCRIPTION
Creates a resource group and an Automation account with a system-assigned managed
identity in East US. Resource names use Azure Naming Tool abbreviations and a
random three-digit suffix. Grants the identity the Virtual Machine Contributor
role at subscription scope, publishes SetSSDDiskRunBook.ps1 from GitHub, and links
it to a schedule running every day at 04:00 in the local computer's time zone.

The published runbook converts Standard HDD managed disks attached to deallocated
VMs to Standard SSD by default, with target SKU overrides supplied by VM tags.
The source is downloaded from the repository's master branch, not the local file.

WARNING: If a resource group with the generated name already exists, this script
deletes it and all its resources without confirmation before recreating it.

.EXAMPLE
Connect-AzAccount
Set-AzContext -Subscription '<subscription-id>'
.\New-SetSSDDiskRunBook.ps1 -Verbose

Deploys to the selected subscription using the settings defined in the script
and displays verbose deployment messages. Review those settings before running.

.INPUTS
None. This script does not accept pipeline input or script-specific parameters.

.OUTPUTS
System.Object
Emits Azure cmdlet results, including the role assignment and schedule binding.

.NOTES
Requires Az.Accounts, Az.Automation, and Az.Resources. Authenticate and select the
intended subscription before running: location discovery precedes the login loop.
The caller needs permission to manage resource groups and Automation resources
and to create subscription-level role assignments.

Requires HTTPS access to Azure Resource Manager and raw.githubusercontent.com
for naming data and runbook source. The Automation runtime must have Az.Accounts,
Az.Resources, and Az.Compute available for the published runbook.

The script changes the current directory to its own directory. Deployment is not
transactional; failures can leave resources or role assignments in place.

.LINK
https://learn.microsoft.com/en-us/azure/automation/learn/powershell-runbook-managed-identity
#>
[CmdletBinding()]
param
(
)

#region Function definitions
function Get-AzAPIAutomationRunbookDefinition {
    <#
    .SYNOPSIS
    Retrieves the published source content of an Automation runbook.

    .DESCRIPTION
    Calls the Azure Automation Runbook Get Content REST API in the subscription
    selected by Get-AzContext. Uses the current Azure profile to acquire a token.

    .PARAMETER ResourceGroupName
    Name of the resource group containing the Automation account.

    .PARAMETER AutomationAccountName
    Name of the Automation account containing the runbook.

    .PARAMETER RunbookName
    Name of the published runbook whose source content is requested.

    .EXAMPLE
    Get-AzAPIAutomationRunbookDefinition -ResourceGroupName 'rg-automation' -AutomationAccountName 'aa-automation' -RunbookName 'runbk-SetSSDDisk'

    Retrieves the published runbook content using the current Azure context.

    .OUTPUTS
    System.String
    On success, returns the published source content. A caught WebException
    writes warnings and returns the parsed JSON error response instead.

    .LINK
    https://learn.microsoft.com/en-us/rest/api/automation/runbook/get-content?view=rest-automation-2023-11-01
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$ResourceGroupName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$AutomationAccountName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunbookName
    )
    #region Azure Context
    # Acquire a Resource Manager token from the authenticated Azure context.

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
        $Response = Invoke-RestMethod -Method GET -Headers $authHeader -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
    }
    catch [System.Net.WebException] {   
        # Report HTTP details and parse the Azure error body; value__ is the enum's numeric value.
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

function Get-AzAPIAutomationRunbook {
    <#
    .SYNOPSIS
    Retrieves an Automation runbook's metadata.

    .DESCRIPTION
    Calls the Azure Automation Runbook Get REST API in the subscription selected
    by Get-AzContext. Returns metadata and properties, not the script content.

    .PARAMETER ResourceGroupName
    Name of the resource group containing the Automation account.

    .PARAMETER AutomationAccountName
    Name of the Automation account containing the runbook.

    .PARAMETER RunbookName
    Name of the runbook whose metadata is requested.

    .EXAMPLE
    Get-AzAPIAutomationRunbook -ResourceGroupName 'rg-automation' -AutomationAccountName 'aa-automation' -RunbookName 'runbk-SetSSDDisk'

    Retrieves the runbook metadata using the current authenticated Azure context.

    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns the deserialized REST response. A caught WebException writes warnings
    and returns the parsed JSON error response instead of runbook metadata.

    .LINK
    https://learn.microsoft.com/en-us/rest/api/automation/runbook/get?view=rest-automation-2023-11-01
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$ResourceGroupName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$AutomationAccountName,
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$RunbookName
    )
    #region Azure Context
    # Acquire a Resource Manager token from the authenticated Azure context.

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
        $Response = Invoke-RestMethod -Method GET -Headers $authHeader -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
    }
    catch [System.Net.WebException] {   
        # Report HTTP details and parse the Azure error body; value__ is the enum's numeric value.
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

function New-AzAPIAutomationPowerShellRunbook {
    <#
    .SYNOPSIS
    Creates or updates and publishes a PowerShell Automation runbook from a URI.

    .DESCRIPTION
    Downloads the source to calculate its SHA256 hash, then submits a publish
    content link to the Azure Automation Runbook Create Or Update REST API.
    Uses the current authenticated Azure context and an existing Automation
    account. Verbose and progress logging are disabled on the runbook resource.

    .PARAMETER ResourceGroupName
    Name of the resource group containing the existing Automation account.

    .PARAMETER AutomationAccountName
    Name of the Automation account in which to publish the runbook.

    .PARAMETER RunbookName
    Name of the runbook to create or update. Existing content can be replaced.

    .PARAMETER Location
    Azure region for the runbook resource, matching the Automation account.

    .PARAMETER RunBookPowerShellScriptURI
    URI of the PowerShell source, accessible to both this process and Azure
    Automation. The content must remain unchanged between hashing and publishing.

    .PARAMETER Description
    Description stored on the runbook resource.

    .EXAMPLE
    New-AzAPIAutomationPowerShellRunbook -ResourceGroupName 'rg-automation' -AutomationAccountName 'aa-automation' -RunbookName 'runbk-SetSSDDisk' -Location 'eastus' -RunBookPowerShellScriptURI 'https://raw.githubusercontent.com/lavanack/laurentvanacker.com/refs/heads/master/Azure/Azure%20Automation%20Account/Azure%20Disk/SetSSDDiskRunBook.ps1' -Description 'Converts eligible Standard HDD disks to SSD.'

    Publishes the hosted script to an existing Automation account.

    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns the deserialized REST response. A caught WebException writes warnings
    and returns the parsed JSON error response instead of runbook metadata.

    .LINK
    https://learn.microsoft.com/en-us/rest/api/automation/runbook/create-or-update?view=rest-automation-2023-11-01
    #>
    [CmdletBinding()]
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
    # Acquire a Resource Manager token from the authenticated Azure context.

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
        $Response = Invoke-RestMethod -Method PUT -Headers $authHeader -Body $($Body | ConvertTo-Json -Depth 100) -ContentType "application/json" -Uri $URI -ErrorVariable ResponseError
    }
    catch [System.Net.WebException] {   
        # Report HTTP details and parse the Azure error body; value__ is the enum's numeric value.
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
#endregion

Clear-Host
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve paths relative to this script rather than the caller's directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir 

#region Defining variables 
#region Map Azure location names to Azure Naming Tool abbreviations
$AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
$ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
$shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
#endregion

#region Load resource type abbreviations from Azure Naming Tool
$Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
$ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -in @('', 'Windows') } | Select-Object -Property resource, shortName, lengthMax | Group-Object -Property resource -AsHashTable -AsString
#endregion

# Prompt for authentication if no access token is available.
While (-not(Get-AzAccessToken -ErrorAction Ignore)) {
    Connect-AzAccount
}

$Location = "EastUS"
$LocationShortName = $shortNameHT[$Location].shortName
# Resource name prefixes come from https://github.com/mspnp/AzureNamingTool.
<#
$RunBookPrefix = "runbk"
$ResourceGroupPrefix = "rg"
$AutomationAccountPrefix = "aa"
#>
$ResourceGroupPrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
$RunBookPrefix = $ResourceTypeShortNameHT["Automation/automationAccounts/runbooks"].ShortName
$AutomationAccountPrefix = $ResourceTypeShortNameHT["Automation/automationAccounts"].ShortName

$Project = "automation"
$Role = "disk"
$DigitNumber = 3
#$Instance = 2
$Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))

$ResourceGroupName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $ResourceGroupPrefix, $Project, $Role, $LocationShortName, $Instance                       
$AutomationAccountName = "{0}-{1}-{2}-{3}-{4:D$DigitNumber}" -f $AutomationAccountPrefix, $Project, $Role, $LocationShortName, $Instance                       
$SubscriptionId = $((Get-AzContext).Subscription.Id)
$TimeStamp = Get-Date -Format 'yyyyMMddHHmmss'
#endregion

#region Resource Group Setup
$ResourceGroup = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction Ignore 
if ($ResourceGroup) {
    # WARNING: Delete the matching resource group and all its resources without confirmation.
    $ResourceGroup | Remove-AzResourceGroup -Force -Verbose
}
Write-Verbose "`$ResourceGroupName: $ResourceGroupName"
Write-Verbose "`$AutomationAccountName: $AutomationAccountName"


# Create the resource group and an Automation account with a system-assigned identity.
$ResourceGroup = New-AzResourceGroup -Name $ResourceGroupName -Location $Location -Force
$AutomationAccount = New-AzAutomationAccount -Name $AutomationAccountName -Location $Location -ResourceGroupName $ResourceGroupName -AssignSystemIdentity
#endregion

#region RBAC Assignment
# Allow time for the new managed identity to become available before assigning RBAC.
Start-Sleep -Seconds 30
#region 'Virtual Machine Contributor' RBAC Assignment
Write-Verbose -Message "Assigning the 'Virtual Machine Contributor' RBAC role to Automation Account Managed System Identity ..."
New-AzRoleAssignment -ObjectId $AutomationAccount.Identity.PrincipalId -RoleDefinitionName 'Virtual Machine Contributor' -Scope "/subscriptions/$SubscriptionId"
#endregion
#endregion

#region New-SetSSDDiskRunBook
#region Schedule Setup
#region Schedule every day at 04:00 in the local computer's time zone
$TimeZone = ([System.TimeZoneInfo]::Local).Id
$StartTime = Get-Date "04:00:00"
if ($(Get-Date) -gt $StartTime) {
    $StartTime = $StartTime.AddDays(1)
}
$Schedule = New-AzAutomationSchedule -AutomationAccountName $AutomationAccount.AutomationAccountName -Name "Azure Disk - Set Configuration" -StartTime $StartTime -WeekInterval 1 -DaysOfWeek "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" -ResourceGroupName $ResourceGroupName  -TimeZone $TimeZone
#endregion 
#endregion

#region RunBook Setup
$RunBookName = "{0}-SetSSDDisk" -f $RunBookPrefix
#$Runbook = New-AzAutomationRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -Name $RunBookName -ResourceGroupName $ResourceGroupName -Type PowerShell
# Alternative publishing command for a runbook created with New-AzAutomationRunbook:
#Publish-AzAutomationRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -Name $RunBookName -ResourceGroupName $ResourceGroupName

# Publish the remote master-branch source, not the adjacent local script.
$Runbook = New-AzAPIAutomationPowerShellRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -runbookName $RunBookName -ResourceGroupName $ResourceGroupName -Location $Location -RunBookPowerShellScriptURI "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/refs/heads/master/Azure/Azure%20Automation%20Account/Azure%20Disk/SetSSDDiskRunBook.ps1" -Description "PowerShell Azure Automation Runbook for Setting Azure Disk Configuration" -Verbose 

#endregion

# Link the schedule to the runbook
Register-AzAutomationScheduledRunbook -AutomationAccountName $AutomationAccount.AutomationAccountName -Name $RunBookName -ScheduleName $Schedule.Name -ResourceGroupName $ResourceGroupName
#endregion
