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

#requires -Version 5 #-Modules Az.Accounts

[CmdletBinding(PositionalBinding = $false)]
param
(
)

#region Function definitions
function New-AzAVDSREAgent {
    [CmdletBinding(PositionalBinding = $false)]
    param
    (
        [Parameter(Mandatory = $true)]
        [ValidateScript({ $_ -in (Get-AzLocation).Location })]
        [string]$Location,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[\w().-]+$')]
        [string[]]$TargetResourceGroupName,

        [ValidateSet('MicrosoftFoundry', 'Anthropic')]
        [string]$ModelProvider = 'MicrosoftFoundry',

        [ValidateRange(1, 2147483647)]
        [int]$MonthlyAgentUnitLimit = 10000,

        [ValidateRange(1, 120)]
        [int]$TimeoutMinutes = 30,

        [string]$ApiVersion = '2025-05-01-preview'
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Building an Hashtable to get the shortname of every Azure location based on a JSON file on the Github repository of the Azure Naming Tool
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Building an Hashtable to get the prefix of every Azure resource type based on a JSON file on the Github repository of the Azure Naming Tool
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Resource Naming
    $LocationShortName = $shortNameHT[$Location].shortName
    #Naming convention based on https://github.com/microsoft/CloudAdoptionFramework/tree/master/ready/AzNamingTool
    $ResourceGroupNamePrefix = $ResourceTypeShortNameHT["Resources/resourcegroups"].ShortName
    $LogAnalyticsWorkspaceNamePrefix = $ResourceTypeShortNameHT["OperationalInsights/workspaces"].ShortName
    $ApplicationInsightsNamePrefix = $ResourceTypeShortNameHT["Insights/components"].ShortName

    $AzureSREAgentNamePrefix = "sre"
    $DigitNumber = 3
    Do {
        $Instance = Get-Random -Minimum 0 -Maximum $([long]([Math]::Pow(10, $DigitNumber)))
        $ResourceGroupName = "{0}-sreagent-avd-poc-{1}-{2:D3}" -f $ResourceGroupNamePrefix, $LocationShortName, $Instance
        $AzureSREAgentName = "{0}-avd-poc-{1}-{2:D3}" -f $AzureSREAgentNamePrefix, $LocationShortName, $Instance
    } while ((Get-AzResourceGroup -ResourceGroupName $ResourceGroupName -ErrorAction Ignore) -or (Get-AzResource -ResourceGroupName $ResourceGroupName -Name $AzureSREAgentName -ErrorAction Ignore))
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupName: $ResourceGroupName"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentName: $AzureSREAgentName"
    #endregion 

    #region Variables
    $SubscriptionId = (Get-AzContext).Subscription.Id
    $SubscriptionScope = "/subscriptions/{0}" -f $SubscriptionId
    $ResourceGroupScope = "{0}/resourceGroups/{1}" -f $SubscriptionScope, $ResourceGroupName
    $AzureSREAgentId = "{0}/providers/Microsoft.App/agents/{1}" -f $ResourceGroupScope, $AzureSREAgentName
    $AzureSREAgentPath = "${AzureSREAgentId}?api-version=$ApiVersion"
    $WorkspaceId = "{0}/providers/Microsoft.OperationalInsights/workspaces/{1}-{2}" -f $ResourceGroupScope, $LogAnalyticsWorkspaceNamePrefix, $AzureSREAgentName
    $AzureSREAgentInsightsId = "{0}/providers/Microsoft.Insights/components/{1}-{2}" -f $ResourceGroupScope, $ApplicationInsightsNamePrefix, $AzureSREAgentName
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SubscriptionScope: $SubscriptionScope"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResourceGroupScope: $ResourceGroupScope"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentId: $AzureSREAgentId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentId: $AzureSREAgentId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$WorkspaceId: $WorkspaceId"
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentInsightsId: $AzureSREAgentInsightsId"
    #endregion 

    #region ResourceGroup
    $ResourceGroup = New-AzResourceGroup -Name $ResourceGroupName -Location $Location -Force
    #endregion

    $TargetResourceGroupNameScopes = foreach ($CurrentTargetResourceGroupName in ($TargetResourceGroupName | Select-Object -Unique)) {
        (Get-AzResourceGroup -Name $CurrentTargetResourceGroupName).ResourceId
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TargetResourceGroupNameScopes:`r`n$($TargetResourceGroupNameScopes | Out-String)"

    #region SRE Agent Log Analytics Workspace
    $Parameters = @{
        ResourceId = $WorkspaceId
        Location   = $Location
        Force      = $true
        ApiVersion = '2023-09-01'
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"
    $AzureSREAgentLAW = New-AzResource @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentLAW:`r`n$($AzureSREAgentLAW | Out-String)"
    #endregion

    #region SRE Agent Insights
    $Properties = @{ 
        Application_Type    = 'web'
        Request_Source      = 'SreAgent'
        WorkspaceResourceId = $WorkspaceId 
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Properties:`r`n$($Properties | Out-String)"
    $Parameters = @{
        ResourceId = $AzureSREAgentInsightsId
        Location   = $Location
        Force      = $true
        Properties = $Properties
        Kind       = 'web'
        ApiVersion = '2020-02-02'
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"
    $AzureSREAgentInsights = New-AzResource @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgentInsights:`r`n$($AzureSREAgentInsights | Out-String)"
    #endregion

    #region Azure SRE Agent 
    $Body = @{
        location   = $Location
        identity   = @{
            <#
            type = 'SystemAssigned, UserAssigned'
            userAssignedIdentities = @{ $AzureSREAgentIdentityId = @{} }
            #>
            type = 'SystemAssigned'
        }
        properties = @{
            knowledgeGraphConfiguration     = @{ identity = "system"; managedResources = @($TargetResourceGroupNameScopes) }
            actionConfiguration             = @{ identity = "system"; accessLevel = 'Low'; mode = 'Review' }
            logConfiguration                = @{
                applicationInsightsConfiguration = @{
                    appId                         = $AzureSREAgentInsights.Properties.AppId
                    connectionString              = $AzureSREAgentInsights.Properties.ConnectionString
                    applicationInsightsResourceId = $AzureSREAgentInsightsId
                }
            }
            upgradeChannel                  = 'Stable'
            monthlyAgentUnitLimit           = $MonthlyAgentUnitLimit
            defaultModel                    = @{ provider = $ModelProvider; name = 'Automatic' }
            incidentManagementConfiguration = @{
                type = "AzMonitor"
            }        
        }
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Body:`r`n$($Body | Out-String)"
    $Result = Invoke-AzRestMethod -Method PUT -Path $AzureSREAgentPath -Payload ($body | ConvertTo-Json -Depth 15 -Compress)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"
    $Deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Deadline:`r`n$($Deadline | Out-String)"
    Do {
        $AzureSREAgent = (Invoke-AzRestMethod -Method GET -Path $AzureSREAgentPath).Content | ConvertFrom-Json
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgent:`r`n$($AzureSREAgent | Out-String)"
        $ProvisioningState = $AzureSREAgent.properties.provisioningState
        if ($ProvisioningState -eq 'Succeeded') { break }
        if ($ProvisioningState -in @('Failed', 'Canceled', 'Cancelled', 'Deleting')) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw "Agent creation interrupted ($ProvisioningState). Details : $($AzureSREAgent.properties | ConvertTo-Json -Depth 15 -Compress)"
        }
        if ((Get-Date) -ge $Deadline) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw "Timed out for $AzureSREAgentId (state: $ProvisioningState). Creation may continue in Azure."
        }
        Start-Sleep -Seconds 10
    } while ($true)
    #endregion

    #region RBAC Assignments

    #region Azure SRE Agent System Assigned Identity
    #If UAMI : https://learn.microsoft.com/en-us/azure/sre-agent/permissions#preconfigured-roles-always-assigned
    $ReaderRole = Get-AzRoleDefinition -Name "Reader"
    $MonitoringReaderRole = Get-AzRoleDefinition -Name "Monitoring Reader"
    $LogAnalyticsReaderRole = Get-AzRoleDefinition -Name "Log Analytics Reader" 
    foreach ($TargetResourceGroupNameScope in $TargetResourceGroupNameScopes) {
        foreach ($Role in $ReaderRole, $MonitoringReaderRole, $LogAnalyticsReaderRole) {
            $Parameters = @{
                ObjectId           = $AzureSREAgent.Identity.principalId
                RoleDefinitionName = $Role.Name
                Scope              = $TargetResourceGroupNameScope
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"
            while (-not(Get-AzRoleAssignment @Parameters)) {
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.ObjectId)' ObjectId on the '$($Parameters.Scope)' scope"
                $RoleAssignment = New-AzRoleAssignment @Parameters -ObjectType 'ServicePrincipal'
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
                Start-Sleep -Seconds 30
            }
        }
    }
    #endregion

    #region MySelf
    $SREAgentAdministratorRole = Get-AzRoleDefinition -Name "SRE Agent Administrator"
    $Parameters = @{
        SignInName         = (Get-AzContext).Account.Id
        RoleDefinitionName = $SREAgentAdministratorRole.Name
        Scope              = $AzureSREAgentId
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"
    while (-not(Get-AzRoleAssignment @Parameters)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Assigning the '$($Parameters.RoleDefinitionName)' RBAC role to the '$($Parameters.SignInName)' Identity on the '$($Parameters.Scope)' scope"
        $RoleAssignment = New-AzRoleAssignment @Parameters -ObjectType 'User'
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RoleAssignment:`r`n$($RoleAssignment | Out-String)"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Sleeping 30 seconds"
        Start-Sleep -Seconds 30
    }
    #endregion
    #endregion


    [PSCustomObject] @{
        AgentId           = $AzureSREAgentId
        PortalUrl         = "https://sre.azure.com/agents/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/agents/{2}" -f $SubscriptionId, $ResourceGroupName, $AzureSREAgentName
        AgentEndpoint     = $AzureSREAgent.properties.agentEndpoint
        ManagedIdentityId = $AzureSREAgent.Identity.principalId
        ProvisioningState = $ProvisioningState
    }
}

function Import-AzAVDSREAgentKnowledgeBase {
    [CmdletBinding(PositionalBinding = $false)]
    param(
        [Parameter(Mandatory = $true)]
        [string] $AgentResourceId, 
        [string]$ApiVersion = '2025-05-01-preview',
        [ValidateScript({ Test-Path -Path $_ -PathType Container })]
        [string]$KnowledgeFolder
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Get SRE Agent
    $Parameters = @{
        Method = "GET"
        Path   = "${AgentResourceId}?api-version=$ApiVersion"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters: $($Parameters | Out-String)"
    $Response = Invoke-AzRestMethod @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Response: $($Response | Out-String)"

    if ($Response.StatusCode -ne 200) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"
        throw "Unable to retrieve SRE Agent: $($Response.Content)"
    }
    $AzureSREAgent = $Response.Content | ConvertFrom-Json
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgent: $($AzureSREAgent | Out-String)"
    $AgentEndpoint = $AzureSREAgent.properties.agentEndpoint
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AgentEndpoint: $AgentEndpoint"
    if ([string]::IsNullOrWhiteSpace($AgentEndpoint)) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        throw "Unable to retrieve the SRE Agent endpoint."
    }
    $AgentEndpoint = $AgentEndpoint.TrimEnd("/")
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AgentEndpoint: $AgentEndpoint"
    if (([uri]$AgentEndpoint).Scheme -ne "https" -or ([uri]$AgentEndpoint).Host -notlike "*.azuresre.ai") {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        throw "Unexpected SRE Agent endpoint: $AgentEndpoint"
    }
    #endregion

    #region Get Knowledge Files
    if ([string]::IsNullOrWhiteSpace($KnowledgeFolder)) {
        $KnowledgeFolder = Join-Path -Path $PSScriptRoot -ChildPath "Knowledge Base"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KnowledgeFolder: $KnowledgeFolder"
    $KnowledgeFiles = Get-ChildItem -Path $KnowledgeFolder -Filter *.md -File
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KnowledgeFiles: $($KnowledgeFiles | Out-String)"

    foreach ($KnowledgeFile in $KnowledgeFiles) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KnowledgeFile: $KnowledgeFile"
        if ($KnowledgeFile.Length -gt 16MB) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw "File exceeds the 16 MB limit: $($KnowledgeFile.Name)"
        }

        if ($KnowledgeFile.Length -eq 0) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw "File is empty: $($KnowledgeFile.Name)"
        }
    }

    $TotalSize = ($KnowledgeFiles | Measure-Object -Property Length -Sum).Sum
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TotalSize: $TotalSize"

    if ($TotalSize -gt 100MB) {
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
        throw "Total upload size exceeds 100 MB."
    }
    #endregion


    #region Data Plane Authentication
    $Parameters = @{
        ResourceUrl = "https://azuresre.dev"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters: $($Parameters | Out-String)"

    $AccessToken = Get-AzAccessToken @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AccessToken: $($AccessToken | Out-String)"

    # Supports both older and newer Az.Accounts versions.
    if ($AccessToken.Token -is [System.Security.SecureString]) {
        $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AccessToken.Token)
        try {
            $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($BSTR)
        }
        finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
        }
    }
    else {
        $Token = [string]$AccessToken.Token
    }

    $Headers = @{
        Authorization = "Bearer $Token"
        Accept        = "application/json"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Headers: $($Headers | Out-String)"
    #endregion

    #region Initialize HTTP Client
    $HttpClient = New-Object System.Net.Http.HttpClient
    $HttpClient.Timeout = [TimeSpan]::FromMinutes(10)
    $HttpClient.DefaultRequestHeaders.Authorization = (
        New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $Token)
    )
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$HttpClient: $($HttpClient | Out-String)"
    $MultipartContent = New-Object System.Net.Http.MultipartFormDataContent
    $UploadResponse = $null
    #endregion

    #region Upload Knowledge Documents
    try {

        $TriggerIndexingContent = New-Object System.Net.Http.StringContent("true")
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TriggerIndexingContent: $($TriggerIndexingContent | Out-String)"
        $MultipartContent.Add($TriggerIndexingContent, "triggerIndexing")
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$MultipartContent: $($MultipartContent | Out-String)"

        foreach ($KnowledgeFile in $KnowledgeFiles) {
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Preparing file: $($KnowledgeFile.FullName)"
            $FileStream = [System.IO.File]::OpenRead($KnowledgeFile.FullName)
            try {
                $FileContent = New-Object System.Net.Http.StreamContent($FileStream)
            }
            catch {
                $FileStream.Dispose()
                throw
            }

            $FileContent.Headers.ContentType = (New-Object System.Net.Http.Headers.MediaTypeHeaderValue("text/plain"))
            $MultipartContent.Add($FileContent, "files", $KnowledgeFile.Name )
        }
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$MultipartContent: $($MultipartContent | Out-String)"

        $UploadUri = "$AgentEndpoint/api/v1/agentmemory/upload"
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$UploadUri: $UploadUri"

        Write-Host "Uploading knowledge documents..." -ForegroundColor Cyan

        $UploadResponse = $HttpClient.PostAsync($UploadUri, $MultipartContent).GetAwaiter().GetResult()
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$UploadResponse: $($UploadResponse | Out-String)"

        $ResponseContent = $UploadResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResponseContent: $($ResponseContent | Out-String)"

        if (-not $UploadResponse.IsSuccessStatusCode) {
            throw ("Upload failed. HTTP {0} ({1}). Response: {2}" -f [int]$UploadResponse.StatusCode, $UploadResponse.ReasonPhrase, $ResponseContent)
        }
        $UploadResult = $null

        if (-not [string]::IsNullOrWhiteSpace($ResponseContent)) {
            try {
                $UploadResult = $ResponseContent | ConvertFrom-Json
            }
            catch {
                $UploadResult = $ResponseContent
            }
        }
        Write-Host "Upload request completed successfully." -ForegroundColor Green
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$UploadResult: $($UploadResult | Out-String)"
    }
    finally {

        if ($UploadResponse) {
            $UploadResponse.Dispose()
        }

        if ($MultipartContent) {
            $MultipartContent.Dispose()
        }

        if ($HttpClient) {
            $HttpClient.Dispose()
        }
    }
    #endregion

    #region Check Knowledge Status
    $Parameters = @{
        Method          = "GET"
        Uri             = "$AgentEndpoint/api/v1/agentmemory/status"
        Headers         = $Headers
        UseBasicParsing = $true
        ErrorAction     = "Stop"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters: $($Parameters | Out-String)"

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Retrieving knowledge status."
    $KnowledgeStatus = Invoke-RestMethod @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KnowledgeStatus: $($KnowledgeStatus | Out-String)"
    #endregion

    #region Check Indexer Status
    $Parameters = @{
        Method          = "GET"
        Uri             = "$AgentEndpoint/api/v1/agentmemory/indexer-status"
        Headers         = $Headers
        UseBasicParsing = $true
        ErrorAction     = "Stop"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters: $($Parameters | Out-String)"

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Retrieving indexer status."
    $IndexerStatus = Invoke-RestMethod @Parameters
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$IndexerStatus: $($IndexerStatus | Out-String)"
    #endregion

    #region List Knowledge Documents
    $Parameters = @{
        Method          = "GET"
        Uri             = "$AgentEndpoint/api/v1/agentmemory/files"
        Headers         = $Headers
        UseBasicParsing = $true
        ErrorAction     = "Stop"
    }
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters: $($Parameters | Out-String)"

    try {
        $KnowledgeDocuments = Invoke-RestMethod @Parameters
        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$KnowledgeDocuments: $($KnowledgeDocuments | Out-String)"
    }
    catch {
        Write-Warning "Unable to retrieve the knowledge document list."
        Write-Warning $_.Exception.Message
    }
    #endregion

    #region Cleanup
    $Headers.Remove("Authorization")
    Remove-Variable Token, AccessToken -ErrorAction SilentlyContinue
    #endregion

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
}

function Import-AzureSREAgentSkill {
    <#
    .SYNOPSIS
    Creates or updates Azure SRE Agent skills from local Markdown files.
    .DESCRIPTION
    Each file must contain YAML front matter with a name and description.
    These fields support single-line scalars; description also supports
    uniformly indented folded (>) and literal (|) blocks.
    Existing tools, supporting files, and tags are preserved on update. One
    result is returned per file. Use -StopOnError to stop on the first failure.
    .EXAMPLE
    Get-ChildItem -Path .\Skills -Filter SKILL.md -Recurse -File |
        Import-AzureSREAgentSkill -AzureSREAgentId $AgentId
    #>

    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AzureSREAgentId,

        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias("FullName")]
        [ValidateNotNullOrEmpty()]
        [string[]] $SkillFilePath,

        [Parameter()]
        [string] $ApiVersion = "2025-05-01-preview",

        [Parameter()]
        [ValidateRange(1, 60)]
        [int] $MaximumRetryCount = 12,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int] $RetryDelaySeconds = 5,

        [Parameter()]
        [ValidateRange(1, 600)]
        [int] $TimeoutSec = 120,

        [Parameter()]
        [switch] $StopOnError
    )

    begin {

        function ConvertFrom-SkillScalar {
            param([string] $Value, [string] $Field)

            $Value = $Value.Trim()
            if ($Value.StartsWith('"')) {
                try {
                    $Parsed = ConvertFrom-Json -InputObject $Value -ErrorAction Stop
                    if ($Parsed -isnot [string]) { throw "Expected a string." }
                    return $Parsed
                }
                catch {
                    throw "Invalid or unsupported quoted YAML value for '$Field'."
                }
            }
            if ($Value.StartsWith("'")) {
                if ($Value -notmatch "^'((?:[^']|'')*)'(?:[ \t]+#.*)?$") {
                    throw "Invalid quoted YAML value for '$Field'."
                }
                return $Matches[1].Replace("''", "'")
            }
            if ($Value -match '^[\[\]{}&*!|>@`%]' -or $Value -match ':\s') {
                throw "Unsupported YAML value for '$Field'."
            }
            return ($Value -replace '\s+#.*$', '').Trim()
        }

        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

        $ErrorActionPreference = "Stop"

        $Headers = $null
        $Token = $null
        $AccessToken = $null

        $ProcessedCount = 0
        $CreatedCount = 0
        $UpdatedCount = 0
        $UnchangedCount = 0
        $PlannedCount = 0
        $FailedCount = 0

        try {

            #region Retrieve Azure SRE Agent

            $Parameters = @{
                Method      = "GET"
                Path        = "${AzureSREAgentId}?api-version=$ApiVersion"
                ErrorAction = "Stop"
            }

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

            $Response = Invoke-AzRestMethod @Parameters
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Response:`r`n$($Response | Out-String)"

            if ($Response.StatusCode -ne 200) {
                throw "Unable to retrieve Azure SRE Agent: $($Response.Content)"
            }

            $AzureSREAgent = $Response.Content | ConvertFrom-Json
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzureSREAgent:`r`n$($AzureSREAgent | Out-String)"
            $AgentEndpoint = $AzureSREAgent.properties.agentEndpoint
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AgentEndpoint:$AgentEndpoint"

            if ([string]::IsNullOrWhiteSpace($AgentEndpoint)) {
                throw "Azure SRE Agent endpoint not found."
            }

            $AgentEndpoint = $AgentEndpoint.TrimEnd("/")
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AgentEndpoint:$AgentEndpoint"
            $EndpointUri = [uri]$AgentEndpoint
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AgentEndpoint:`r`n$($AgentEndpoint | Out-String)"

            if (-not $EndpointUri.IsAbsoluteUri -or $EndpointUri.Scheme -ne "https" -or $EndpointUri.Host -notlike "*.azuresre.ai") {
                throw "Unexpected Azure SRE Agent endpoint: $AgentEndpoint"
            }
            #endregion

            #region Data Plane Authentication

            $Parameters = @{
                ResourceUrl = "https://azuresre.dev"
                ErrorAction = "Stop"
            }
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

            $AccessToken = Get-AzAccessToken @Parameters

            if ($AccessToken.Token -is [System.Security.SecureString]) {

                $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AccessToken.Token)

                try {
                    $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($BSTR)
                }
                finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
                }
            }
            else {
                $Token = [string]$AccessToken.Token
            }

            if ([string]::IsNullOrWhiteSpace($Token)) {
                throw "Unable to retrieve Azure SRE Agent Data Plane access token."
            }

            $Headers = @{
                Authorization = "Bearer $Token"
                Accept        = "application/json"
            }

            Remove-Variable -Name Token, AccessToken -ErrorAction SilentlyContinue -WhatIf:$false

            #endregion
        }
        catch {

            #region Authentication Cleanup

            if ($Headers) {
                $Headers.Remove("Authorization")
            }

            Remove-Variable -Name Token, AccessToken -ErrorAction SilentlyContinue -WhatIf:$false

            #endregion

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Error: $($_.Exception.Message)"
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw
        }
    }

    process {

        foreach ($CurrentSkillFilePath in $SkillFilePath) {

            $ProcessedCount++

            $Result = $null
            $SkillName = $null
            $Description = $null
            $SkillUri = $null
            $StatusCode = $null
            $ExistingSkill = $null
            $VerifiedSkill = $null
            $SkillFile = $null
            $Operation = $null
            $ErrorMessage = $null

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Processing skill file '$CurrentSkillFilePath'."

            try {

                #region Read Skill File
                if (-not (Test-Path -LiteralPath $CurrentSkillFilePath -PathType Leaf)) {
                    throw "Skill file not found: $CurrentSkillFilePath"
                }

                $SkillFile = Get-Item -LiteralPath $CurrentSkillFilePath
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SkillFile:`r`n$($SkillFile | Out-String)"
                $SkillContent = [System.IO.File]::ReadAllText($SkillFile.FullName, [System.Text.Encoding]::UTF8)
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SkillContent:`r`n$($SkillContent | Out-String)"

                if ([string]::IsNullOrWhiteSpace($SkillContent)) {
                    throw "Skill file is empty: $CurrentSkillFilePath"
                }
                #endregion

                #region Extract YAML Front Matter

                $FrontMatter = [regex]::Match($SkillContent, '(?s)\A\s*---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)')
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$FrontMatter:`r`n$($FrontMatter | Out-String)"

                if (-not $FrontMatter.Success) {
                    throw "YAML front matter not found in '$CurrentSkillFilePath'."
                }

                $YamlContent = $FrontMatter.Groups[1].Value
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$YamlContent: $YamlContent"
                $NameMatches = [regex]::Matches($YamlContent, '(?m)^name:[ \t]*(.*?)[ \t]*\r?$')

                if ($NameMatches.Count -ne 1) {
                    throw "YAML front matter must contain exactly one skill name."
                }

                $SkillName = ConvertFrom-SkillScalar -Value $NameMatches[0].Groups[1].Value -Field "name"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SkillName: $SkillName"

                if ($SkillName -cnotmatch '^[a-z0-9][a-z0-9-]*$') {
                    throw "Invalid skill name: $SkillName"
                }

                $DescriptionMatches = [regex]::Matches($YamlContent, '(?m)^description:[ \t]*(.*?)\r?$')
                if ($DescriptionMatches.Count -ne 1) {
                    throw "YAML front matter must contain exactly one skill description."
                }
                $DescriptionMatch = $DescriptionMatches[0]
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DescriptionMatch:`r`n$($DescriptionMatch | Out-String)"

                $Description = $DescriptionMatch.Groups[1].Value.Trim()
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Description: $Description"

                if ($Description -match '^[>|][+-]?$') {

                    $RemainingYaml = $YamlContent.Substring($DescriptionMatch.Index + $DescriptionMatch.Length).TrimStart("`r", "`n")
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$RemainingYaml: $RemainingYaml"

                    $DescriptionLines = @(
                        foreach ($Line in ($RemainingYaml -split '\r?\n')) {
                            if ($Line -match '^\S') {
                                break
                            }
                            $Line
                        }
                    )
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DescriptionLines:`r`n$($DescriptionLines | Out-String)"

                    $FirstLine = $DescriptionLines | Where-Object { $_ -match '\S' } | Select-Object -First 1
                    if ($FirstLine -notmatch '^( +)\S') {
                        throw "Skill description block must use space indentation."
                    }
                    $Indent = $Matches[1].Length
                    $Lines = @(
                        foreach ($Line in $DescriptionLines) {
                            if ($Line -notmatch '\S') { "" }
                            elseif ($Line -match "^ {$Indent}\S") { $Line.Substring($Indent).TrimEnd() }
                            else { throw "Unsupported indentation in skill description block." }
                        }
                    )

                    if ($Description.StartsWith(">")) {
                        $Description = ""
                        $BlankLines = 0
                        foreach ($Line in $Lines) {
                            if ($Line -eq "") { $BlankLines++; continue }
                            if ($Description.Length -gt 0) {
                                if ($BlankLines -gt 0) { $Description += "`n" * $BlankLines }
                                else { $Description += " " }
                            }
                            $Description += $Line
                            $BlankLines = 0
                        }
                    }
                    else {
                        $Description = ($Lines -join "`n").Trim()
                    }
                }
                else {
                    $Description = ConvertFrom-SkillScalar -Value $Description -Field "description"
                }

                if ([string]::IsNullOrWhiteSpace($Description)) {
                    throw "Skill description is empty."
                }

                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Skill name: $SkillName"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Description: $Description"

                #endregion

                #region Retrieve Existing Skill

                $SkillUri = "$AgentEndpoint/api/v2/extendedAgent/skills/$SkillName"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SkillUri: $SkillUri"

                $Parameters = @{
                    Method             = "GET"
                    Uri                = $SkillUri
                    Headers            = $Headers
                    UseBasicParsing    = $true
                    TimeoutSec         = $TimeoutSec
                    MaximumRedirection = 0
                    ErrorAction        = "Stop"
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

                try {

                    $ExistingSkill = Invoke-RestMethod @Parameters
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ExistingSkill:`r`n$($ExistingSkill | Out-String)"

                    if ($ExistingSkill.name -cne $SkillName -or $ExistingSkill.type -ne "Skill") {
                        throw "Unexpected skill object returned by the API."
                    }
                }
                catch {

                    $GetStatusCode = $null

                    if ($_.Exception.Response) {
                        $GetStatusCode = [int]$_.Exception.Response.StatusCode
                    }

                    if ($GetStatusCode -ne 404) {
                        throw
                    }

                    $ExistingSkill = $null

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Skill '$SkillName' does not exist."
                }

                #endregion

                #region Idempotence Check

                $NormalizedNewContent = ($SkillContent -replace '\r\n?', "`n").TrimEnd("`n")
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$NormalizedNewContent: $NormalizedNewContent"

                if ($ExistingSkill) {

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Skill '$SkillName' already exists."

                    $ExistingContent = [string]$ExistingSkill.properties.skillContent
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ExistingContent: $ExistingContent"
                    $NormalizedExistingContent = ($ExistingContent -replace '\r\n?', "`n").TrimEnd("`n")
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$NormalizedExistingContent: $NormalizedExistingContent"

                    $ContentMatches = $NormalizedExistingContent -ceq $NormalizedNewContent
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ContentMatches: $ContentMatches"
                    $DescriptionMatches = $ExistingSkill.properties.description -ceq $Description
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DescriptionMatches: $DescriptionMatches"

                    if ($ContentMatches -and $DescriptionMatches) {

                        $UnchangedCount++

                        $Result = [PSCustomObject]@{
                            SkillName       = $SkillName
                            Description     = $Description
                            Status          = "Unchanged"
                            StatusCode      = 200
                            Verified        = $true
                            Tools           = @($ExistingSkill.properties.tools)
                            AdditionalFiles = @($ExistingSkill.properties.additionalFiles)
                            Tags            = $ExistingSkill.tags
                            SkillFile       = $SkillFile.FullName
                            Endpoint        = $SkillUri
                            ErrorMessage    = $null
                        }

                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Skill '$SkillName' is already up to date."
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"
                        continue
                    }

                    $Operation = "Update"
                }
                else {
                    $Operation = "Create"
                }

                #endregion

                #region Build Payload

                $SkillProperties = @{
                    name         = $SkillName
                    description  = $Description
                    skillContent = $SkillContent
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$SkillProperties:`r`n$($SkillProperties | Out-String)"

                $Body = @{
                    name       = $SkillName
                    type       = "Skill"
                    properties = $SkillProperties
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Body:`r`n$($Body | Out-String)"

                if ($ExistingSkill) {

                    # Do not overwrite repository-managed or plugin-managed skills.

                    $ExternalSourceProperties = @("sourcePluginInstallation", "sourceCodeRepo", "pluginName", "marketplaceName", "workspacePath")
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ExternalSourceProperties:`r`n$($ExternalSourceProperties | Out-String)"

                    foreach ($PropertyName in $ExternalSourceProperties) {
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$PropertyName: $PropertyName"

                        if ($ExistingSkill.properties.$PropertyName) {
                            throw "Skill '$SkillName' is managed by an external source. Update its original source instead."
                        }
                    }

                    # Preserve existing tools and additional files.

                    foreach ($PropertyName in @("tools", "additionalFiles")) {
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$PropertyName: $PropertyName"
                        $Property = $ExistingSkill.properties.PSObject.Properties[$PropertyName]

                        if ($Property) {
                            $SkillProperties[$PropertyName] = $Property.Value
                        }
                    }

                    # Preserve existing tags.

                    if ($null -ne $ExistingSkill.tags) {
                        $Body.tags = $ExistingSkill.tags
                    }
                }

                $Payload = $Body | ConvertTo-Json -Depth 100 -Compress
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Payload: $Payload"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Payload type: $($Payload.GetType().FullName)"

                #endregion

                #region Create or Update Skill

                if (-not $PSCmdlet.ShouldProcess($SkillName, "$Operation Azure SRE Agent skill")) {

                    $PlannedCount++

                    $Result = [PSCustomObject]@{
                        SkillName       = $SkillName
                        Description     = $Description
                        Status          = "Planned: $Operation"
                        StatusCode      = $null
                        Verified        = $false
                        Tools           = @($ExistingSkill.properties.tools | Where-Object { $null -ne $_ })
                        AdditionalFiles = @($ExistingSkill.properties.additionalFiles | Where-Object { $null -ne $_ })
                        Tags            = if ($ExistingSkill) { $ExistingSkill.tags } else { $null }
                        SkillFile       = $SkillFile.FullName
                        Endpoint        = $SkillUri
                        ErrorMessage    = $null
                    }

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"
                    continue
                }

                $Parameters = @{
                    Method             = "PUT"
                    Uri                = $SkillUri
                    Headers            = $Headers
                    ContentType        = "application/json; charset=utf-8"
                    Body               = [System.Text.Encoding]::UTF8.GetBytes($Payload)
                    UseBasicParsing    = $true
                    TimeoutSec         = $TimeoutSec
                    MaximumRedirection = 0
                    ErrorAction        = "Stop"
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] $Operation skill '$SkillName'."

                try {

                    $Response = Invoke-WebRequest @Parameters
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Response:`r`n$($Response | Out-String)"
                    $StatusCode = [int]$Response.StatusCode

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] HTTP Status: $StatusCode"

                    if ($StatusCode -notin 200, 201, 202) {
                        throw "Unexpected HTTP status: $StatusCode"
                    }
                }
                catch {

                    $ErrorMessage = $_.Exception.Message

                    if ($_.Exception.Response) {
                        $StatusCode = [int]$_.Exception.Response.StatusCode
                    }

                    if ($_.ErrorDetails.Message) {
                        $ErrorMessage = $_.ErrorDetails.Message
                    }
                    elseif ($_.Exception.Response) {

                        try {

                            $ErrorResponse = $_.Exception.Response
                            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ErrorResponse:`r`n$($ErrorResponse | Out-String)"
                            $Stream = $ErrorResponse.GetResponseStream()
                            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Stream:`r`n$($Stream | Out-String)"

                            if ($Stream) {

                                $Reader = New-Object System.IO.StreamReader($Stream)
                                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Reader:`r`n$($Reader | Out-String)"

                                try {

                                    $ResponseBody = $Reader.ReadToEnd()
                                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ResponseBody:`r`n$($ResponseBody | Out-String)"

                                    if (-not [string]::IsNullOrWhiteSpace($ResponseBody)) {
                                        $ErrorMessage = $ResponseBody
                                    }
                                }
                                finally {
                                    $Reader.Dispose()
                                }
                            }
                        }
                        catch {
                            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Unable to read HTTP error response: $($_.Exception.Message)"
                        }
                    }

                    throw "Unable to $Operation skill '${SkillName}': $ErrorMessage"
                }

                #endregion

                #region Verify Skill

                $Parameters = @{
                    Method             = "GET"
                    Uri                = $SkillUri
                    Headers            = $Headers
                    UseBasicParsing    = $true
                    TimeoutSec         = $TimeoutSec
                    MaximumRedirection = 0
                    ErrorAction        = "Stop"
                }
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Parameters:`r`n$($Parameters | Out-String)"

                for ($Attempt = 1; $Attempt -le $MaximumRetryCount; $Attempt++) {

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Verification attempt $Attempt/$MaximumRetryCount for skill '$SkillName'."

                    try {

                        $CurrentSkill = Invoke-RestMethod @Parameters
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CurrentSkill:`r`n$($CurrentSkill | Out-String)"
                        $CurrentContent = [string]$CurrentSkill.properties.skillContent
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$CurrentContent: $CurrentContent"
                        $NormalizedCurrentContent = ($CurrentContent -replace '\r\n?', "`n").TrimEnd("`n")
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$NormalizedCurrentContent: $NormalizedCurrentContent"

                        $NameMatches = $CurrentSkill.name -ceq $SkillName
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$NameMatches: $NameMatches"
                        $TypeMatches = $CurrentSkill.type -eq "Skill"
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$TypeMatches: $TypeMatches"
                        $ContentMatches = $NormalizedCurrentContent -ceq $NormalizedNewContent
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$ContentMatches: $ContentMatches"
                        $DescriptionMatches = $CurrentSkill.properties.description -ceq $Description
                        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$DescriptionMatches: $DescriptionMatches"

                        if ($NameMatches -and $TypeMatches -and $ContentMatches -and $DescriptionMatches) {

                            $VerifiedSkill = $CurrentSkill

                            break
                        }
                    }
                    catch {

                        $VerificationStatusCode = $null

                        if ($_.Exception.Response) {
                            $VerificationStatusCode = [int]$_.Exception.Response.StatusCode
                        }

                        if ($VerificationStatusCode -ne 404) {
                            throw
                        }
                    }

                    if ($Attempt -lt $MaximumRetryCount) {
                        Start-Sleep -Seconds $RetryDelaySeconds
                    }
                }

                if (-not $VerifiedSkill) {
                    throw "Skill '$SkillName' was submitted but could not be verified after $MaximumRetryCount attempts."
                }

                #endregion

                #region Result

                if ($Operation -eq "Create") {
                    $ResultStatus = "Created"
                    $CreatedCount++
                }
                else {
                    $ResultStatus = "Updated"
                    $UpdatedCount++
                }

                $Result = [PSCustomObject]@{
                    SkillName       = $SkillName
                    Description     = $Description
                    Status          = $ResultStatus
                    StatusCode      = $StatusCode
                    Verified        = $true
                    Tools           = @($VerifiedSkill.properties.tools)
                    AdditionalFiles = @($VerifiedSkill.properties.additionalFiles)
                    Tags            = $VerifiedSkill.tags
                    SkillFile       = $SkillFile.FullName
                    Endpoint        = $SkillUri
                    ErrorMessage    = $null
                }

                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Skill '$SkillName' successfully $ResultStatus."
                #endregion
            }
            catch {

                #region Handle Skill Import Failure

                $FailedCount++
                $ErrorMessage = $_.Exception.Message

                if ($_.Exception.Response) {
                    $StatusCode = [int]$_.Exception.Response.StatusCode
                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$StatusCode: $StatusCode"
                }

                $Result = [PSCustomObject]@{
                    SkillName       = $SkillName
                    Description     = $Description
                    Status          = "Failed"
                    StatusCode      = $StatusCode
                    Verified        = $false
                    Tools           = @()
                    AdditionalFiles = @()
                    Tags            = $null
                    SkillFile       = if ($SkillFile) { $SkillFile.FullName } else { $CurrentSkillFilePath }
                    Endpoint        = $SkillUri
                    ErrorMessage    = $ErrorMessage
                }

                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Result:`r`n$($Result | Out-String)"

                if ($StopOnError) {

                    #region Authentication Cleanup

                    if ($Headers) {
                        $Headers.Remove("Authorization")
                    }

                    Remove-Variable -Name Token, AccessToken -ErrorAction SilentlyContinue -WhatIf:$false

                    #endregion

                    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
                    throw
                }

                Write-Warning -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Unable to process skill file '$CurrentSkillFilePath': $ErrorMessage"
                #endregion
            }
            finally {
                if ($Result -and -not ($StopOnError -and $Result.Status -eq "Failed")) {
                    Write-Output $Result
                }
            }
        }
    }

    end {

        try {

            #region Import Summary

            $Summary = [PSCustomObject]@{
                Processed = $ProcessedCount
                Created   = $CreatedCount
                Updated   = $UpdatedCount
                Unchanged = $UnchangedCount
                Planned   = $PlannedCount
                Failed    = $FailedCount
            }

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$Summary:`r`n$($Summary | Out-String)"

            #endregion
        }
        catch {

            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Error: $($_.Exception.Message)"
            Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
            throw
        }
        finally {

            #region Authentication Cleanup

            try {

                if ($Headers) {
                    $Headers.Remove("Authorization")
                }

                Remove-Variable -Name Token, AccessToken -ErrorAction SilentlyContinue -WhatIf:$false
            }
            catch {
                Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Authentication cleanup failed: $($_.Exception.Message)"
            }

            #endregion
        }

        Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Leaving function '$($MyInvocation.MyCommand)'"
    }
}
#endregion

#region Main Code
Clear-Host
#$VerbosePreference = "continue"
$null = Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process
$Error.Clear()

$CurrentScript = $MyInvocation.MyCommand.Path
# Resolve paths relative to this script rather than the caller's working directory.
$CurrentDir = Split-Path -Path $CurrentScript -Parent
Set-Location -Path $CurrentDir 

#region Prerequisites
#region Register required resource providers
$AzResourceProviders = 'Microsoft.App', 'Microsoft.ManagedIdentity', 'Microsoft.OperationalInsights', 'Microsoft.Insights'
$Jobs = foreach ($AzResourceProvider in $AzResourceProviders) {
    Register-AzResourceProvider -ProviderNamespace $AzResourceProvider -AsJob
}
$Jobs | Receive-Job -Wait -AutoRemoveJob | Select-Object -Property ProviderNamespace, RegistrationState
#endregion
#endregion

$Location = "CentralUS"
#Resourcegroup of the HostPools with enabled Diagnostic Settings
#$TargetResourceGroupName = (Get-AzWvdHostPool | ForEach-Object -Process { Get-AzDiagnosticSetting -ResourceId $_.Id | Where-Object -FilterScript { $_.WorkspaceId }}).ResourceGroupName

$TargetResourceGroupName = "rg-avd-*test-usc*"
$TargetResourceGroup = Get-AzResourceGroup -ResourceGroupName $TargetResourceGroupName -ErrorAction Ignore

if ($TargetResourceGroup) {
    $AzAVDSREAgent = New-AzAVDSREAgent -Location $Location -TargetResourceGroupName $TargetResourceGroup.ResourceGroupName -Verbose
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzAVDSREAgent:`r`n$($AzAVDSREAgent | Out-String)"
    if ($AzAVDSREAgent.ProvisioningState -eq "Succeeded") {
        Start-Process $AzAVDSREAgent.PortalUrl
        Import-AzAVDSREAgentKnowledgeBase -AgentResourceId $AzAVDSREAgent.AgentId -Verbose
        Get-ChildItem -Path $CurrentDir -Filter SKILL.md -File -Recurse -ErrorAction Ignore | Import-AzureSREAgentSkill -AzureSREAgentId $AzAVDSREAgent.AgentId -Verbose
    }
    else {
        thrown "The '$($AzAVDSREAgent.AgentId)' State is '$($AzAVDSREAgent.ProvisioningState)'"
    }
}
else {
    thrown "The '$TargetResourceGroupName' ResourceGroup doesn't exist ..."
}
#endregion