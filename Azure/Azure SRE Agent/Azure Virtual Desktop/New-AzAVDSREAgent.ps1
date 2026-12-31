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

        [string]$AzureSREAgentApiVersion = '2025-05-01-preview'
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
    $AzureSREAgentPath = "${AzureSREAgentId}?api-version=$AzureSREAgentApiVersion"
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
    $ReaderRole = Get-AzRoleDefinition -Name "Reader"
    $MonitoringReaderRole = Get-AzRoleDefinition -Name "Monitoring Reader"
    $LogAnalyticsReaderRole = Get-AzRoleDefinition -Name "Log Analytics Reader" 
    $SREAgentAdministratorRole = Get-AzRoleDefinition -Name "SRE Agent Administrator"

    foreach ($TargetResourceGroupNameScope in $TargetResourceGroupNameScopes) {
        foreach ($Role in $ReaderRole, $MonitoringReaderRole, $LogAnalyticsReaderRole) {
            $Parameters = @{
                ObjectId           = $AzureSREAgent.Identity.principalId
                RoleDefinitionName = $Role.Name
                Scope              = $ResourceGroupScope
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
        [string]$AzureSREAgentApiVersion = '2025-05-01-preview',
        [ValidateScript({ Test-Path -Path $_ -PathType Container })]
        [string]$KnowledgeFolder
    )

    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] Entering function '$($MyInvocation.MyCommand)'"

    #region Get SRE Agent
    $Parameters = @{
        Method = "GET"
        Path   = "${AgentResourceId}?api-version=$AzureSREAgentApiVersion"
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

            $FileContent.Headers.ContentType = (New-Object System.Net.Http.Headers.MediaTypeHeaderValue("text/plain")
            )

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
    }
    else {
        thrown "The '$($AzAVDSREAgent.AgentId)' State is '$($AzAVDSREAgent.ProvisioningState)'"
    }
}
else {
    thrown "The '$TargetResourceGroupName' ResourceGroup doesn't exist ..."
}
#endregion