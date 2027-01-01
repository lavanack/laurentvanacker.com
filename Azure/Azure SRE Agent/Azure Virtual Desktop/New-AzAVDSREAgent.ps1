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

<#
.SYNOPSIS
Deploys a sample Azure SRE Agent for Azure Virtual Desktop.
.DESCRIPTION
Creates an agent, its resource group, Log Analytics workspace and Application
Insights resource, and configures role assignments. After provisioning, the
script opens the agent portal and imports local knowledge documents and skills.

Before running, review the Location and TargetResourceGroupName variables in
the main section. The resource group name can use a wildcard when resolved by
Get-AzResourceGroup. Knowledge Base and Skills paths are relative to this script.
.NOTES
Requires an authenticated Azure context, the Az.Accounts and Az.Resources
modules, access to the Azure Naming Tool files on GitHub, and permissions to
create resources, register providers, and assign roles.

Running or dot-sourcing this script performs Azure operations. It also changes
the current location, updates the process Az configuration, clears the error
history, and opens a browser. Resources may remain if deployment fails.
Verbose output can include sensitive request data and authorization headers;
handle captured output accordingly.
#>
[CmdletBinding(PositionalBinding = $false)]
param
(
)

#region Function definitions
function New-AzAVDSREAgent {
    <#
    .SYNOPSIS
    Creates an Azure SRE Agent and supporting resources for Azure Virtual Desktop.
    .DESCRIPTION
    Creates a resource group, Log Analytics workspace, Application Insights
    resource, and system-assigned SRE Agent in the current subscription. The
    supplied resource groups are configured as managed resources. The agent
    identity receives Reader, Monitoring Reader, and Log Analytics Reader on
    those groups; the current account is assigned SRE Agent Administrator on
    the agent.

    Resource names use Azure Naming Tool data retrieved from GitHub. The
    function waits for agent provisioning and then waits for role assignments.
    .PARAMETER Location
    Azure location name. The value is validated against Get-AzLocation.
    .PARAMETER TargetResourceGroupName
    Names of existing resource groups to configure as managed resources.
    Duplicate names are resolved once; wildcard names are not accepted here.
    .PARAMETER ModelProvider
    Default model provider: MicrosoftFoundry or Anthropic. Defaults to
    MicrosoftFoundry.
    .PARAMETER MonthlyAgentUnitLimit
    Monthly agent unit limit. Defaults to 10000.
    .PARAMETER TimeoutMinutes
    Maximum time to wait for agent provisioning, from 1 to 120 minutes.
    Defaults to 30. Role-assignment waits are not covered by this timeout.
    .PARAMETER ApiVersion
    ARM API version for the agent resource. Defaults to 2025-05-01-preview.
    The supporting resources use their own fixed API versions.
    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns AgentId, PortalUrl, AgentEndpoint, ManagedIdentityId, and
    ProvisioningState. ManagedIdentityId contains the identity's principal ID.
    .EXAMPLE
    New-AzAVDSREAgent -Location centralus -TargetResourceGroupName 'rg-avd'
    .NOTES
    This function creates Azure resources and role assignments and does not
    remove resources on failure. The current account must have the necessary
    resource creation and role assignment permissions.
    #>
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

    #region Map Azure locations to Azure Naming Tool short names.
    $AzLocation = Get-AzLocation | Select-Object -Property Location, DisplayName | Group-Object -Property DisplayName -AsHashTable -AsString
    $ANTResourceLocation = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/main/src/repository/resourcelocations.json
    $shortNameHT = $ANTResourceLocation | Select-Object -Property name, shortName, @{Name = 'Location'; Expression = { $AzLocation[$_.name].Location } } | Where-Object -FilterScript { $_.Location } | Group-Object -Property Location -AsHashTable -AsString
    #endregion

    #region Map Azure resource types to Azure Naming Tool prefixes.
    $Result = Invoke-RestMethod -Uri https://raw.githubusercontent.com/mspnp/AzureNamingTool/refs/heads/main/src/repository/resourcetypes.json 
    $ResourceTypeShortNameHT = $Result | Where-Object -FilterScript { $_.property -notin @('Linux') } | Select-Object -Property resource, shortName, property, lengthMax | Group-Object -Property resource -AsHashTable -AsString
    #endregion

    #region Resource Naming
    $LocationShortName = $shortNameHT[$Location].shortName
    # Naming convention: https://github.com/microsoft/CloudAdoptionFramework/tree/master/ready/AzNamingTool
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
    # Permissions reference: https://learn.microsoft.com/en-us/azure/sre-agent/permissions#preconfigured-roles-always-assigned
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

    #region Current account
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
    <#
    .SYNOPSIS
    Uploads local Markdown documents to the Azure SRE Agent knowledge base.
    .DESCRIPTION
    Accepts Markdown file paths directly or from the pipeline. Alternatively,
    -KnowledgeFolder selects files in a directory without searching subfolders.
    If no file or directory is specified, the script's Knowledge Base directory
    is used.

    Valid files are uploaded together in one multipart request and indexing is
    requested. Files must be nonempty and no larger than 16 MB each; the total
    request is limited to 100 MB. Duplicate filenames are prefixed with their
    parent directory name and, if necessary, a numeric suffix. Repeated paths
    are rejected.

    A Submitted result means the upload request succeeded, not that individual
    files or indexing were verified. By default, invalid files produce a
    warning and a Failed result, and valid files continue. Authentication and
    upload failures terminate the command.
    .PARAMETER AgentResourceId
    Azure resource ID of the target SRE Agent.
    .PARAMETER KnowledgeFilePath
    One or more paths to Markdown files. Accepts pipeline input by value or
    through the FullName property, such as FileInfo objects from Get-ChildItem.
    .PARAMETER KnowledgeFolder
    Directory containing Markdown files to upload, without recursion. Cannot
    be combined with -KnowledgeFilePath. Defaults to the Knowledge Base
    directory next to the script.
    .PARAMETER ApiVersion
    ARM API version used to retrieve the agent. Defaults to
    2025-05-01-preview.
    .PARAMETER StopOnError
    Stops on the first invalid file. Files collected for the current batch
    are not uploaded if processing stops before the upload.
    .INPUTS
    System.String
    System.IO.FileInfo
    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns KnowledgeFile, UploadName, Status, StatusCode, Verified, and
    ErrorMessage. Status is Submitted, Planned, or Failed; Verified is false.
    .EXAMPLE
    Get-ChildItem -Path '.\Knowledge Base' -Filter *.md -File -Recurse |
        Import-AzAVDSREAgentKnowledgeBase -AgentResourceId $AgentId

    Uploads the selected files in one request.
    .EXAMPLE
    Import-AzAVDSREAgentKnowledgeBase -AgentResourceId $AgentId -KnowledgeFolder '.\Knowledge Base' -WhatIf

    Reports the files that would be uploaded without sending the request.
    .NOTES
    Requires an authenticated Az context and data-plane access to the agent.
    #>
    [CmdletBinding(DefaultParameterSetName = "Folder", SupportsShouldProcess, PositionalBinding = $false)]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AgentResourceId,

        [Parameter(Mandatory, ParameterSetName = "Files", ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias("FullName")]
        [ValidateNotNullOrEmpty()]
        [string[]] $KnowledgeFilePath,

        [Parameter(ParameterSetName = "Folder")]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
        [string] $KnowledgeFolder,

        [string] $ApiVersion = "2025-05-01-preview",
        [switch] $StopOnError
    )

    begin {
        $Files = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
        $SeenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $TotalSize = 0L
    }

    process {
        if ($PSCmdlet.ParameterSetName -eq "Folder") {
            if ([string]::IsNullOrWhiteSpace($KnowledgeFolder)) {
                $KnowledgeFolder = Join-Path -Path $PSScriptRoot -ChildPath "Knowledge Base"
            }
            $Paths = @(Get-ChildItem -LiteralPath $KnowledgeFolder -Filter "*.md" -File -ErrorAction Stop | Select-Object -ExpandProperty FullName)
            if ($Paths.Count -eq 0) {
                Write-Warning "No Markdown files found in '$KnowledgeFolder'."
            }
        }
        else {
            $Paths = $KnowledgeFilePath
        }

        foreach ($Path in $Paths) {
            try {
                $File = Get-Item -LiteralPath $Path -ErrorAction Stop
                if ($File -isnot [System.IO.FileInfo] -or $File.Extension -ine ".md") {
                    throw "Not a Markdown file: $Path"
                }
                if ($File.Length -eq 0) {
                    throw "File is empty: $($File.FullName)"
                }
                if ($File.Length -gt 16MB) {
                    throw "File exceeds the 16 MB limit: $($File.FullName)"
                }
                if ($SeenPaths.Contains($File.FullName)) {
                    throw "File was supplied more than once: $($File.FullName)"
                }
                if (($TotalSize + $File.Length) -gt 100MB) {
                    throw "Total upload size exceeds 100 MB."
                }

                $null = $SeenPaths.Add($File.FullName)
                if ($PSCmdlet.ShouldProcess($File.FullName, "Upload Azure SRE Agent knowledge document")) {
                    $Files.Add($File)
                    $TotalSize += $File.Length
                }
                else {
                    [PSCustomObject]@{ KnowledgeFile = $File.FullName; UploadName = $null; Status = "Planned"; StatusCode = $null; Verified = $false; ErrorMessage = $null }
                }
            }
            catch {
                if ($StopOnError) { throw }
                Write-Warning "Unable to process knowledge file '$Path': $($_.Exception.Message)"
                [PSCustomObject]@{ KnowledgeFile = $Path; UploadName = $null; Status = "Failed"; StatusCode = $null; Verified = $false; ErrorMessage = $_.Exception.Message }
            }
        }
    }

    end {
        if ($Files.Count -eq 0) { return }

        $HttpClient = $null
        $MultipartContent = $null
        $UploadResponse = $null
        $Headers = $null
        $Token = $null
        $AccessToken = $null
        try {
            $NameCounts = @{}
            foreach ($File in $Files) {
                if (-not $NameCounts.ContainsKey($File.Name)) { $NameCounts[$File.Name] = 0 }
                $NameCounts[$File.Name]++
            }
            $UploadNames = @{}
            $UsedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($File in $Files) {
                if ($NameCounts[$File.Name] -eq 1) { $null = $UsedNames.Add($File.Name) }
            }
            foreach ($File in ($Files | Sort-Object -Property FullName)) {
                $UploadName = $File.Name
                if ($NameCounts[$File.Name] -gt 1) {
                    $BaseName = "$($File.Directory.Name)-$($File.BaseName)"
                    $UploadName = "$BaseName$($File.Extension)"
                    $Suffix = 2
                    while (-not $UsedNames.Add($UploadName)) {
                        $UploadName = "$BaseName-$Suffix$($File.Extension)"
                        $Suffix++
                    }
                }
                $UploadNames[$File.FullName] = $UploadName
            }

            $Response = Invoke-AzRestMethod -Method GET -Path "${AgentResourceId}?api-version=$ApiVersion" -ErrorAction Stop
            if ($Response.StatusCode -ne 200) {
                throw "Unable to retrieve SRE Agent: $($Response.Content)"
            }
            $AgentEndpoint = ($Response.Content | ConvertFrom-Json).properties.agentEndpoint
            if ([string]::IsNullOrWhiteSpace($AgentEndpoint)) {
                throw "Unable to retrieve the SRE Agent endpoint."
            }
            $AgentEndpoint = $AgentEndpoint.TrimEnd("/")
            $EndpointUri = [uri]$AgentEndpoint
            if (-not $EndpointUri.IsAbsoluteUri -or $EndpointUri.Scheme -ne "https" -or $EndpointUri.Host -notlike "*.azuresre.ai") {
                throw "Unexpected SRE Agent endpoint: $AgentEndpoint"
            }

            $AccessToken = Get-AzAccessToken -ResourceUrl "https://azuresre.dev" -ErrorAction Stop
            if ($AccessToken.Token -is [System.Security.SecureString]) {
                $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AccessToken.Token)
                try { $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($BSTR) }
                finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR) }
            }
            else {
                $Token = [string]$AccessToken.Token
            }
            if ([string]::IsNullOrWhiteSpace($Token)) {
                throw "Unable to retrieve Azure SRE Agent Data Plane access token."
            }
            $Headers = @{ Authorization = "Bearer $Token"; Accept = "application/json" }
            $HttpClient = New-Object System.Net.Http.HttpClient
            $HttpClient.Timeout = [TimeSpan]::FromMinutes(10)
            $HttpClient.DefaultRequestHeaders.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $Token)
            $MultipartContent = New-Object System.Net.Http.MultipartFormDataContent
            $MultipartContent.Add((New-Object System.Net.Http.StringContent("true")), "triggerIndexing")

            foreach ($File in $Files) {
                $FileStream = [System.IO.File]::OpenRead($File.FullName)
                try {
                    if ($FileStream.Length -eq 0 -or $FileStream.Length -gt 16MB) {
                        throw "File is empty or exceeds the 16 MB limit: $($File.FullName)"
                    }
                    $FileContent = New-Object System.Net.Http.StreamContent($FileStream)
                    $FileContent.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue("text/plain")
                    $MultipartContent.Add($FileContent, "files", $UploadNames[$File.FullName])
                }
                catch {
                    $FileStream.Dispose()
                    throw
                }
            }
            if ($MultipartContent.Headers.ContentLength -gt 100MB) {
                throw "Total multipart upload size exceeds 100 MB."
            }

            $UploadUri = "$AgentEndpoint/api/v1/agentmemory/upload"
            Write-Verbose "Submitting $($Files.Count) knowledge document(s) to $UploadUri."
            $UploadResponse = $HttpClient.PostAsync($UploadUri, $MultipartContent).GetAwaiter().GetResult()
            $ResponseContent = if ($UploadResponse.Content) { $UploadResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult() } else { "" }
            if (-not $UploadResponse.IsSuccessStatusCode) {
                throw ("Upload failed. HTTP {0} ({1}). Response: {2}" -f [int]$UploadResponse.StatusCode, $UploadResponse.ReasonPhrase, $ResponseContent)
            }
            Write-Verbose "Upload response: $ResponseContent"
            foreach ($File in $Files) {
                [PSCustomObject]@{ KnowledgeFile = $File.FullName; UploadName = $UploadNames[$File.FullName]; Status = "Submitted"; StatusCode = [int]$UploadResponse.StatusCode; Verified = $false; ErrorMessage = $null }
            }

            foreach ($StatusPath in "status", "indexer-status", "files") {
                try {
                    $Status = Invoke-RestMethod -Method GET -Uri "$AgentEndpoint/api/v1/agentmemory/$StatusPath" -Headers $Headers -UseBasicParsing -ErrorAction Stop
                    Write-Verbose "Knowledge $($StatusPath): $($Status | Out-String)"
                }
                catch {
                    Write-Warning "Unable to retrieve knowledge ${StatusPath}: $($_.Exception.Message)"
                }
            }
        }
        finally {
            if ($UploadResponse) { $UploadResponse.Dispose() }
            if ($MultipartContent) { $MultipartContent.Dispose() }
            if ($HttpClient) { $HttpClient.Dispose() }
            if ($Headers) { $Headers.Remove("Authorization") }
            $Token = $null
            $AccessToken = $null
        }
    }
}

function Import-AzureSREAgentSkill {
    <#
    .SYNOPSIS
    Creates or updates Azure SRE Agent skills from local Markdown files.
    .DESCRIPTION
    Each UTF-8 file must have YAML front matter containing exactly one name and
    one nonempty description. Names must start with a lowercase ASCII letter
    or digit and contain only lowercase ASCII letters, digits, and hyphens.
    The supported scalar syntax includes single-line values; descriptions may
    also use uniformly space-indented folded (>) or literal (|) blocks.

    Existing content and description are compared before updating. An update
    preserves existing tools, additional files, and tags; changes to skills
    managed by an external source are rejected. Local supporting files are not
    uploaded. A submitted change is read back and checked before it is reported
    as Created or Updated.

    By default, a file failure produces a warning and a Failed result and
    processing continues. Agent lookup or authentication errors terminate the
    command. -WhatIf skips writes but still authenticates and reads the agent
    and existing skills.
    .PARAMETER AzureSREAgentId
    Azure resource ID of the target SRE Agent.
    .PARAMETER SkillFilePath
    One or more paths to skill Markdown files. Accepts pipeline input by value
    or through the FullName property, such as FileInfo objects from
    Get-ChildItem.
    .PARAMETER ApiVersion
    ARM API version used to retrieve the agent. Defaults to
    2025-05-01-preview.
    .PARAMETER MaximumRetryCount
    Maximum number of read-back verification attempts after submission, from
    1 to 60. Defaults to 12. This does not retry the create or update request.
    .PARAMETER RetryDelaySeconds
    Delay between read-back verification attempts, from 1 to 60 seconds.
    Defaults to 5.
    .PARAMETER TimeoutSec
    Timeout for each skill data-plane HTTP request, from 1 to 600 seconds.
    Defaults to 120.
    .PARAMETER StopOnError
    Stops on the first file failure instead of returning a Failed result and
    continuing. Changes already submitted are not rolled back.
    .INPUTS
    System.String
    System.IO.FileInfo
    .OUTPUTS
    System.Management.Automation.PSCustomObject
    Returns SkillName, Description, Status, StatusCode, Verified, Tools,
    AdditionalFiles, Tags, SkillFile, Endpoint, and ErrorMessage. Status is
    Created, Updated, Unchanged, Planned: Create, Planned: Update, or Failed.
    .EXAMPLE
    Get-ChildItem -Path .\Skills -Filter SKILL.md -Recurse -File |
        Import-AzureSREAgentSkill -AzureSREAgentId $AgentId

    Imports the selected skill files and verifies submitted changes.
    .EXAMPLE
    Import-AzureSREAgentSkill -AzureSREAgentId $AgentId -SkillFilePath '.\Skills\example\SKILL.md' -WhatIf

    Checks whether the skill exists and reports a planned change if needed,
    without writing it.
    .NOTES
    Requires an authenticated Az context and data-plane access to the agent.
    Verbose output can include skill contents and authorization headers; handle
    captured output accordingly.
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
# Optional: select resource groups of host pools with diagnostic settings.
#$TargetResourceGroupName = (Get-AzWvdHostPool | ForEach-Object -Process { Get-AzDiagnosticSetting -ResourceId $_.Id | Where-Object -FilterScript { $_.WorkspaceId }}).ResourceGroupName

$TargetResourceGroupName = "rg-avd-*test-usc*"
$TargetResourceGroup = Get-AzResourceGroup -ResourceGroupName $TargetResourceGroupName -ErrorAction Ignore

if ($TargetResourceGroup) {
    $AzAVDSREAgent = New-AzAVDSREAgent -Location $Location -TargetResourceGroupName $TargetResourceGroup.ResourceGroupName -Verbose
    Write-Verbose -Message "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][$($MyInvocation.MyCommand)] `$AzAVDSREAgent:`r`n$($AzAVDSREAgent | Out-String)"
    if ($AzAVDSREAgent.ProvisioningState -eq "Succeeded") {
        Start-Process $AzAVDSREAgent.PortalUrl
        $KnowledgeBaseFolder = Join-Path -Path $CurrentDir -ChildPath "Knowledge Base"
        $SkillsFolder = Join-Path -Path $CurrentDir -ChildPath "Skills"
        Get-ChildItem -LiteralPath $KnowledgeBaseFolder -Filter *.md -File | Import-AzAVDSREAgentKnowledgeBase -AgentResourceId $AzAVDSREAgent.AgentId -Verbose
        Get-ChildItem -LiteralPath $SkillsFolder -Filter SKILL.md -File -Recurse -ErrorAction Ignore | Import-AzureSREAgentSkill -AzureSREAgentId $AzAVDSREAgent.AgentId -Verbose
    }
    else {
        thrown "The '$($AzAVDSREAgent.AgentId)' State is '$($AzAVDSREAgent.ProvisioningState)'"
    }
}
else {
    thrown "The '$TargetResourceGroupName' ResourceGroup doesn't exist ..."
}
#endregion