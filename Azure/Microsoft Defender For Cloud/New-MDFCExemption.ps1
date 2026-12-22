<#
.SYNOPSIS
Creates, renews, or previews Microsoft Defender for Cloud waiver exemptions.

.DESCRIPTION
Queries Microsoft Defender for Cloud assessments from Azure Resource Graph,
opens a grid for the user to select unhealthy recommendations, and creates
waiver exemptions for the selected resources.

The script supports WhatIf and Confirm through common parameters. Existing
active exemptions are reused and expired deterministic exemptions are renewed.
The script verifies accepted PUT operations before reporting a successful result.

.PARAMETER SubscriptionId
Specifies the Azure subscription to query and update. The default is the
subscription selected in the current Azure context.

.PARAMETER RiskLevels
Specifies one or more recommendation risk levels to retrieve. The default is
High and Medium.

.PARAMETER ExpirationYears
Specifies the number of years before the exemption expires. The value must be
from 1 through 100. The default is 1.

.PARAMETER ExemptionDescription
Specifies the description stored with each waiver exemption. The default is
"Temporary risk acceptance". The legacy parameter name "fv" remains accepted
as an alias.

.PARAMETER ApiVersion
Specifies the Microsoft.Security REST API version used for exemption operations.
The default is "2024-08-01".

.EXAMPLE
.\New-MDFCExemptions.ps1 -WhatIf

Queries the selected subscription and previews waiver operations without
creating or renewing exemptions.

.EXAMPLE
.\New-MDFCExemptions.ps1 -SubscriptionId "<subscription-id>" -RiskLevels Critical,High -ExpirationYears 2

Retrieves Critical and High-risk recommendations from the specified subscription
and proposes exemptions valid for two years.

.NOTES
Requires the Az.Accounts and Az.ResourceGraph modules. The interactive
Out-GridView selection and Azure Resource Graph query require a suitable desktop
or remote-desktop session.

The script uses Azure Resource Graph for discovery and Invoke-AzRestMethod for
standard-assignment operations. Azure permissions must permit reading
recommendations and managing Microsoft.Security standard assignments.

.LINK
https://learn.microsoft.com/azure/defender-for-cloud/exemptions
#>

#Requires -Modules Az.Accounts, Az.ResourceGraph

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "Medium")]
param (
    [Parameter()]
    [string]$SubscriptionId = (Get-AzContext).Subscription.Id,

    [Parameter()]
    [ValidateSet("Critical", "High", "Medium", "Low")]
    [string[]]$RiskLevels = @("High", "Medium"),

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$ExpirationYears = 1,

    [Parameter()]
    [Alias("fv")]
    [ValidateNotNullOrEmpty()]
    [string]$ExemptionDescription = "Temporary risk acceptance",

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$ApiVersion = "2024-08-01"
)

$ErrorActionPreference = "Stop"

#region Functions

function Invoke-AzGraphQuery {
    <#
    .SYNOPSIS
    Executes an Azure Resource Graph query and emits all result pages.

    .DESCRIPTION
    Runs Search-AzGraph in a loop when the service provides a SkipToken, returning
    every result page to the pipeline.
    #>

    param (
        [Parameter(Mandatory)]
        [string]$Query,

        [Parameter(Mandatory)]
        [string]$SubscriptionId,

        [Parameter(Mandatory)]
        $Context
    )

    $Parameters = @{
        Query          = $Query
        Subscription   = $SubscriptionId
        First          = 1000
        DefaultProfile = $Context
        ErrorAction    = "Stop"
    }

    do {

        $Page = Search-AzGraph @Parameters

        foreach ($Item in $Page) {
            $Item
        }

        $SkipToken = $Page.SkipToken

        if ($SkipToken) {
            $Parameters.SkipToken = $SkipToken
        }
        else {
            $Parameters.Remove("SkipToken")
        }

    } while ($SkipToken)
}


function Get-NormalizedResourceId {
    <#
    .SYNOPSIS
    Converts an assessment resource ID into its underlying Azure resource ID.

    .DESCRIPTION
    Removes Microsoft.Security assessment or standardAssignment extension suffixes
    and trailing separators from a resource ID.
    #>

    param (
        [Parameter(Mandatory)]
        [string]$Id
    )

    $ResourceId = $Id.TrimEnd("/")

    $ResourceId = $ResourceId -replace '(?i)/providers/Microsoft\.Security/(assessments|standardAssignments)/[^/]+$', ''

    $ResourceId.TrimEnd("/")
}


function Get-ExemptionKey {
    <#
    .SYNOPSIS
    Builds a normalized key for indexing an exemption.
    #>

    param (
        [Parameter(Mandatory)]
        [string]$ResourceId,

        [Parameter(Mandatory)]
        [string]$AssessmentKey
    )

    "$ResourceId|$AssessmentKey".ToLowerInvariant()
}


function New-DeterministicGuid {
    <#
    .SYNOPSIS
    Creates a deterministic GUID from an input string.

    .DESCRIPTION
    Computes a SHA-256 hash, uses the first 16 hash bytes to construct a GUID,
    and returns the GUID string.
    #>

    param (
        [Parameter(Mandatory)]
        [string]$InputString
    )

    $SHA256 = [System.Security.Cryptography.SHA256]::Create()

    try {

        $Bytes = [System.Text.Encoding]::UTF8.GetBytes(
            $InputString.ToLowerInvariant()
        )

        $Hash = $SHA256.ComputeHash($Bytes)

        $GuidBytes = [byte[]]::new(16)

        [Array]::Copy($Hash, $GuidBytes, 16)

        ([guid]::new($GuidBytes)).Guid
    }
    finally {

        $SHA256.Dispose()
    }
}


function Get-MDFCStandardAssignment {
    <#
    .SYNOPSIS
    Retrieves a Microsoft Defender for Cloud standard assignment.

    .DESCRIPTION
    Calls the Microsoft.Security standardAssignments REST endpoint, returning
    the parsed response for HTTP 200 and $null for HTTP 404.
    #>

    param (
        [Parameter(Mandatory)]
        [string]$ResourceId,

        [Parameter(Mandatory)]
        [string]$StandardAssignmentId,

        [Parameter(Mandatory)]
        [string]$ApiVersion,

        [Parameter(Mandatory)]
        $Context
    )

    $Path = "${ResourceId}/providers/Microsoft.Security/standardAssignments/${StandardAssignmentId}?api-version=$ApiVersion"

    $Parameters = @{
        Path           = $Path
        Method         = "GET"
        DefaultProfile = $Context
        ErrorAction    = "Stop"
    }

    Write-Verbose "GET $Path"

    $Response = Invoke-AzRestMethod @Parameters

    switch ([int]$Response.StatusCode) {

        200 {
            $Response.Content | ConvertFrom-Json
        }

        404 {
            $null
        }

        default {
            throw "HTTP $($Response.StatusCode): $($Response.Content)"
        }
    }
}


function Test-ActiveExemption {
    <#
    .SYNOPSIS
    Determines whether an exemption is active.

    .DESCRIPTION
    Returns true when the supplied object has an Exempt effect and either has no
    expiration or expires after the current UTC time.
    #>

    param (
        $Exemption
    )

    if (-not $Exemption) {
        return $false
    }

    if ($Exemption.properties.effect -ne "Exempt") {
        return $false
    }

    if (-not $Exemption.properties.expiresOn) {
        return $true
    }

    return (
        [datetimeoffset]$Exemption.properties.expiresOn -gt
        [datetimeoffset]::UtcNow
    )
}

#endregion

#region Azure Context

if ([string]::IsNullOrWhiteSpace($SubscriptionId)) {
    throw "No Azure subscription selected."
}

$Parameters = @{
    SubscriptionId = $SubscriptionId
    WhatIf         = $false
    Confirm        = $false
    ErrorAction    = "Stop"
}

$Context = Set-AzContext @Parameters

$ExpiresOn = (Get-Date).ToUniversalTime().AddYears(
    $ExpirationYears
).ToString("yyyy-MM-ddTHH:mm:ssZ")

Write-Host "Subscription : $SubscriptionId" -ForegroundColor Cyan
Write-Host "Risk Levels  : $($RiskLevels -join ', ')"
Write-Host "Expires On   : $ExpiresOn"
Write-Host "WhatIf       : $WhatIfPreference"
Write-Host "API Version  : $ApiVersion"
Write-Host "Description  : $ExemptionDescription"

#endregion

#region Retrieve MDFC Recommendations

$RiskLevelFilter = ($RiskLevels | ForEach-Object {
        "'$_'"
    }) -join ", "

$RecommendationQuery = @"
SecurityResources
| where type =~ 'microsoft.security/assessments'
| where properties.status.code =~ 'Unhealthy'
| extend RiskLevel = tostring(properties.risk.level)
| where RiskLevel in~ ($RiskLevelFilter)
| project
    id,
    subscriptionId,
    resourceGroup,
    AssessmentKey = name,
    RecommendationName = tostring(properties.displayName),
    Status = tostring(properties.status.code),
    StatusCause = tostring(properties.status.cause),
    Severity = tostring(properties.metadata.severity),
    RiskLevel
| order by id asc
"@

$Parameters = @{
    Query          = $RecommendationQuery
    SubscriptionId = $SubscriptionId
    Context        = $Context
}

$Recommendations = @(
    Invoke-AzGraphQuery @Parameters
)

Write-Host ""
Write-Host "Recommendations found: $($Recommendations.Count)" -ForegroundColor Cyan

if ($Recommendations.Count -eq 0) {
    Write-Warning "No recommendation found."
    return
}

#endregion

#region Normalize Recommendations

$Recommendations = @(
    foreach ($Recommendation in $Recommendations) {

        $AssessmentId = [string]$Recommendation.id

        if ([string]::IsNullOrWhiteSpace($AssessmentId)) {
            Write-Warning "Missing AssessmentId."
            continue
        }

        $ResourceId = Get-NormalizedResourceId -Id $AssessmentId

        $ResourceName = ($ResourceId -split "/")[-1]

        [PSCustomObject]@{
            ResourceName       = $ResourceName
            ResourceGroup      = $Recommendation.ResourceGroup
            ResourceId         = $ResourceId
            RecommendationName = $Recommendation.RecommendationName
            AssessmentKey      = $Recommendation.AssessmentKey
            RiskLevel          = $Recommendation.RiskLevel
            Severity           = $Recommendation.Severity
            Status             = $Recommendation.Status
            StatusCause        = $Recommendation.StatusCause
            SubscriptionId     = $Recommendation.SubscriptionId
            AssessmentId       = $AssessmentId
        }
    }
)

#endregion

#region Select Recommendations

$Recommendations = @(
    $Recommendations |
    Select-Object RecommendationName,
    RiskLevel,
    Severity,
    ResourceName,
    ResourceGroup,
    ResourceId,
    Status,
    StatusCause,
    AssessmentKey,
    SubscriptionId,
    AssessmentId |
    Sort-Object RiskLevel, RecommendationName, ResourceName |
    Out-GridView -Title "Select MDFC Recommendations to Exempt" -PassThru
)

if ($Recommendations.Count -eq 0) {
    Write-Warning "No recommendation selected."
    return
}

$Recommendations = @(
    $Recommendations |
    Sort-Object ResourceId, AssessmentKey -Unique
)

Write-Host "Selected recommendations: $($Recommendations.Count)" -ForegroundColor Cyan

#endregion

#region Retrieve Existing Exemptions

$ExemptionQuery = @"
SecurityResources
| where type =~ 'microsoft.security/standardassignments'
| where properties.effect =~ 'Exempt'
| project
    id,
    subscriptionId,
    StandardAssignmentId = name,
    DisplayName = tostring(properties.displayName),
    AssessmentKey = tostring(properties.exemptionData.assignedAssessment.assessmentKey),
    ExemptionCategory = tostring(properties.exemptionData.exemptionCategory),
    ExpiresOn = tostring(properties.expiresOn)
| order by id asc
"@

$Parameters = @{
    Query          = $ExemptionQuery
    SubscriptionId = $SubscriptionId
    Context        = $Context
}

$ExistingExemptions = @(
    Invoke-AzGraphQuery @Parameters
)

Write-Host ""
Write-Host "Existing exemptions found: $($ExistingExemptions.Count)" -ForegroundColor Cyan

#endregion

#region Build existing-exemption index

$ExistingExemptionsIndex = @{}

foreach ($Exemption in $ExistingExemptions) {

    if (
        [string]::IsNullOrWhiteSpace($Exemption.id) -or
        [string]::IsNullOrWhiteSpace($Exemption.AssessmentKey)
    ) {
        continue
    }

    $ResourceId = Get-NormalizedResourceId -Id $Exemption.id

    $Parameters = @{
        ResourceId    = $ResourceId
        AssessmentKey = $Exemption.AssessmentKey
    }

    $Key = Get-ExemptionKey @Parameters

    if (-not $ExistingExemptionsIndex.ContainsKey($Key)) {
        $ExistingExemptionsIndex[$Key] = @()
    }

    $ExistingExemptionsIndex[$Key] += $Exemption
}

Write-Host "Indexed exemption keys: $($ExistingExemptionsIndex.Count)" -ForegroundColor Cyan

#endregion

#region Preview the exemption operation

Write-Host ""
Write-Host "Selected Recommendations" -ForegroundColor Cyan

$Recommendations |
Select-Object ResourceName,
ResourceGroup,
RecommendationName,
RiskLevel,
AssessmentKey |
Format-Table -AutoSize

Write-Host "Exemption category : Waiver"
Write-Host "Expiration date    : $ExpiresOn"
Write-Host "Exemption count    : $($Recommendations.Count)"

#endregion

#region Process Exemptions

$Results = [System.Collections.Generic.List[object]]::new()

$Counter = 0

foreach ($Recommendation in $Recommendations) {

    $Counter++

    $ResourceName = $Recommendation.ResourceName
    $ResourceId = $Recommendation.ResourceId
    $AssessmentKey = $Recommendation.AssessmentKey
    $DisplayName = $Recommendation.RecommendationName

    $PutAttempted = $false
    $PutAccepted = $false

    $Result = [PSCustomObject][ordered]@{
        ResourceName         = $ResourceName
        ResourceGroup        = $Recommendation.ResourceGroup
        RecommendationName   = $DisplayName
        AssessmentKey        = $AssessmentKey
        ResourceId           = $ResourceId
        RiskLevel            = $Recommendation.RiskLevel
        StandardAssignmentId = $null
        ExpiresOn            = $ExpiresOn
        Status               = "Pending"
        Error                = $null
    }

    $ProgressParameters = @{
        Activity        = "Processing MDFC Exemptions"
        Status          = "$Counter / $($Recommendations.Count) - $ResourceName - $DisplayName"
        PercentComplete = ($Counter / $Recommendations.Count) * 100
    }

    Write-Progress @ProgressParameters

    Write-Host ""
    Write-Host "Processing: $DisplayName" -ForegroundColor Cyan
    Write-Host "ResourceName  : $ResourceName"
    Write-Host "ResourceGroup : $($Recommendation.ResourceGroup)"
    Write-Host "ResourceId    : $ResourceId"
    Write-Host "AssessmentKey : $AssessmentKey"
    Write-Host "RiskLevel     : $($Recommendation.RiskLevel)"

    try {

        #region Validate the resource and assessment

        if ([string]::IsNullOrWhiteSpace($ResourceId)) {
            throw "Missing ResourceId."
        }

        if ($ResourceId -notlike "/subscriptions/$SubscriptionId/*") {
            throw "Resource outside the selected subscription or unsupported scope."
        }

        if ($ResourceId -match "(?i)/providers/Microsoft\.Security/(assessments|standardAssignments)/") {
            throw "Invalid ResourceId: unexpected extension resource suffix."
        }

        $ParsedAssessmentKey = [guid]::Empty

        if (-not [guid]::TryParse(
                $AssessmentKey,
                [ref]$ParsedAssessmentKey
            )) {
            throw "Invalid AssessmentKey."
        }

        #endregion

        #region Generate the exemption index key

        $Parameters = @{
            ResourceId    = $ResourceId
            AssessmentKey = $AssessmentKey
        }

        $Key = Get-ExemptionKey @Parameters

        #endregion

        #region Check existing exemptions returned by Azure Resource Graph

        $ActiveExemption = $null

        foreach ($Candidate in $ExistingExemptionsIndex[$Key]) {

            $Parameters = @{
                ResourceId           = $ResourceId
                StandardAssignmentId = $Candidate.StandardAssignmentId
                ApiVersion           = $ApiVersion
                Context              = $Context
            }

            $ExistingExemption = Get-MDFCStandardAssignment @Parameters

            if (
                (Test-ActiveExemption -Exemption $ExistingExemption) -and
                $ExistingExemption.properties.exemptionData.assignedAssessment.assessmentKey -eq $AssessmentKey
            ) {

                $ActiveExemption = $ExistingExemption

                break
            }
        }

        if ($ActiveExemption) {

            $Result.StandardAssignmentId = $ActiveExemption.name
            $Result.ExpiresOn = $ActiveExemption.properties.expiresOn
            $Result.Status = "AlreadyExists"

            Write-Host "Active exemption already exists." -ForegroundColor Yellow

            continue
        }

        #endregion

        #region Generate a deterministic standard-assignment ID

        $StandardAssignmentId = New-DeterministicGuid -InputString "mdfc-waiver|$Key"

        $Result.StandardAssignmentId = $StandardAssignmentId

        #endregion

        #region Check the deterministic standard assignment

        $Parameters = @{
            ResourceId           = $ResourceId
            StandardAssignmentId = $StandardAssignmentId
            ApiVersion           = $ApiVersion
            Context              = $Context
        }

        $ExistingExemption = Get-MDFCStandardAssignment @Parameters

        if ($ExistingExemption) {

            if (
                $ExistingExemption.properties.effect -ne "Exempt" -or
                $ExistingExemption.properties.exemptionData.assignedAssessment.assessmentKey -ne $AssessmentKey -or
                $ExistingExemption.properties.exemptionData.exemptionCategory -ne "Waiver"
            ) {
                throw "Existing assignment does not match the expected exemption."
            }

            if (Test-ActiveExemption -Exemption $ExistingExemption) {

                $Result.StandardAssignmentId = $ExistingExemption.name
                $Result.ExpiresOn = $ExistingExemption.properties.expiresOn
                $Result.Status = "AlreadyExists"

                Write-Host "Active deterministic exemption already exists." -ForegroundColor Yellow

                continue
            }

            Write-Host "Expired deterministic exemption found." -ForegroundColor Yellow

            $Operation = "Renew"
        }
        else {

            $Operation = "Create"
        }

        #endregion

        #region Build the exemption PUT request body

        $Body = @{
            properties = @{
                description      = $ExemptionDescription
                displayName      = $DisplayName
                expiresOn        = $ExpiresOn
                excludedScopes   = @()
                effect           = "Exempt"
                assignedStandard = $null

                exemptionData    = @{
                    exemptionCategory  = "Waiver"

                    assignedAssessment = @{
                        assessmentKey = $AssessmentKey
                    }
                }
            }
        }

        $Payload = $Body | ConvertTo-Json -Depth 10

        $Path = "${ResourceId}/providers/Microsoft.Security/standardAssignments/${StandardAssignmentId}?api-version=$ApiVersion"

        Write-Verbose "PUT $Path"
        Write-Verbose $Payload

        #endregion

        #region ShouldProcess

        $Target = "$ResourceName ($ResourceId)"

        $Action = "$Operation MDFC Waiver for '$DisplayName' until $ExpiresOn"

        if (-not $PSCmdlet.ShouldProcess($Target, $Action)) {

            $Result.Status = if ($WhatIfPreference) {
                "WhatIf"
            }
            else {
                "Skipped"
            }

            continue
        }

        #endregion

        #region Create or renew the exemption

        $Parameters = @{
            Path           = $Path
            Method         = "PUT"
            Payload        = $Payload
            DefaultProfile = $Context
            ErrorAction    = "Stop"
        }

        $PutAttempted = $true

        $Response = Invoke-AzRestMethod @Parameters

        if ([int]$Response.StatusCode -notin @(200, 201, 202)) {
            throw "HTTP $($Response.StatusCode): $($Response.Content)"
        }

        $PutAccepted = $true

        #endregion

        #region Verify Exemption

        $Exemption = $null

        $Parameters = @{
            ResourceId           = $ResourceId
            StandardAssignmentId = $StandardAssignmentId
            ApiVersion           = $ApiVersion
            Context              = $Context
        }

        for ($Attempt = 1; $Attempt -le 5; $Attempt++) {

            Write-Verbose "Verification attempt $Attempt"

            $Exemption = Get-MDFCStandardAssignment @Parameters

            if (
                $Exemption -and
                $Exemption.properties.effect -eq "Exempt" -and
                $Exemption.properties.exemptionData.exemptionCategory -eq "Waiver" -and
                $Exemption.properties.exemptionData.assignedAssessment.assessmentKey -eq $AssessmentKey -and
                $Exemption.properties.expiresOn
            ) {

                $ExpectedExpiration = [datetimeoffset]$ExpiresOn

                $ActualExpiration = [datetimeoffset]$Exemption.properties.expiresOn

                $ExpirationDifference = [math]::Abs(
                    ($ActualExpiration - $ExpectedExpiration).TotalSeconds
                )

                if ($ExpirationDifference -le 1) {
                    break
                }
            }

            $Exemption = $null

            if ($Attempt -lt 5) {
                Start-Sleep -Seconds 2
            }
        }

        if (-not $Exemption) {
            throw "PUT accepted but exemption verification failed."
        }

        #endregion

        #region Update Existing Exemptions Index

        $ExistingExemptionsIndex[$Key] = @(
            [PSCustomObject]@{
                id                   = $Exemption.id
                StandardAssignmentId = $Exemption.name
                AssessmentKey        = $AssessmentKey
                DisplayName          = $Exemption.properties.displayName
                ExemptionCategory    = $Exemption.properties.exemptionData.exemptionCategory
                ExpiresOn            = $Exemption.properties.expiresOn
            }
        )

        #endregion

        #region Update Result

        $Result.StandardAssignmentId = $Exemption.name
        $Result.ExpiresOn = $Exemption.properties.expiresOn

        $Result.Status = if ($Operation -eq "Renew") {
            "Renewed"
        }
        else {
            "Created"
        }

        Write-Host "Exemption $($Result.Status.ToLower()) and verified." -ForegroundColor Green

        #endregion
    }
    catch {

        $Result.Status = if ($PutAccepted) {
            "VerificationFailed"
        }
        elseif ($PutAttempted) {
            "PutFailedOrUnconfirmed"
        }
        else {
            "Failed"
        }

        $Result.Error = $_.Exception.Message

        Write-Warning "$ResourceName - $($Result.Error)"
    }
    finally {

        $Results.Add($Result)
    }
}

Write-Progress -Activity "Processing MDFC Exemptions" -Completed

#endregion

#region Summary

Write-Host ""
Write-Host "Execution Summary" -ForegroundColor Cyan

$Results |
Group-Object Status |
Select-Object Name, Count |
Format-Table -AutoSize

$Results |
Sort-Object ResourceName, RecommendationName

#endregion