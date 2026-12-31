$ScriptPath = Join-Path $PSScriptRoot 'New-AzAVDSREAgent.ps1'
$Tokens = $null
$ParseErrors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$Tokens, [ref]$ParseErrors)
if ($ParseErrors) { throw ($ParseErrors | Out-String) }
$FunctionAst = $Ast.Find({
        param($Node)
        $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $Node.Name -eq 'Import-AzureSREAgentSkill'
    }, $true)
Invoke-Expression $FunctionAst.Extent.Text

Describe 'Import-AzureSREAgentSkill' {
    BeforeEach {
        $script:SkillPath = Join-Path $TestDrive 'SKILL.md'
        $script:Markdown = "---`nname: test-skill`ndescription: >`n  Investigates failures,`n  including caf$([char]0xE9).`n---`n`n# Instructions`n"
        [System.IO.File]::WriteAllText($script:SkillPath, $script:Markdown, (New-Object System.Text.UTF8Encoding($false)))
        $script:Existing = $null
        $script:Saved = $null
        $script:PutCount = 0
        $script:GetCount = 0
        $script:NotFoundAfterPut = 0
        Mock Invoke-AzRestMethod {
            [PSCustomObject]@{ StatusCode = 200; Content = '{"properties":{"agentEndpoint":"https://agent.example.azuresre.ai"}}' }
        }
        Mock Get-AzAccessToken { [PSCustomObject]@{ Token = 'test-secret-token' } }
        Mock Invoke-RestMethod {
            $script:GetCount++
            if ($script:Saved -and $script:NotFoundAfterPut -gt 0) {
                $script:NotFoundAfterPut--
            }
            elseif ($script:Saved) { return $script:Saved }
            elseif ($script:Existing) { return $script:Existing }
            $Exception = New-Object System.Exception 'Not found'
            $Exception | Add-Member -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = 404 })
            throw $Exception
        }
        Mock Invoke-WebRequest {
            $script:PutCount++
            $script:Saved = [System.Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
            [PSCustomObject]@{ StatusCode = 201 }
        }
        Mock Start-Sleep {}
    }

    It 'creates a skill from a piped file, preserving UTF-8 and returning a verified result without logging the token' {
        $Output = @(Get-Item -LiteralPath $script:SkillPath | Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -Verbose 4>&1)
        $Result = @($Output | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })
        $Result.Count | Should Be 1
        $Result[0].Status | Should Be 'Created'
        $Result[0].Verified | Should Be $true
        $script:Saved.properties.name | Should Be 'test-skill'
        $script:Saved.properties.description | Should Be "Investigates failures, including caf$([char]0xE9)."
        ($script:Saved.properties.skillContent -ceq $script:Markdown) | Should Be $true
        ($Output | Out-String) | Should Not Match 'test-secret-token'
    }

    It 'imports the repository AVD skill file' {
        $Path = Join-Path $PSScriptRoot 'Skills\avd-connection-investigation\SKILL.md'
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $Path
        $Result.Status | Should Be 'Created'
        $script:Saved.name | Should Be 'avd-connection-investigation'
        $script:Saved.properties.description | Should Match 'Investigates Azure Virtual Desktop connection failures'
    }

    It 'returns unchanged without sending a PUT' {
        $script:Existing = [PSCustomObject]@{
            name = 'test-skill'; type = 'Skill'
            properties = [PSCustomObject]@{ description = "Investigates failures, including caf$([char]0xE9)."; skillContent = $script:Markdown }
        }
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath
        $Result.Status | Should Be 'Unchanged'
        $script:PutCount | Should Be 0
    }

    It 'updates without truncating nested tools, files or tags and retries an eventual 404' {
        $script:Existing = [PSCustomObject]@{
            name = 'test-skill'; type = 'Skill'; tags = @('existing')
            properties = [PSCustomObject]@{
                description = 'old'; skillContent = 'old'
                tools = @(@{ name = 'query'; settings = @{ nested = @{ value = 'keep' } } })
                additionalFiles = @(@{ displayName = 'reference.md'; fileContent = 'keep' })
            }
        }
        $script:NotFoundAfterPut = 1
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath -RetryDelaySeconds 1
        $Result.Status | Should Be 'Updated'
        $script:Saved.properties.tools[0].settings.nested.value | Should Be 'keep'
        $script:Saved.properties.additionalFiles[0].fileContent | Should Be 'keep'
        $script:Saved.tags[0] | Should Be 'existing'
        $script:GetCount | Should Be 3
    }

    It 'reports a planned create without sending a PUT with WhatIf' {
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath -WhatIf
        $Result.Status | Should Be 'Planned: Create'
        $Result.Verified | Should Be $false
        $script:PutCount | Should Be 0
    }

    It 'reports invalid files and continues to the next file' {
        $Invalid = Join-Path $TestDrive 'invalid.md'
        [System.IO.File]::WriteAllText($Invalid, "---`nname: bad`nname: duplicate`ndescription: test`n---`n")
        $Results = @(Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $Invalid, $script:SkillPath -WarningAction SilentlyContinue)
        $Results.Count | Should Be 2
        $Results[0].Status | Should Be 'Failed'
        $Results[0].ErrorMessage | Should Match 'exactly one skill name'
        $Results[1].Status | Should Be 'Created'
    }

    It 'decodes quoted YAML strings without corrupting escaped characters' {
        $script:Markdown = @'
---
name: test-skill
description: "Investigate \"quoted\" failures"
---
# Instructions
'@
        [System.IO.File]::WriteAllText($script:SkillPath, $script:Markdown)
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath
        $Result.Status | Should Be 'Created'
        $script:Saved.properties.description | Should Be 'Investigate "quoted" failures'
    }

    It 'reports verification failure rather than claiming success' {
        $script:NotFoundAfterPut = 2
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath -MaximumRetryCount 2 -WarningAction SilentlyContinue
        $Result.Status | Should Be 'Failed'
        $Result.Verified | Should Be $false
        $Result.ErrorMessage | Should Match 'could not be verified'
        $script:PutCount | Should Be 1
    }

    It 'does not treat an authorization error as a missing skill' {
        Mock Invoke-RestMethod {
            $Exception = New-Object System.Exception 'Forbidden'
            $Exception | Add-Member -NotePropertyName Response -NotePropertyValue ([PSCustomObject]@{ StatusCode = 403 })
            throw $Exception
        }
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath -WarningAction SilentlyContinue
        $Result.Status | Should Be 'Failed'
        $Result.StatusCode | Should Be 403
        $script:PutCount | Should Be 0
    }

    It 'rejects unexpected agent endpoints before acquiring a data-plane token' {
        Mock Invoke-AzRestMethod {
            [PSCustomObject]@{ StatusCode = 200; Content = '{"properties":{"agentEndpoint":"https://unexpected.example"}}' }
        }
        $Caught = $false
        try {
            Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath
        }
        catch {
            $Caught = $true
            $_.Exception.Message | Should Match 'Unexpected Azure SRE Agent endpoint'
        }
        $Caught | Should Be $true
        Assert-MockCalled Get-AzAccessToken -Times 0 -Exactly -Scope It
    }

    It 'stops on an invalid file when requested' {
        $Caught = $false
        try {
            Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath (Join-Path $TestDrive 'missing.md') -StopOnError
        }
        catch {
            $Caught = $true
            $_.Exception.Message | Should Match 'Skill file not found'
        }
        $Caught | Should Be $true
        $script:PutCount | Should Be 0
    }

    It 'refuses to overwrite a skill managed by an external source' {
        $script:Existing = [PSCustomObject]@{
            name = 'test-skill'; type = 'Skill'
            properties = [PSCustomObject]@{ description = 'old'; skillContent = 'old'; sourceCodeRepo = 'repo' }
        }
        $Result = Import-AzureSREAgentSkill -AzureSREAgentId '/agent' -SkillFilePath $script:SkillPath -WarningAction SilentlyContinue
        $Result.Status | Should Be 'Failed'
        $Result.ErrorMessage | Should Match 'managed by an external source'
        $script:PutCount | Should Be 0
    }
}
