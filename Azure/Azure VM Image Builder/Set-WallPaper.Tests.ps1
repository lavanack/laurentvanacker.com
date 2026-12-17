BeforeAll {
    $ScriptPath = Join-Path $PSScriptRoot 'Set-WallPaper.ps1'
    # Exercise the script unelevated, redirecting its native registry boundary to a mock.
    $WallpaperScript = [ScriptBlock]::Create(
        (Get-Content -LiteralPath $ScriptPath -Raw).Replace('#Requires -RunAsAdministrator', '')
    )
    function Invoke-TestRegistry {
        param (
            [string] $Operation,
            [string] $Path,
            [Parameter(ValueFromRemainingArguments)]
            [string[]] $Remaining
        )
        throw 'Registry calls must be mocked.'
    }

    Add-Type -AssemblyName System.Drawing
    $SourceImage = Join-Path $TestDrive 'source.png'
    $Bitmap = New-Object System.Drawing.Bitmap 2, 2
    try {
        $Bitmap.Save($SourceImage, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $Bitmap.Dispose()
    }
    $OriginalWinDir = $env:WinDir
    $OriginalLastExitCode = $global:LASTEXITCODE
}

Describe 'Image Builder default wallpaper' {
    BeforeEach {
        $env:WinDir = Join-Path $TestDrive 'Windows'
        $DefaultProfile = Join-Path $TestDrive 'Default'
        $null = New-Item -Path $DefaultProfile -ItemType Directory -Force
        Set-Content -LiteralPath (Join-Path $DefaultProfile 'NTUSER.DAT') -Value 'test hive'
        $ExpectedWallpaper = Join-Path $env:WinDir 'Web\Wallpaper\Corporate\Wallpaper.jpg'
        $script:DownloadAttempts = 0
        Mock Get-ItemPropertyValue { $DefaultProfile }
        Mock Join-Path { 'Invoke-TestRegistry' } -ParameterFilter { $ChildPath -eq 'System32\reg.exe' }
        Mock Invoke-TestRegistry { $global:LASTEXITCODE = 0 }
        Mock Invoke-WebRequest {
            $script:DownloadAttempts++
            Copy-Item -LiteralPath $SourceImage -Destination $OutFile -Force
        }
        Mock Start-Sleep {}
        Mock Write-Warning {}
    }

    It 'converts PNG content to JPEG and sets the default profile values for <Style>' -TestCases @(
        @{ Style = 'Fill'; Value = '10'; Tile = '0' }
        @{ Style = 'Fit'; Value = '6'; Tile = '0' }
        @{ Style = 'Stretch'; Value = '2'; Tile = '0' }
        @{ Style = 'Tile'; Value = '0'; Tile = '1' }
        @{ Style = 'Center'; Value = '0'; Tile = '0' }
        @{ Style = 'Span'; Value = '22'; Tile = '0' }
    ) {
        param ($Style, $Value, $Tile)
        $Output = & $WallpaperScript -WallpaperStyle $Style
        $Output | Should -Contain "Wallpaper configured for new users: $ExpectedWallpaper"
        $Image = [System.Drawing.Image]::FromFile($ExpectedWallpaper)
        try {
            $Image.RawFormat.Guid | Should -Be ([System.Drawing.Imaging.ImageFormat]::Jpeg.Guid)
        }
        finally {
            $Image.Dispose()
        }
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'load' -and $Path -match '^HKU\\AIB_DefaultUser_[a-f0-9]{32}$'
        }
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'add' -and $Path -like '*\Control Panel\Desktop' -and
            $Remaining[1] -eq 'Wallpaper' -and $Remaining[5] -eq $ExpectedWallpaper
        }
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'add' -and $Remaining[1] -eq 'WallpaperStyle' -and $Remaining[5] -eq $Value
        }
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'add' -and $Remaining[1] -eq 'TileWallpaper' -and $Remaining[5] -eq $Tile
        }
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter { $Operation -eq 'unload' }
        @(Get-ChildItem -LiteralPath (Split-Path $ExpectedWallpaper) -File).Name | Should -Be 'Wallpaper.jpg'
    }

    It 'retries a transient download failure and restores TLS settings' {
        $OriginalProtocol = [Net.ServicePointManager]::SecurityProtocol
        Mock Invoke-WebRequest {
            $script:DownloadAttempts++
            if ($script:DownloadAttempts -eq 1) { throw 'Transient download failure' }
            Copy-Item -LiteralPath $SourceImage -Destination $OutFile -Force
        }
        & $WallpaperScript
        Should -Invoke Invoke-WebRequest -Times 2 -Exactly
        Should -Invoke Start-Sleep -Times 1 -Exactly
        [Net.ServicePointManager]::SecurityProtocol | Should -Be $OriginalProtocol
    }

    It 'stops after three failed downloads without touching the hive or installed wallpaper' {
        $null = New-Item -Path (Split-Path $ExpectedWallpaper) -ItemType Directory -Force
        Set-Content -LiteralPath $ExpectedWallpaper -Value 'existing wallpaper'
        Mock Invoke-WebRequest {
            Set-Content -LiteralPath $OutFile -Value 'partial download'
            throw 'Download failed'
        }
        { & $WallpaperScript } | Should -Throw '*Download failed*'
        Should -Invoke Invoke-WebRequest -Times 3 -Exactly
        Should -Invoke Invoke-TestRegistry -Times 0 -Exactly
        Get-Content -LiteralPath $ExpectedWallpaper | Should -Be 'existing wallpaper'
        @(Get-ChildItem -LiteralPath (Split-Path $ExpectedWallpaper) -File).Name | Should -Be 'Wallpaper.jpg'
    }

    It 'rejects invalid image content before replacing the wallpaper or loading the hive' {
        $null = New-Item -Path (Split-Path $ExpectedWallpaper) -ItemType Directory -Force
        Set-Content -LiteralPath $ExpectedWallpaper -Value 'existing wallpaper'
        Mock Invoke-WebRequest { Set-Content -LiteralPath $OutFile -Value '<html>Not an image</html>' }
        { & $WallpaperScript } | Should -Throw
        Should -Invoke Invoke-TestRegistry -Times 0 -Exactly
        Get-Content -LiteralPath $ExpectedWallpaper | Should -Be 'existing wallpaper'
        @(Get-ChildItem -LiteralPath (Split-Path $ExpectedWallpaper) -File).Name | Should -Be 'Wallpaper.jpg'
    }

    It 'does not unload a hive it failed to load' {
        Mock Invoke-TestRegistry { $global:LASTEXITCODE = 1 } -ParameterFilter { $Operation -eq 'load' }
        { & $WallpaperScript } | Should -Throw '*Unable to load*'
        Should -Invoke Invoke-TestRegistry -Times 0 -Exactly -ParameterFilter { $Operation -eq 'unload' }
    }

    It 'unloads the hive after a registry write fails' {
        Mock Invoke-TestRegistry { $global:LASTEXITCODE = 1 } -ParameterFilter { $Operation -eq 'add' }
        { & $WallpaperScript } | Should -Throw '*Unable to set Default User*'
        Should -Invoke Invoke-TestRegistry -Times 1 -Exactly -ParameterFilter { $Operation -eq 'unload' }
    }

    It 'reports both errors if writing and unloading fail' {
        Mock Invoke-TestRegistry { $global:LASTEXITCODE = 1 } -ParameterFilter { $Operation -in 'add', 'unload' }
        { & $WallpaperScript } | Should -Throw '*Unable to unload*Original error:*Unable to set Default User*'
    }

    It 'fails if unloading fails after successful writes' {
        Mock Invoke-TestRegistry { $global:LASTEXITCODE = 1 } -ParameterFilter { $Operation -eq 'unload' }
        { & $WallpaperScript } | Should -Throw '*Unable to unload*'
    }

    It 'rejects non-HTTPS URLs before downloading' {
        { & $WallpaperScript -WallpaperUrl 'http://contoso.com/wallpaper.png' } | Should -Throw '*HTTPS*'
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }
}

AfterAll {
    $env:WinDir = $OriginalWinDir
    $global:LASTEXITCODE = $OriginalLastExitCode
}
