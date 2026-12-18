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
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Sets the default wallpaper for users created from an Azure VM Image Builder image.
.DESCRIPTION
Run elevated during image customization. Downloads and converts the image to JPEG,
then updates the Default User profile (not the build account or existing users).
No wallpaper policy is enforced, so users can change their wallpaper after sign-in.
.EXAMPLE
.\Set-WallPaper.ps1 -WallpaperUrl 'https://contoso.com/wallpaper.png' -WallpaperStyle Fit
#>
[CmdletBinding()]
param (
    [ValidateScript({
            $Uri = $null
            if (-not [Uri]::TryCreate($_, [UriKind]::Absolute, [ref] $Uri) -or $Uri.Scheme -ne 'https') {
                throw 'WallpaperUrl must be an absolute HTTPS URL.'
            }
            $true
        })]
    [string] $WallpaperUrl = "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/master/Azure/Azure%20VM%20Image%20Builder/Azure-Image-Builder.png",

    [ValidateSet('Fill', 'Fit', 'Stretch', 'Tile', 'Center', 'Span')]
    [string] $WallpaperStyle = 'Fill'
)

Clear-Host

$CurrentScript = $MyInvocation.MyCommand.Path
#Getting the current directory (where this script file resides)
$CurrentDir = Split-Path -Path $CurrentScript -Parent
$TranscriptFile = $CurrentScript -replace ".ps1$", "_$("{0:yyyyMMddHHmmss}" -f (Get-Date)).txt"
$TranscriptFile = "C:\Set-WallPaper.txt"
Start-Transcript -Path $TranscriptFile -IncludeInvocationHeader
$ErrorActionPreference = 'Stop'

$WallpaperDirectory = "$env:WinDir\Web\Wallpaper\Corporate"
$WallpaperPath = Join-Path -Path $WallpaperDirectory -ChildPath 'Wallpaper.jpg'
$DefaultUserProfile = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -Name Default
$DefaultUserHive = Join-Path -Path ([Environment]::ExpandEnvironmentVariables($DefaultUserProfile)) -ChildPath 'NTUSER.DAT'
$OperationId = [Guid]::NewGuid().ToString('N')
$RegistryHive = "HKU\AIB_DefaultUser_$OperationId"
$RegistryPath = "$RegistryHive\Control Panel\Desktop"
$DownloadPath = Join-Path -Path $WallpaperDirectory -ChildPath "$OperationId.download"
$ConvertedPath = Join-Path -Path $WallpaperDirectory -ChildPath "$OperationId.jpg"
$RegExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\reg.exe'
$HiveLoaded = $false
$ConfigurationError = $null

$Styles = @{
    Fill    = @{ WallpaperStyle = '10'; TileWallpaper = '0' }
    Fit     = @{ WallpaperStyle = '6'; TileWallpaper = '0' }
    Stretch = @{ WallpaperStyle = '2'; TileWallpaper = '0' }
    Tile    = @{ WallpaperStyle = '0'; TileWallpaper = '1' }
    Center  = @{ WallpaperStyle = '0'; TileWallpaper = '0' }
    Span    = @{ WallpaperStyle = '22'; TileWallpaper = '0' }
}

if (-not (Test-Path -LiteralPath $DefaultUserHive -PathType Leaf)) {
    throw "Default User registry hive not found: $DefaultUserHive"
}

try {
    $null = New-Item -Path $WallpaperDirectory -ItemType Directory -Force

    $DownloadParams = @{
        Uri             = $WallpaperUrl
        OutFile         = $DownloadPath
        UseBasicParsing = $true
        TimeoutSec      = 60
        ErrorAction     = 'Stop'
    }

    $OriginalSecurityProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
            try {
                Invoke-WebRequest @DownloadParams
                break
            }
            catch {
                if ($Attempt -eq 3) {
                    throw
                }
                Write-Warning -Message "Wallpaper download attempt $Attempt failed. Retrying in 5 seconds."
                Start-Sleep -Seconds 5
            }
        }
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    }

    # Decode before replacing the installed image; the URL need not end in an image extension.
    Add-Type -AssemblyName System.Drawing
    $Image = [System.Drawing.Image]::FromFile($DownloadPath)
    try {
        $Image.Save($ConvertedPath, [System.Drawing.Imaging.ImageFormat]::Jpeg)
    }
    finally {
        $Image.Dispose()
    }
    Move-Item -LiteralPath $ConvertedPath -Destination $WallpaperPath -Force

    & $RegExe load $RegistryHive $DefaultUserHive
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to load Default User registry hive (exit code $LASTEXITCODE)."
    }
    $HiveLoaded = $true

    $Properties = @{
        Wallpaper      = $WallpaperPath
        WallpaperStyle = $Styles[$WallpaperStyle].WallpaperStyle
        TileWallpaper  = $Styles[$WallpaperStyle].TileWallpaper
    }

    foreach ($Property in $Properties.GetEnumerator()) {
        # reg.exe closes its handles on exit, allowing the hive to be unloaded reliably.
        & $RegExe add $RegistryPath /v $Property.Key /t REG_SZ /d $Property.Value /f
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to set Default User '$($Property.Key)' (exit code $LASTEXITCODE)."
        }
    }
}
catch {
    $ConfigurationError = $_
    throw
}
finally {
    try {
        if ($HiveLoaded) {
            & $RegExe unload $RegistryHive
            if ($LASTEXITCODE -ne 0) {
                $UnloadError = "Unable to unload Default User registry hive '$RegistryHive' (exit code $LASTEXITCODE)."
                if ($ConfigurationError) {
                    $UnloadError += " Original error: $($ConfigurationError.Exception.Message)"
                }
                throw $UnloadError
            }
        }
    }
    finally {
        foreach ($TemporaryPath in @($DownloadPath, $ConvertedPath)) {
            if (Test-Path -LiteralPath $TemporaryPath) {
                Remove-Item -LiteralPath $TemporaryPath -Force
            }
        }
    }
}

Write-Output -InputObject "Wallpaper configured for new users: $WallpaperPath"
Write-Output -InputObject "Wallpaper style: $WallpaperStyle"

Stop-Transcript