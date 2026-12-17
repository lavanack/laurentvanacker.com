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

param (
    [string] $WallpaperUrl = "https://raw.githubusercontent.com/lavanack/laurentvanacker.com/master/Azure/Azure%20VM%20Image%20Builder/Azure-Image-Builder.png",

    [ValidateSet('Fill', 'Fit', 'Stretch', 'Tile', 'Center', 'Span')]
    [string] $WallpaperStyle = 'Fill'
)

$ErrorActionPreference = 'Stop'

$WallpaperDirectory = "$env:WinDir\Web\Wallpaper\Corporate"
$WallpaperPath      = Join-Path $WallpaperDirectory 'Wallpaper.jpg'
$DefaultUserHive    = "$env:SystemDrive\Users\Default\NTUSER.DAT"
$RegistryHive       = 'HKU\AIB_DefaultUser'
$RegistryPath       = 'Registry::HKEY_USERS\AIB_DefaultUser\Control Panel\Desktop'

$Styles = @{
    Fill    = @{ WallpaperStyle = '10'; TileWallpaper = '0' }
    Fit     = @{ WallpaperStyle = '6';  TileWallpaper = '0' }
    Stretch = @{ WallpaperStyle = '2';  TileWallpaper = '0' }
    Tile    = @{ WallpaperStyle = '0';  TileWallpaper = '1' }
    Center  = @{ WallpaperStyle = '0';  TileWallpaper = '0' }
    Span    = @{ WallpaperStyle = '22'; TileWallpaper = '0' }
}

# Create destination directory

$null = New-Item -Path $WallpaperDirectory -ItemType Directory -Force

# Download wallpaper

$DownloadParams = @{
    Uri             = $WallpaperUrl
    OutFile         = $WallpaperPath
    UseBasicParsing = $true
}

Invoke-WebRequest @DownloadParams

# Load Default User registry hive

& reg.exe load $RegistryHive $DefaultUserHive

if ($LASTEXITCODE -ne 0) {
    throw 'Unable to load Default User registry hive.'
}

try {

    $null = New-Item -Path $RegistryPath -Force

    $Properties = @{
        Wallpaper      = $WallpaperPath
        WallpaperStyle = $Styles[$WallpaperStyle].WallpaperStyle
        TileWallpaper  = $Styles[$WallpaperStyle].TileWallpaper
    }

    foreach ($Property in $Properties.GetEnumerator()) {

        $RegistryParams = @{
            Path         = $RegistryPath
            Name         = $Property.Key
            Value        = $Property.Value
            PropertyType = 'String'
            Force        = $true
        }

        New-ItemProperty @RegistryParams | Out-Null
    }

    Write-Output -InputObject "Wallpaper configured: $WallpaperPath"
    Write-Output -InputObject "Wallpaper style: $WallpaperStyle"

}
finally {

    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()

    & reg.exe unload $RegistryHive

    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to unload Default User registry hive.'
    }
}