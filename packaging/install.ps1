# One-click Windows installer for pass2key (x86_64).
# Usage:
#   irm https://raw.githubusercontent.com/logpr/pass2key/main/packaging/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "logpr/pass2key"
$Version = $env:PASS2KEY_VERSION
if (-not $Version) {
    Write-Host "==> Detecting latest pass2key release..."
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "pass2key" }
    $Version = $Release.tag_name
}

$Archive = "pass2key-$Version-x86_64-pc-windows-msvc.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path $env:TEMP ("pass2key-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "==> Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    Write-Host "==> Verifying SHA-256 checksum..."
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match [regex]::Escape($Archive) } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Could not find $Archive in SHA256SUMS.txt"
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToLowerInvariant()
    $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($ExpectedHash -ne $ActualHash) {
        throw "SHA-256 mismatch! Expected $ExpectedHash, got $ActualHash"
    }

    $InstallRoot = Join-Path $env:LOCALAPPDATA "pass2key"
    $BinDir = Join-Path $InstallRoot "bin"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    $Stage = Join-Path $TmpDir "pass2key-$Version-x86_64-pc-windows-msvc"
    Copy-Item -Force (Join-Path $Stage "bin\pass2key.exe") (Join-Path $BinDir "pass2key.exe")
    Copy-Item -Force (Join-Path $Stage "bin\pass2key-ui.exe") (Join-Path $BinDir "pass2key-ui.exe")

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$BinDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$BinDir", "User")
    }

    $StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $ShortcutPath = Join-Path $StartMenu "pass2key.lnk"
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = Join-Path $BinDir "pass2key-ui.exe"
    $Shortcut.Description = "pass2key — Portable Encrypted USB Passkey Vault"
    $Shortcut.Save()

    Write-Host ""
    Write-Host "pass2key $Version installed to $BinDir"
    Write-Host "Open a new terminal and run 'pass2key --help' or launch 'pass2key' from Start Menu."
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
