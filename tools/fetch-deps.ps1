# Fetches pinned third-party sources into third_party/.
# Usage: powershell -ExecutionPolicy Bypass -File tools\fetch-deps.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$deps = @(
    @{ Name = 'aws-lc'; Url = 'https://github.com/aws/aws-lc.git'; Tag = 'v1.73.0' },
    @{ Name = 'catch2'; Url = 'https://github.com/catchorg/Catch2.git'; Tag = 'v3.16.1' }
)

foreach ($d in $deps) {
    $dest = Join-Path $root "third_party\$($d.Name)"
    if (Test-Path (Join-Path $dest 'CMakeLists.txt')) {
        Write-Host "$($d.Name): present at $dest"
        continue
    }
    Write-Host "$($d.Name): cloning $($d.Tag)"
    git -c advice.detachedHead=false clone --depth 1 --branch $d.Tag $d.Url $dest
    if ($LASTEXITCODE -ne 0) { throw "clone of $($d.Name) failed" }
}
