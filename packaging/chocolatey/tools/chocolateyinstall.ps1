$ErrorActionPreference = 'Stop'

# Chocolatey puts every .exe in this folder on the PATH, and removes it again.
$package = @{
    PackageName    = $env:ChocolateyPackageName
    UnzipLocation  = Split-Path -Parent $MyInvocation.MyCommand.Definition
    Url64bit       = '@BASE_URL@/mendwire_@VERSION@_windows_amd64.zip'
    Checksum64     = '@SHA256_windows_amd64@'
    ChecksumType64 = 'sha256'
}
Install-ChocolateyZipPackage @package
