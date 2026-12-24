# Installs mendwire on Windows, for the current user:
#
#   irm https://raw.githubusercontent.com/yezz123/mendwire/main/install.ps1 | iex
#
# It downloads a release from GitHub, compares the SHA-256 checksum, copies one
# file, and adds its folder to your PATH. It needs no administrator.
#
# MENDWIRE_VERSION      a version such as 0.2.0; default: the newest
# MENDWIRE_INSTALL_DIR  default: %LOCALAPPDATA%\Programs\mendwire
# MENDWIRE_BASE_URL     a mirror with the files of the release

# In a block, so that the settings below end with it. It never calls exit, which
# would close the window of whoever runs it.
& {
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # makes downloads much faster in Windows PowerShell
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repository = 'yezz123/mendwire'
    # A 32-bit PowerShell on 64-bit Windows says what the machine is in the second variable.
    $architecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $machine = switch ($architecture) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        default { throw "mendwire: there is no release for $architecture" }
    }

    $version = $env:MENDWIRE_VERSION
    if (-not $version) {
        # This address leads to the newest release, and its last part is the tag.
        # The API would answer only 60 times an hour for a whole office.
        $request = [Net.WebRequest]::Create("https://github.com/$repository/releases/latest")
        $request.AllowAutoRedirect = $false
        $answer = $request.GetResponse()
        $version = ($answer.Headers['Location'] -split '/')[-1]
        $answer.Close()
    }
    $version = $version -replace '^v', ''
    if ($version -notmatch '^\d+\.\d+\.\d+') { throw "mendwire: `"$version`" is not a version" }

    $base = if ($env:MENDWIRE_BASE_URL) { $env:MENDWIRE_BASE_URL } else { "https://github.com/$repository/releases/download/v$version" }
    $directory = if ($env:MENDWIRE_INSTALL_DIR) { $env:MENDWIRE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\mendwire' }
    $archive = "mendwire_${version}_windows_$machine.zip"
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
    New-Item -ItemType Directory $work | Out-Null
    try {
        Write-Host "Downloading mendwire $version for windows/$machine"
        Invoke-WebRequest -UseBasicParsing "$base/checksums.txt" -OutFile "$work\checksums.txt"
        Invoke-WebRequest -UseBasicParsing "$base/$archive" -OutFile "$work\$archive"
        $line = Get-Content "$work\checksums.txt" | Where-Object { ($_ -split '\s+')[1] -eq $archive }
        if (-not $line) { throw "mendwire: checksums.txt does not list $archive" }
        if ((Get-FileHash "$work\$archive" -Algorithm SHA256).Hash -ne ($line -split '\s+')[0]) {
            throw "mendwire: the checksum of $archive is wrong; nothing was installed"
        }
        Expand-Archive "$work\$archive" -DestinationPath "$work\files"
        New-Item -ItemType Directory -Force $directory | Out-Null
        Copy-Item -Force "$work\files\mendwire.exe" $directory
    } finally {
        Remove-Item -Recurse -Force $work
    }

    Write-Host "Installed $(& "$directory\mendwire.exe" --version) in $directory"
    # From the registry, because [Environment] would replace each %variable% in
    # your PATH by its value.
    $variables = 'registry::HKEY_CURRENT_USER\Environment'
    $path = (Get-Item $variables).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if (($path -split ';') -notcontains $directory) {
        Set-ItemProperty $variables Path ("$path;$directory".TrimStart(';')) -Type ExpandString
        # Tells Windows about the change. The registry alone does not.
        [Environment]::SetEnvironmentVariable('MENDWIRE_INSTALLED', [NullString]::Value, 'User')
        $env:Path = "$env:Path;$directory"
        Write-Host 'Added it to your PATH. Other windows that are open need a restart.'
    }
}
