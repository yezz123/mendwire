# Installs mendwire on Windows, for the current user:
#
#   irm https://mendwire.dev/install.ps1 | iex
#
# It downloads a release from GitHub, compares the SHA-256 checksum, copies one
# file, or two with a team of agents, and adds their folder to your PATH. It needs
# no administrator.
#
# MENDWIRE_VERSION      a version such as 0.3.0; default: the newest
# MENDWIRE_INSTALL_DIR  default: %LOCALAPPDATA%\Programs\mendwire
# MENDWIRE_TEAM         1 also installs mendwire-team, for a team of agents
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
    $programs = switch ($env:MENDWIRE_TEAM) {
        { $_ -in '1', 'true' } { 'mendwire', 'mendwire-team' }
        { $_ -in $null, '', '0', 'false' } {
            'mendwire'
            # One that is there would not understand the new mendwire.
            if (Test-Path "$directory\mendwire-team.exe") { 'mendwire-team' }
        }
        default { throw "mendwire: MENDWIRE_TEAM can be 1 or 0, and not `"$_`"" }
    }
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
    New-Item -ItemType Directory $work | Out-Null
    try {
        Invoke-WebRequest -UseBasicParsing "$base/checksums.txt" -OutFile "$work\checksums.txt"
        foreach ($program in $programs) {
            Write-Host "Downloading $program $version for windows/$machine"
            $archive = "${program}_${version}_windows_$machine.zip"
            $line = Get-Content "$work\checksums.txt" | Where-Object { ($_ -split '\s+')[1] -eq $archive }
            if (-not $line) { throw "mendwire: checksums.txt does not list $archive; nothing was installed" }
            Invoke-WebRequest -UseBasicParsing "$base/$archive" -OutFile "$work\$archive"
            if ((Get-FileHash "$work\$archive" -Algorithm SHA256).Hash -ne ($line -split '\s+')[0]) {
                throw "mendwire: the checksum of $archive is wrong; nothing was installed"
            }
            Expand-Archive "$work\$archive" -DestinationPath "$work\$program"
            & "$work\$program\$program.exe" --version | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "mendwire: $program $version does not start on this computer; nothing was installed" }
        }
        New-Item -ItemType Directory -Force $directory | Out-Null
        foreach ($program in $programs) { Copy-Item -Force "$work\$program\$program.exe" $directory }
    } finally {
        # Windows can hold a program for a moment after it ended.
        foreach ($pause in 0, 200, 800, 2000) {
            Start-Sleep -Milliseconds $pause
            Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
            if (-not (Test-Path $work)) { break }
        }
        if (Test-Path $work) { Write-Warning "mendwire: Windows still uses the temporary folder $work. You can delete it later." }
    }

    foreach ($program in $programs) { Write-Host "Installed $(& "$directory\$program.exe" --version) in $directory" }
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
