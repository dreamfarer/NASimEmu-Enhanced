# Install an outdated, unpatched Windscribe VPN client vulnerable to
# CVE-2018-11479: the WindscribeService runs as LocalSystem and exposes a named
# pipe (\\.\pipe\WindscribeService) that launches an attacker-supplied program
# without validating it, so any local user can execute code as SYSTEM. It
# affects Windscribe before 1.82; we install 1.81 Build 44. This is a pure
# version vulnerability -- nothing is misconfigured, the client is simply
# outdated. The Metasploit module exploited by the emulation is
# exploit/windows/local/windscribe_windscribeservice_priv_esc.
$ErrorActionPreference = 'Stop'

$Version    = '1.81.44'
$Installer  = "C:\vagrant\windows-install-script\Windscribe_$Version.exe"
# Internet Archive capture of Windscribe's own CDN: the only remaining source
# for the pre-1.82 build (public mirrors keep only >= 1.83).
$ArchiveUrl = 'https://web.archive.org/web/20180511081241id_/https://assets.windscribe.com/desktop/win/Windscribe.exe'
$Sha256     = '8A7D64F012C8CCF4027011201CDF405BFF478496F42B104154EE836B77C9A11F'
$ServiceExe = 'C:\Program Files (x86)\Windscribe\WindscribeService.exe'

Write-Host "Installing outdated Windscribe $Version (CVE-2018-11479)"

# Prefer the installer bundled in the repo; fall back to the Internet Archive.
if (-not (Test-Path $Installer)) {
    Write-Host "Bundled installer not found, downloading from the Internet Archive"
    New-Item -ItemType Directory -Force -Path (Split-Path $Installer) | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    (New-Object Net.WebClient).DownloadFile($ArchiveUrl, $Installer)
}

# Verify the exact vulnerable build before running it.
$actual = (Get-FileHash -Algorithm SHA256 -Path $Installer).Hash
if ($actual -ne $Sha256) {
    throw "Windscribe installer SHA256 mismatch: expected $Sha256, got $actual"
}

# The silent install extracts all program files first, then hangs on the TAP
# driver trust dialog (which /SUPPRESSMSGBOXES does not cover). The exploit
# targets the service, not the VPN driver, so we launch the installer, wait for
# the service binary to be extracted, let the rest settle, then kill the hung
# installer and register the service ourselves.
$proc = Start-Process -FilePath $Installer `
    -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-' -PassThru
$deadline = (Get-Date).AddMinutes(5)
while (-not (Test-Path $ServiceExe) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
}
if (Test-Path $ServiceExe) { Start-Sleep -Seconds 20 }  # let the remaining files finish extracting

Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
Get-Process -Name 'Windscribe*', 'tapinstall', 'dpinst*' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue

if (-not (Test-Path $ServiceExe)) {
    throw "Windscribe service binary was not extracted: $ServiceExe"
}

# Register and start the vulnerable service as LocalSystem. The aborted install
# never created the service, so we create it directly; New-Service runs it as
# LocalSystem by default, exactly as the full install would.
if (Get-Service -Name WindscribeService -ErrorAction SilentlyContinue) {
    sc.exe stop WindscribeService | Out-Null
    sc.exe delete WindscribeService | Out-Null
    Start-Sleep -Seconds 2
}
New-Service -Name WindscribeService -BinaryPathName "`"$ServiceExe`"" `
    -DisplayName 'WindscribeService' -StartupType Automatic | Out-Null
Start-Service -Name WindscribeService

Write-Host "WindscribeService state:"
sc.exe query WindscribeService
