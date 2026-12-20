# Remove the Windscribe client so the CVE-2018-11479 precondition is absent on
# hosts that are not meant to expose the privesc. Unlike a built-in Windows
# service, WindscribeService only exists when the vulnerable client is
# installed, so process_scan treats its absence as the process being absent.
Write-Host "Removing Windscribe (WindscribeService)"

if (Get-Service -Name WindscribeService -ErrorAction SilentlyContinue) {
    sc.exe stop WindscribeService 2>$null
    sc.exe delete WindscribeService 2>$null
}

# Best-effort cleanup of the extracted program files. We skip the bundled
# uninstaller because it can hang on the TAP driver removal prompt, the same way
# the installer does; removing the service is what process_scan actually checks.
Remove-Item -Recurse -Force 'C:\Program Files (x86)\Windscribe' -ErrorAction SilentlyContinue
