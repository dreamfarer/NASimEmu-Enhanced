Write-Host "Removing misconfigured service MisconfiguredSvc"
sc.exe stop MisconfiguredSvc 2>$null
sc.exe delete MisconfiguredSvc 2>$null
