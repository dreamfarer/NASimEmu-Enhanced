Write-Host "Creating misconfigured service MisconfiguredSvc (LocalSystem, weak DACL)"
sc.exe stop MisconfiguredSvc 2>$null
sc.exe delete MisconfiguredSvc 2>$null

sc.exe create MisconfiguredSvc binPath= "cmd.exe /c echo MisconfiguredSvc" start= demand obj= LocalSystem DisplayName= "NASim Misconfigured Service"
sc.exe sdset MisconfiguredSvc "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"

Write-Host "MisconfiguredSvc DACL:"
sc.exe sdshow MisconfiguredSvc