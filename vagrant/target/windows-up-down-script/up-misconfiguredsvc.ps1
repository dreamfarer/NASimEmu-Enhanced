Write-Host "Creating misconfigured service MisconfiguredSvc (LocalSystem, weak DACL)"

# A deterministic root-privesc target, mirroring the linux docker-group vuln: a
# service that runs as LocalSystem but whose DACL a low-priv foothold user can
# reconfigure. Metasploit exploit/windows/local/service_permissions then rewrites
# its binPath to a payload and (re)starts it, yielding a SYSTEM session.

# idempotent re-create
sc.exe stop MisconfiguredSvc 2>$null
sc.exe delete MisconfiguredSvc 2>$null

# benign start command so the service is valid (the privesc overwrites binPath anyway)
sc.exe create MisconfiguredSvc binPath= "cmd.exe /c echo MisconfiguredSvc" start= demand obj= LocalSystem DisplayName= "NASim Misconfigured Service"

# Weaken the DACL: grant Authenticated Users (AU) and Everyone (WD) full service
# access (SERVICE_ALL_ACCESS rights), keeping SYSTEM (SY) and Administrators (BA).
# Full-access service rights string: CCDCLCSWRPWPDTLOCRSDRCWDWO.
sc.exe sdset MisconfiguredSvc "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"

Write-Host "MisconfiguredSvc DACL:"
sc.exe sdshow MisconfiguredSvc
