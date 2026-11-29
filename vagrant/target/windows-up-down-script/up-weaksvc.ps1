Write-Host "Creating weak service NASimWeakSvc (LocalSystem, weak DACL)"

# A deterministic root-privesc target, mirroring the linux docker-group vuln: a
# service that runs as LocalSystem but whose DACL a low-priv foothold user can
# reconfigure. Metasploit exploit/windows/local/service_permissions then rewrites
# its binPath to a payload and (re)starts it, yielding a SYSTEM session.

# idempotent re-create
sc.exe stop NASimWeakSvc 2>$null
sc.exe delete NASimWeakSvc 2>$null

# benign start command so the service is valid (the privesc overwrites binPath anyway)
sc.exe create NASimWeakSvc binPath= "cmd.exe /c echo NASimWeakSvc" start= demand obj= LocalSystem DisplayName= "NASim Weak Service"

# Weaken the DACL: grant Authenticated Users (AU) and Everyone (WD) full service
# access (SERVICE_ALL_ACCESS rights), keeping SYSTEM (SY) and Administrators (BA).
# Full-access service rights string: CCDCLCSWRPWPDTLOCRSDRCWDWO.
sc.exe sdset NASimWeakSvc "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"

Write-Host "NASimWeakSvc DACL:"
sc.exe sdshow NASimWeakSvc
