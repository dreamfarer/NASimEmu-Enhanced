Write-Host "Removing weak service NASimWeakSvc"
sc.exe stop NASimWeakSvc 2>$null
sc.exe delete NASimWeakSvc 2>$null
