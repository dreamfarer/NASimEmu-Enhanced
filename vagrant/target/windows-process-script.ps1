param (
    [string[]]$processes = ''
)


function ResetEverything
{
    C:/vagrant/windows-up-down-script/down-misconfiguredsvc.ps1
}


function MisconfiguredService
{
    C:/vagrant/windows-up-down-script/up-misconfiguredsvc.ps1
}


ResetEverything
if($processes){
    foreach ($process in $processes.Split(',')) {
        switch($process){
            "misconfiguredsvc_windows_system"{
                MisconfiguredService
            }
            default{
                 Write-Error "Unknown arg $process"
            }
        }
    }
}
