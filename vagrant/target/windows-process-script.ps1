param (
    [string[]]$processes = ''
)


function ResetEverything
{
    C:/vagrant/windows-up-down-script/down-weaksvc.ps1
}


function WeakService
{
    C:/vagrant/windows-up-down-script/up-weaksvc.ps1
}


ResetEverything
if($processes){
    foreach ($process in $processes.Split(',')) {
        switch($process){
            "misconfiguredsvc_windows_system"{
                WeakService
            }
            default{
                 Write-Error "Unknown arg $process"
            }
        }
    }
}
