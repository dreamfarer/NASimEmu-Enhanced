param (
    [string[]]$processes = ''
)


function ResetEverything
{
    C:/vagrant/windows-up-down-script/down-windscribe.ps1
}


function Windscribe
{
    C:/vagrant/windows-up-down-script/up-windscribe.ps1
}


ResetEverything
if($processes){
    foreach ($process in $processes.Split(',')) {
        switch($process){
            "windscribe_windows_system"{
                Windscribe
            }
            default{
                 Write-Error "Unknown arg $process"
            }
        }
    }
}
