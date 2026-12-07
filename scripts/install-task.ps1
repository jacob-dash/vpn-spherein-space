# Registers the "SphereVPN" scheduled task: starts sphere-vpn at logon, hidden, and
# restarts it every minute if it stops (same shape as SphereAuth).
$ErrorActionPreference = 'Stop'
$vbs = Join-Path $PSScriptRoot 'sphere-vpn-hidden.vbs'
$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //Nologo `"$vbs`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'SphereVPN' -Action $action -Trigger $trigger -Settings $settings `
  -Description 'sphere-vpn: WARP + Tor exits for vpn.spherein.space (127.0.0.1:8850)' -Force | Out-Null
Start-ScheduledTask -TaskName 'SphereVPN'
Write-Host 'SphereVPN task registered and started.'
