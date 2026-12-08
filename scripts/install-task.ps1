# Registers the "SphereVPN" scheduled task: starts sphere-vpn at logon and starts it again
# within a minute if it stops.
#
#   install-task.ps1          the Rust panel, dist\sphere-vpn.exe, started directly (no console,
#                             no wrapper; it writes server.log itself). Build it first:
#                             cargo build --release --manifest-path rust\Cargo.toml
#                             copy rust\target\release\sphere-vpn.exe dist\
#   install-task.ps1 -Node    the Node panel (src\server.js) through sphere-vpn-hidden.vbs
#
# To change a running install, register first, then restart with the shared restart script
# (stop the process on 8850, wait for the task to finish, start the task). Don't kill and
# `schtasks /Run` back to back: IgnoreNew drops the run.
param([switch]$Node, [switch]$NoStart)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if ($Node) {
  $vbs = Join-Path $PSScriptRoot 'sphere-vpn-hidden.vbs'
  $action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //Nologo `"$vbs`""
} else {
  $exe = Join-Path $root 'dist\sphere-vpn.exe'
  if (-not (Test-Path $exe)) { throw "$exe is missing: build it first (see the top of this script)." }
  $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $root
}
$atLogon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
# "Start if not running": fires every minute; IgnoreNew drops it while the panel is up.
$everyMinute = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'SphereVPN' -Action $action -Trigger $atLogon, $everyMinute -Settings $settings `
  -Description 'sphere-vpn: WARP + Tor exits for vpn.spherein.space (127.0.0.1:8850)' -Force | Out-Null
if ($NoStart) { Write-Host 'SphereVPN task registered.'; return }
Start-ScheduledTask -TaskName 'SphereVPN'
Write-Host 'SphereVPN task registered and started.'
