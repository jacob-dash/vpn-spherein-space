# Puts a new panel live, in two steps, from the live checkout.
#
#   deploy.ps1 -Stage             runs every test, the leak test included, then builds the release
#                                 exe and leaves it as dist\sphere-vpn.next.exe. Touches nothing live.
#   deploy.ps1 -Go -Change <name> swaps that exe in (the old one becomes
#                                 dist\sphere-vpn.before-<name>.exe), restarts the task and waits for
#                                 /healthz. If the new build is not ok in time, the old exe goes back.
#                                 (/healthz needs WARP and Tor, so don't deploy during an outage.)
#   deploy.ps1 -Rollback -Change <name>   puts dist\sphere-vpn.before-<name>.exe back.
#
# -Go and -Rollback restart sing-box and Tor: connected devices drop for a few seconds.
param([switch]$Stage, [switch]$Go, [switch]$Rollback, [string]$Change, [int]$HealthTimeout = 240,
  [string]$RestartScript = (Join-Path $HOME '.claude\sphere-restart.ps1'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root 'dist'
$exe = Join-Path $dist 'sphere-vpn.exe'
$next = Join-Path $dist 'sphere-vpn.next.exe'
$stamp = Join-Path $dist 'sphere-vpn.next.json'
$manifest = Join-Path $root 'rust\Cargo.toml'

function Get-Commit {
  $dirty = git -C $root status --porcelain
  if ($dirty) { throw "The checkout has uncommitted changes; commit or finish them first:`n$($dirty -join "`n")" }
  $head = git -C $root rev-parse HEAD
  if ($LASTEXITCODE -or -not $head) { throw 'git could not read the checkout.' }
  return $head
}
function Get-Health {
  try { return Invoke-RestMethod 'http://127.0.0.1:8850/healthz' -TimeoutSec 5 } catch { return $null }
}
# Restarts the task and waits for a healthy panel. -Commit: it must be that build. -Not: it must not be.
function Restart-Panel([string]$Commit, [string]$Not) {
  powershell -NoProfile -ExecutionPolicy Bypass -File $RestartScript -Task SphereVPN -Port 8850 | Out-Host
  # Without this, an old process that would not end answers /healthz and passes for the new one.
  if ($LASTEXITCODE) { Write-Host "The restart failed (exit $LASTEXITCODE)."; return $false }
  $until = (Get-Date).AddSeconds($HealthTimeout)
  do {
    Start-Sleep 3
    $h = Get-Health
    $built = if ($h -and $h.build) { [string]$h.build.commit } else { '' }
    $good = $h -and $h.ok -and (-not $Commit -or $built -eq $Commit) -and (-not $Not -or $built -ne $Not)
  } while (-not $good -and (Get-Date) -lt $until)
  if ($h) { Write-Host ($h | ConvertTo-Json -Compress) } else { Write-Host 'no answer from /healthz' }
  return [bool]$good
}
# A running exe can be renamed, not overwritten.
function Switch-Exe([string]$new, [string]$keepAs) {
  Move-Item $exe $keepAs
  try { Move-Item $new $exe } catch { Move-Item $keepAs $exe; throw }
}

if (@($Stage, $Go, $Rollback).Where({ $_ }).Count -ne 1) { throw 'Say one of -Stage, -Go or -Rollback (see the top of this script).' }
if (-not $Stage -and $Change -notmatch '^[a-z0-9-]+$') { throw '-Change needs a short name: a-z, 0-9 and dashes.' }
$before = Join-Path $dist "sphere-vpn.before-$Change.exe"

if ($Stage) {
  $commit = Get-Commit
  Remove-Item $stamp -ErrorAction SilentlyContinue
  cargo test --manifest-path $manifest --target-dir (Join-Path $root 'rust\target\agent-check')
  if ($LASTEXITCODE) { throw 'Tests failed (a LEAK line names what left by the wrong exit). Nothing was staged.' }
  cargo build --release --manifest-path $manifest
  if ($LASTEXITCODE) { throw 'The build failed. Nothing was staged.' }
  Copy-Item (Join-Path $root 'rust\target\release\sphere-vpn.exe') $next -Force
  @{ commit = $commit; sha256 = (Get-FileHash $next).Hash } | ConvertTo-Json | Out-File $stamp -Encoding utf8
  Write-Host "Staged $commit. Nothing live has changed."
}
elseif ($Go) {
  if (-not (Test-Path $stamp)) { throw 'Nothing tested is staged: run deploy.ps1 -Stage first.' }
  $s = Get-Content $stamp -Raw | ConvertFrom-Json
  if ((Get-FileHash $next).Hash -ne $s.sha256) { throw 'dist\sphere-vpn.next.exe is not the exe the tests passed for: stage again.' }
  # The exe is the tested one. What the panel reads from the checkout as it runs must match it too,
  # and no newer committed code may be waiting. Somebody's open edit elsewhere is not in the exe.
  git -C $root diff --quiet $s.commit -- public bin.sha256
  if ($LASTEXITCODE) { throw 'public\ or bin.sha256 differ from the staged commit: stage again.' }
  git -C $root diff --quiet $s.commit HEAD -- rust
  if ($LASTEXITCODE) { throw 'The code has moved on since -Stage: stage again.' }
  if (Test-Path $before) { throw "$before exists already: choose another -Change." }
  Switch-Exe $next $before
  Remove-Item $stamp
  if (Restart-Panel -Commit $s.commit) { Write-Host "Live. Undo with: deploy.ps1 -Rollback -Change $Change"; exit 0 }
  Write-Host 'Not healthy in time: putting the old exe back.'
  Switch-Exe $before (Join-Path $dist "sphere-vpn.failed-$Change-$(Get-Date -Format yyyyMMdd-HHmmss).exe")
  if (Restart-Panel -Not $s.commit) { Write-Host 'Rolled back; the old panel is healthy.' } else { Write-Host 'Rolled back, but the old panel is not healthy either: look at server.log.' }
  exit 1
}
else {
  if (-not (Test-Path $before)) { throw "$before is missing." }
  Switch-Exe $before (Join-Path $dist "sphere-vpn.undone-$Change-$(Get-Date -Format yyyyMMdd-HHmmss).exe")
  if (Restart-Panel) { Write-Host 'Rolled back.'; exit 0 }
  Write-Host 'Rolled back, but /healthz is not ok yet: look at server.log.'
  exit 1
}
