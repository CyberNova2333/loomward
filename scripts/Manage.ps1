# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param(
  [ValidateSet('Start','Stop','Status','Run','Password','WebUI','WebUIAuth')][string]$Action='Status',
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.agentdock-bridge')),
  [Parameter(ValueFromRemainingArguments=$true)][string[]]$ExtraArgs=@()
)
$ErrorActionPreference='Stop'
. ([IO.Path]::Combine($PSScriptRoot, 'State-Safety.ps1'))
$statePath=Assert-PrivateState $StateDir
$root=Split-Path -Parent $PSScriptRoot
$connector=Join-Path $root 'local\connector.mjs'
$self=$PSCommandPath
$processFile=Join-Path $statePath 'supervisor.json'
$childFile=Join-Path $statePath 'connector-process.json'
$stopFile=Join-Path $statePath 'stop.request'
function Resolve-RuntimePaths {
  $supSource=$self
  $connSource=$connector
  $cfgFile=Join-Path $statePath 'config.json'
  if(Test-Path -LiteralPath $cfgFile){
    try {
      $cfg=Get-Content -LiteralPath $cfgFile -Raw|ConvertFrom-Json
      if($cfg.sourceRoot -and ($cfg.sourceRoot -match '^[A-Za-z]:[\\/]')){
        $resolvedRoot=Assert-PlainLocalPath $cfg.sourceRoot
        if($resolvedRoot -ine $root){
          $supSource=Join-Path $resolvedRoot 'scripts\Manage.ps1'
        }
        $connSource=Join-Path $resolvedRoot 'local\connector.mjs'
      }
    } catch {}
  }
  return @{SupervisorSource=$supSource;ConnectorSource=$connSource}
}
function SaveProcess($file,$process,$marker){
  # The protected record is written atomically via temp file + move.
  $tmp=Join-Path $statePath ('.proc-'+[Guid]::NewGuid().ToString('N')+'.tmp')
  try {
    [IO.File]::WriteAllText($tmp,(@{pid=$process.Id;startTime=$process.StartTime.ToUniversalTime().Ticks.ToString();executable=$process.Path;source=$marker}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $file -Force
  } finally { if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue} }
}
function OwnedProcess($file,$marker){
  if(-not(Test-Path -LiteralPath $file)){return $null}
  try {
    $record=Get-Content -LiteralPath $file -Raw|ConvertFrom-Json
    $process=Get-Process -Id $record.pid -ErrorAction Stop
    # PID plus the exact creation time prevents a stale file from matching a
    # recycled PID. Check our recorded source and actual executable as well.
    # Avoid WMI queries here: they can stall for tens of seconds on this host.
    if($record.source -ieq $marker -and $process.Path -ieq $record.executable -and $process.StartTime.ToUniversalTime().Ticks.ToString() -ceq $record.startTime){return $process}
  } catch {}
  return $null
}
function ProbePublicHealth($Config) {
  try {
    $node=Assert-PinnedNode $Config $statePath
    $runtime=Assert-PrivateState $Config.sourceRoot
    if($runtime -ieq $statePath -or -not (Test-PathContains $statePath $runtime)){throw 'Unexpected runtime directory.'}
    $entry=Assert-PlainLocalPath (Join-Path $runtime 'local\public-health.mjs')
    Assert-WriteProtectedPath $entry
    Clear-NodeOverrides
    $uri=[Uri]$Config.origin
    $proxy=[Net.WebRequest]::DefaultWebProxy
    $route=@()
    if($proxy -and -not $proxy.IsBypassed($uri)){$route=@($proxy.GetProxy($uri).AbsoluteUri)}
    $result=& $node $entry $uri.AbsoluteUri @route
    if($LASTEXITCODE -ne 0){throw 'Health probe did not complete.'}
    return ($result | ConvertFrom-Json)
  } catch {
    return [pscustomobject]@{error='Public health requires the protected Node runtime and a gateway supporting TLS 1.3 / X25519MLKEM768.'}
  }
}
function Assert-LoopbackHostArg([string]$Value) {
  if($Value -notin @('127.0.0.1','localhost','::1')){throw 'WebUI host must be a loopback address.'}
  return $Value
}
function Assert-ValidPortArg([string]$Value) {
  if($Value -notmatch '^\d{1,5}$'){throw 'WebUI port must be an integer between 1024 and 65535.'}
  $p=[int]$Value
  if($p -lt 1024 -or $p -gt 65535){throw 'WebUI port must be an integer between 1024 and 65535.'}
  return [string]$p
}
if($Action -eq 'Password') {
  Assert-InstalledReleaseIntegrity $root $statePath
  & (Join-Path $PSScriptRoot 'Secrets.ps1') -Action ShowPassword -StateDir $statePath
  exit
}
if($Action -eq 'WebUI') {
  $cfgFile=Assert-PrivateAccess (Join-Path $statePath 'config.json')
  $config=Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
  if(-not (Get-ProtectedExecutionMode $config)){throw 'Install the hardened runtime and local approval policy first.'}
  if($config.sourceRoot -ine $root){throw 'Start using the protected WebUI.cmd in the private LoomWard state directory.'}
  $node=Assert-PinnedNode $config $statePath
  Assert-InstalledReleaseIntegrity $root $statePath
  Clear-NodeOverrides
  $cliArgs=@('webui','--state-dir',$statePath)
  for($i=0; $i -lt $ExtraArgs.Count; $i++) {
    $arg=[string]$ExtraArgs[$i]
    if($arg -ceq '--host') {
      if($i+1 -ge $ExtraArgs.Count){throw 'Missing value for --host.'}
      $cliArgs+=@('--host',(Assert-LoopbackHostArg ([string]$ExtraArgs[++$i])))
    } elseif($arg -like '--host=*') {
      $cliArgs+=@('--host',(Assert-LoopbackHostArg $arg.Substring(7)))
    } elseif($arg -ceq '--port') {
      if($i+1 -ge $ExtraArgs.Count){throw 'Missing value for --port.'}
      $cliArgs+=@('--port',(Assert-ValidPortArg ([string]$ExtraArgs[++$i])))
    } elseif($arg -like '--port=*') {
      $cliArgs+=@('--port',(Assert-ValidPortArg $arg.Substring(7)))
    } else {
      throw ('Unsupported WebUI option: '+$arg)
    }
  }
  $cli=Assert-PlainLocalPath (Join-Path $root 'scripts\host-cli.mjs')
  Assert-WriteProtectedPath $cli
  Push-Location $root
  try {
    & $node $cli @cliArgs
    exit $LASTEXITCODE
  } finally { Pop-Location }
}
if($Action -eq 'WebUIAuth') {
  $cfgFile=Assert-PrivateAccess (Join-Path $statePath 'config.json')
  $config=Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
  if(-not (Get-ProtectedExecutionMode $config)){throw 'Install the hardened runtime and local approval policy first.'}
  if($config.sourceRoot -ine $root){throw 'Run using the protected WebUIAuth.cmd in the private LoomWard state directory.'}
  $node=Assert-PinnedNode $config $statePath
  Assert-InstalledReleaseIntegrity $root $statePath
  Clear-NodeOverrides
  $allowedSubs=@('status','init','set-password','delete-passkey','reset')
  $sub=$null
  $credId=$null
  $portVal=$null
  for($i=0; $i -lt $ExtraArgs.Count; $i++) {
    $arg=[string]$ExtraArgs[$i]
    if($arg -ceq '--port') {
      if($i+1 -ge $ExtraArgs.Count){throw 'Missing value for --port.'}
      $portVal=Assert-ValidPortArg ([string]$ExtraArgs[++$i])
    } elseif($arg -like '--port=*') {
      $portVal=Assert-ValidPortArg $arg.Substring(7)
    } elseif($arg -ceq '--id') {
      if($i+1 -ge $ExtraArgs.Count){throw 'Missing value for --id.'}
      $val=[string]$ExtraArgs[++$i]
      if($val -cnotmatch '^[A-Za-z0-9_-]{1,256}\z'){throw 'Invalid credential ID.'}
      $credId=$val
    } elseif($arg -like '--id=*') {
      $val=$arg.Substring(5)
      if($val -cnotmatch '^[A-Za-z0-9_-]{1,256}\z'){throw 'Invalid credential ID.'}
      $credId=$val
    } elseif(-not $arg.StartsWith('-')) {
      if($null -eq $sub -and $arg -in $allowedSubs) {
        $sub=$arg
      } elseif($sub -eq 'delete-passkey' -and $null -eq $credId -and $arg -cmatch '^[A-Za-z0-9_-]{1,256}\z') {
        $credId=$arg
      } else {
        throw ('Unsupported WebUIAuth argument: '+$arg)
      }
    } else {
      throw ('Unsupported WebUIAuth option: '+$arg)
    }
  }
  if($null -eq $sub){$sub='status'}
  $cliArgs=@('webui-auth',$sub,'--state-dir',$statePath)
  if($null -ne $portVal){$cliArgs+=@('--port',$portVal)}
  if($null -ne $credId){$cliArgs+=@('--id',$credId)}
  $cli=Assert-PlainLocalPath (Join-Path $root 'scripts\host-cli.mjs')
  Assert-WriteProtectedPath $cli
  Push-Location $root
  try {
    & $node $cli @cliArgs
    exit $LASTEXITCODE
  } finally { Pop-Location }
}
if($Action -eq 'Status') {
  $runtimePaths=Resolve-RuntimePaths
  $supervisor=OwnedProcess $processFile $runtimePaths.SupervisorSource
  $child=OwnedProcess $childFile $runtimePaths.ConnectorSource
  $status=Join-Path $statePath 'connector-status.json'
  $connectorStatus=$null
  if(Test-Path -LiteralPath $status){
    try { $connectorStatus=Get-Content -LiteralPath $status -Raw|ConvertFrom-Json }
    catch { $connectorStatus=[pscustomobject]@{corrupt=$true} }
  }
  $configFile=Join-Path $statePath 'config.json'
  $publicHealth=$null
  if(Test-Path -LiteralPath $configFile){
    try {
      $config=Get-Content -LiteralPath $configFile -Raw|ConvertFrom-Json
      $publicHealth=ProbePublicHealth $config
    } catch { $publicHealth=[pscustomobject]@{error='Invalid configuration.'} }
  }
  [pscustomobject]@{
    supervisorAlive=[bool]$supervisor
    connectorAlive=[bool]$child
    stateDirectory=$statePath
    connectorStatus=$connectorStatus
    publicHealth=$publicHealth
  }|ConvertTo-Json -Depth 8
  exit
}
if($Action -eq 'Stop') {
  $runtimePaths=Resolve-RuntimePaths
  [IO.File]::WriteAllText($stopFile,'stop')
  $process=OwnedProcess $processFile $runtimePaths.SupervisorSource
  if($process){$null=$process.WaitForExit(20000)}
  if(OwnedProcess $processFile $runtimePaths.SupervisorSource){throw 'Supervisor is still running. Inspect its status.'}
  $child=OwnedProcess $childFile $runtimePaths.ConnectorSource
  if($child){$null=$child.WaitForExit(20000)}
  $child=OwnedProcess $childFile $runtimePaths.ConnectorSource
  if($child){throw 'Connector is still stopping. Inspect its status before forcing termination.'}
  if(Test-Path -LiteralPath $stopFile){Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue}
  'Stopped this connector and its supervisor.'
  exit
}
if($Action -eq 'Start') {
  $config=Get-Content -LiteralPath (Join-Path $statePath 'config.json') -Raw | ConvertFrom-Json
  if(-not (Get-ProtectedExecutionMode $config)){throw 'Install the hardened runtime and local approval policy first.'}
  if($config.sourceRoot -ine $root){throw 'Start using the protected Start.cmd in the private LoomWard state directory.'}
  $null=Assert-PinnedNode $config $statePath
  Assert-InstalledReleaseIntegrity $root $statePath
  Clear-NodeOverrides
  if(OwnedProcess $processFile $self){'Already running.';exit}
  if(Test-Path -LiteralPath $stopFile){Remove-Item -LiteralPath $stopFile}
  $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $arguments='-NoProfile -ExecutionPolicy RemoteSigned -File "'+$self+'" -Action Run -StateDir "'+$statePath+'"'
  Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Hidden | Out-Null
  'Start requested. Use Status.cmd to verify the public connection.'
  exit
}
$digest=[Security.Cryptography.SHA256]::Create()
try{$identifier=([BitConverter]::ToString($digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($statePath.ToLowerInvariant())))).Replace('-','')}finally{$digest.Dispose()}
$mutex=[Threading.Mutex]::new($false,'Local\CbnvComputerBridge-'+$identifier)
$owns=$false
try{$owns=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$owns=$true}
if(-not $owns){$mutex.Dispose();exit}
try {
  SaveProcess $processFile (Get-Process -Id $PID) $self
  $config=Get-Content -LiteralPath (Join-Path $statePath 'config.json') -Raw | ConvertFrom-Json
  if(-not (Get-ProtectedExecutionMode $config) -or $config.sourceRoot -ine $root){throw 'Untrusted or incomplete runtime configuration.'}
  $node=$config.nodePath
  if(-not [IO.Path]::IsPathRooted($node) -or -not(Test-Path -LiteralPath $node -PathType Leaf)){throw 'Pinned Node executable is missing.'}
  $null=Assert-PinnedNode $config $statePath
  Assert-InstalledReleaseIntegrity $root $statePath
  Clear-NodeOverrides
  $quickFailures=0
  $lastSpawnAt=[DateTime]::MinValue
  $spawnExitAccounted=$true
  $nextRestartAt=[DateTime]::MinValue
  while(-not(Test-Path -LiteralPath $stopFile)) {
    $child=OwnedProcess $childFile $connector
    if(-not $child) {
      if(-not $spawnExitAccounted -and $lastSpawnAt -ne [DateTime]::MinValue) {
        $elapsed=([DateTime]::UtcNow - $lastSpawnAt).TotalSeconds
        if($elapsed -lt 10){
          $quickFailures=[Math]::Min($quickFailures+1, 5)
          $backoff=[Math]::Min(30, [int][Math]::Pow(2, $quickFailures))
          $nextRestartAt=[DateTime]::UtcNow.AddSeconds($backoff)
        } else {
          $quickFailures=0
          $nextRestartAt=[DateTime]::MinValue
        }
        $spawnExitAccounted=$true
      }
      if([DateTime]::UtcNow -lt $nextRestartAt) {
        Start-Sleep -Seconds 1
        continue
      }
      $null=Assert-PinnedNode $config $statePath
      Assert-InstalledReleaseIntegrity $root $statePath
      $arguments='"'+$connector+'" "'+$statePath+'"'
      $lastSpawnAt=[DateTime]::UtcNow
      $spawnExitAccounted=$false
      $child=Start-Process -FilePath $node -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Hidden -PassThru
      SaveProcess $childFile $child $connector
    }
    Start-Sleep -Seconds 2
  }
  $child=OwnedProcess $childFile $connector
  if($child){
    if(-not $child.WaitForExit(12000)){
      try{ $child.Kill(); $null=$child.WaitForExit(3000) }catch{}
    }
  }
} finally {
  if(-not (OwnedProcess $childFile $connector) -and (Test-Path -LiteralPath $childFile)){Remove-Item -LiteralPath $childFile -Force -ErrorAction SilentlyContinue}
  if(Test-Path -LiteralPath $stopFile){Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue}
  if(Test-Path -LiteralPath $processFile){Remove-Item -LiteralPath $processFile -Force -ErrorAction SilentlyContinue}
  $mutex.ReleaseMutex()
  $mutex.Dispose()
}
