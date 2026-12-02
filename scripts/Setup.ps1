# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param(
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.agentdock-bridge')),
  [string[]]$Roots=@('D:\Projects'),
  [string]$Origin='https://bridge.example.test'
)
$ErrorActionPreference='Stop'
. ([IO.Path]::Combine($PSScriptRoot, 'State-Safety.ps1'))
$configFile=Join-Path $StateDir 'config.json'
if(Test-Path -LiteralPath $configFile){throw 'Existing local configuration found; inspect it before changing it.'}
$allowed=@()
foreach($candidate in $Roots){
  $resolved=(Resolve-Path -LiteralPath $candidate -ErrorAction Stop).Path
  if(-not(Test-Path -LiteralPath $resolved -PathType Container)){throw 'Each allowed root must be a directory.'}
  $allowed+=$resolved
}
& (Join-Path $PSScriptRoot 'Secrets.ps1') -Action Create -StateDir $StateDir
$statePath=Assert-PrivateState $StateDir
$finalConfigFile=Join-Path $statePath 'config.json'
$config=@{origin=$Origin;roots=$allowed;defaultCwd=$allowed[0];allowExec=$false;requireLocalApproval=$true;sourceRoot=(Split-Path -Parent $PSScriptRoot);sandbox=@{enabled=$false}}
$tmpConfig=Join-Path $statePath ('.config-'+[Guid]::NewGuid().ToString('N')+'.tmp')
try {
  [IO.File]::WriteAllText($tmpConfig,($config|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $tmpConfig -Destination $finalConfigFile -Force
} finally { if(Test-Path -LiteralPath $tmpConfig){Remove-Item -LiteralPath $tmpConfig -Force -ErrorAction SilentlyContinue} }
'Credentials initialized. Run Install-Hardened.ps1 for Docker, or pass -Mode native to use the local host.'
