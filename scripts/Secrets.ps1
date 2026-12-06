# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param(
  [ValidateSet('Create','Export','ShowPassword','Upload','PluginSet','PluginGet','PluginDelete')][string]$Action,
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'),'.agentdock-bridge')),
  [string]$UnitId=''
)
$ErrorActionPreference='Stop'
# Bind core cmdlets before invoking any automatically discovered module. This is
# also required for direct use: imports in a parent PowerShell do not cross into
# the connector's fresh credential-export process.
. ([IO.Path]::Combine($PSScriptRoot,'State-Safety.ps1'))
Add-Type -AssemblyName System.Security
$entropy=[Text.Encoding]::UTF8.GetBytes('cbnv.agentdock-bridge.secrets.v1')
$pluginEntropy=[Text.Encoding]::UTF8.GetBytes('cbnv.loomward.plugin-secrets.v1')
function WriteDpapiAtomic([string]$targetPath,[byte[]]$cipher){
  $tmp=Join-Path ([IO.Path]::GetDirectoryName($targetPath)) ('.secret-'+[Guid]::NewGuid().ToString('N')+'.tmp')
  try {
    [IO.File]::WriteAllText($tmp,[Convert]::ToBase64String($cipher),[Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $targetPath -Force
  } finally { if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue} }
}
if($Action -in @('PluginSet','PluginGet','PluginDelete')) {
  if([string]::IsNullOrWhiteSpace($UnitId) -or $UnitId -cnotmatch '^[a-z0-9][a-z0-9._-]{0,63}\z'){throw 'Invalid plugin secret namespace.'}
  $statePath=Assert-PrivateState $StateDir
  $pluginDir=Join-Path $statePath 'plugin-secrets'
  $targetFile=Join-Path $pluginDir ($UnitId+'.secrets.dpapi')
  if($Action -eq 'PluginSet') {
    $rawPayload=[Console]::In.ReadToEnd()
    if([string]::IsNullOrEmpty($rawPayload)){throw 'Plugin secret payload cannot be empty.'}
    $plain=[Text.Encoding]::UTF8.GetBytes($rawPayload)
    $rawPayload=$null
    if($plain.Length -gt 262144){
      [Array]::Clear($plain,0,$plain.Length)
      throw 'Plugin secret payload exceeds maximum allowed size.'
    }
    if(-not(Test-Path -LiteralPath $pluginDir)){
      New-Item -ItemType Directory -Path $pluginDir -Force | Out-Null
    }
    $null=Assert-PrivateState $pluginDir
    if(Test-Path -LiteralPath $targetFile){$null=Assert-PlainLocalPath $targetFile}
    try {
      $cipher=[Security.Cryptography.ProtectedData]::Protect($plain,$pluginEntropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
      WriteDpapiAtomic $targetFile $cipher
    } finally {
      [Array]::Clear($plain,0,$plain.Length)
    }
    exit 0
  }
  if($Action -eq 'PluginGet') {
    if(-not(Test-Path -LiteralPath $pluginDir)){exit 0}
    $null=Assert-PrivateState $pluginDir
    if(-not(Test-Path -LiteralPath $targetFile)){exit 0}
    $null=Assert-PlainLocalPath $targetFile
    $cipher=[Convert]::FromBase64String(([IO.File]::ReadAllText($targetFile)).Trim())
    $plain=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$pluginEntropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    try {
      $text=[Text.Encoding]::UTF8.GetString($plain)
      [Console]::Out.Write($text)
      $text=$null
    } finally {
      [Array]::Clear($plain,0,$plain.Length)
    }
    exit 0
  }
  if($Action -eq 'PluginDelete') {
    if(-not(Test-Path -LiteralPath $pluginDir)){exit 0}
    $null=Assert-PrivateState $pluginDir
    if(Test-Path -LiteralPath $targetFile){
      $null=Assert-PlainLocalPath $targetFile
      Remove-Item -LiteralPath $targetFile -Force
    }
    exit 0
  }
}
if($Action -eq 'Create') {
  if([string]::IsNullOrWhiteSpace($StateDir) -or $StateDir -notmatch '^[A-Za-z]:[\\/]' -or $StateDir.StartsWith('\\')){throw 'A local absolute path is required.'}
  $normalizedState=[IO.Path]::GetFullPath($StateDir)
  if($normalizedState.Length -gt 3){$normalizedState=$normalizedState.TrimEnd('\')}
  if($normalizedState.StartsWith('\\') -or $normalizedState -notmatch '^[A-Za-z]:\\'){throw 'A local absolute path is required.'}
  $parentState=Assert-PlainLocalPath ([IO.Path]::GetDirectoryName($normalizedState))
  Assert-WriteProtectedPath $parentState
  if(Test-Path -LiteralPath $normalizedState){
    $null=Assert-PlainLocalPath $normalizedState
    Assert-WriteProtectedPath $normalizedState
  }
  $rawFile=Join-Path $normalizedState 'secrets.dpapi'
  if(Test-Path -LiteralPath $rawFile){throw 'Secrets already exist; preserve them.'}
  if((Test-Path -LiteralPath $normalizedState) -and @(Get-ChildItem -LiteralPath $normalizedState -Force).Count -gt 0){throw 'Credential directory is not empty; inspect it before setup.'}
  New-Item -ItemType Directory -Path $normalizedState -Force | Out-Null
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  & ([IO.Path]::Combine([Environment]::SystemDirectory,'icacls.exe')) $normalizedState /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
  if($LASTEXITCODE -ne 0){throw 'Cannot protect the credential directory.'}
  $unexpected=@((Get-Acl -LiteralPath $normalizedState).Access | Where-Object {$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @($sid,'S-1-5-18')})
  if($unexpected.Count){throw 'Credential directory has other explicit access rules; no secrets were saved.'}
  $statePath=Assert-PrivateState $normalizedState
  $file=Join-Path $statePath 'secrets.dpapi'
  function RandomBytes([int]$count) {
    $b=New-Object byte[] $count
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($b)}finally{$rng.Dispose()}
    return ,$b
  }
  function Url64([byte[]]$b){return [Convert]::ToBase64String($b).TrimEnd('=').Replace('+','-').Replace('/','_')}
  $password=Url64 (RandomBytes 24)
  $salt=RandomBytes 16
  $derive=[Security.Cryptography.Rfc2898DeriveBytes]::new($password,$salt,100000,[Security.Cryptography.HashAlgorithmName]::SHA256)
  try{$hash='pbkdf2-sha256$100000$'+(Url64 $salt)+'$'+(Url64 $derive.GetBytes(32))}finally{$derive.Dispose()}
  $data=@{bridgeToken=(Url64 (RandomBytes 32));ownerPassword=$password;ownerPasswordHash=$hash}
  $plain=[Text.Encoding]::UTF8.GetBytes(($data|ConvertTo-Json -Compress))
  try {
    $cipher=[Security.Cryptography.ProtectedData]::Protect($plain,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    WriteDpapiAtomic $file $cipher
  } finally {[Array]::Clear($plain,0,$plain.Length);$data=$null;$password=$null}
  'Credentials created and encrypted for the current Windows user.'
  exit 0
}
$statePath=Assert-PrivateState $StateDir
$file=Join-Path $statePath 'secrets.dpapi'
$cipher=[Convert]::FromBase64String(([IO.File]::ReadAllText($file)).Trim())
$plain=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try {
  $data=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json
  if($Action -eq 'Export') {
    # Only consumed through an in-memory pipe by the connector/acceptance script.
    [Console]::Write(($data|ConvertTo-Json -Compress))
  } elseif($Action -eq 'ShowPassword') {
    Add-Type -AssemblyName System.Windows.Forms
    $configFile=Join-Path $statePath 'config.json'
    $site=if(Test-Path -LiteralPath $configFile){(Get-Content -LiteralPath $configFile -Raw|ConvertFrom-Json).origin}else{'your bridge origin'}
    [Windows.Forms.MessageBox]::Show($data.ownerPassword,"$site - login password (do not share)") | Out-Null
  } elseif($Action -eq 'Upload') {
    Assert-ConnectorStopped $statePath
    $root=Split-Path -Parent $PSScriptRoot
    $wrangler=Assert-PlainLocalPath (Join-Path $root 'node_modules\.bin\wrangler.cmd')
    Assert-WriteProtectedPath $wrangler
    $wranglerConfig=Assert-PlainLocalPath (Join-Path $root 'wrangler.jsonc')
    Clear-NodeOverrides
    $json=@{BRIDGE_TOKEN=$data.bridgeToken;OWNER_PASSWORD_HASH=$data.ownerPasswordHash}|ConvertTo-Json -Compress
    $json | & $wrangler secret bulk --config $wranglerConfig
    if($LASTEXITCODE -ne 0){throw 'Cloud secret upload failed.'}
  }
} finally {[Array]::Clear($plain,0,$plain.Length);$data=$null;$json=$null}
