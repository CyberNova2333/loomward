# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of LoomWard (织盾) and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# One-click PQ-verified Windows installer for composable LoomWard profiles.
param(
  [ValidateSet('local-core','desktop','remote','full')][string]$Profile='desktop',
  [ValidateSet('docker','native')][string]$Mode='docker',
  [string]$Workspace='',
  [string[]]$ExtraWorkspace=@(),
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.agentdock-bridge')),
  [string]$Bundle='',
  [string]$BundleUrl='',
  [string]$PubKey='',
  [switch]$AllowUnsignedLocal,
  [string]$Origin='',
  [string]$Image='loomward-dev:2026-10-28',
  [string]$Context='desktop-linux',
  [string]$Proxy='',
  [string]$NodeArchive='',
  [switch]$AllowOutbound=$true,
  [switch]$DryRun,
  [switch]$Help
)
$ErrorActionPreference='Stop'

if($Help){
@'
LoomWard one-click Windows installer (Agent Runtime Guardrails)

Usage:
  scripts\install.ps1 [options]

Options:
  -Profile <local-core|desktop|remote|full>  Deployment profile (default: desktop)
  -Mode <docker|native>                      Sandbox mode (default: docker)
  -Workspace <dir>                           Primary authorized workspace directory
  -ExtraWorkspace <dir[]>                    Additional workspace roots (native mode)
  -StateDir <dir>                            Protected state directory (default: %USERPROFILE%\.agentdock-bridge)
  -Bundle <dir-or-zip>                       Local release bundle directory or .zip archive
  -BundleUrl <https://...>                   HTTPS release bundle .zip URL (requires -PubKey)
  -PubKey <pem>                              PQ public key PEM (ML-DSA / SLH-DSA)
  -AllowUnsignedLocal                        Allow unsigned local checkout or local bundle explicitly
  -Origin <url>                              Origin URL (required https://... for remote profile)
  -Image <name>                              Docker sandbox image (docker mode)
  -Context <name>                            Local Docker context (docker mode)
  -Proxy <url>                               Outbound proxy URL for Node download setup
  -NodeArchive <path>                        Offline pinned Node archive path
  -AllowOutbound                             Docker outbound network toggle
  -DryRun                                    Verify and print JSON install plan without writing StateDir
  -Help                                      Show this help message
'@ | Write-Output
  exit 0
}

Remove-Item Env:NODE_OPTIONS,Env:NODE_PATH,Env:NODE_TLS_REJECT_UNAUTHORIZED,Env:NODE_EXTRA_CA_CERTS,Env:NODE_USE_ENV_PROXY,Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue

$Profile=$Profile.ToLowerInvariant()
$Mode=$Mode.ToLowerInvariant()

if(-not [string]::IsNullOrWhiteSpace($Bundle) -and -not [string]::IsNullOrWhiteSpace($BundleUrl)){
  throw 'Pass either -Bundle or -BundleUrl, not both.'
}

$nodeCmd=Get-Command node -ErrorAction Stop
$nodeExe=$nodeCmd.Source
& $nodeExe -e "const major=Number(process.versions.node.split('.')[0]); if (!Number.isFinite(major) || major < 24) process.exit(1);"
if($LASTEXITCODE -ne 0){
  throw 'Node.js 24+ (pinned v24.22.1) is required on PATH before running install.ps1.'
}

if($Profile -eq 'remote'){
  if(-not [string]::IsNullOrWhiteSpace($Origin) -and $Origin -cnotmatch '^https://[^\s]+$'){
    throw 'Remote profile requires an explicit https:// origin URL.'
  }
  if(-not $DryRun -and [string]::IsNullOrWhiteSpace($Origin)){
    throw 'Remote profile requires -Origin https://<your-worker-domain>.'
  }
  if([string]::IsNullOrWhiteSpace($Origin)){$Origin='https://bridge.example.test'}
}elseif([string]::IsNullOrWhiteSpace($Origin)){
  $Origin='http://127.0.0.1'
}

if(-not [string]::IsNullOrWhiteSpace($PubKey)){
  $pkItem=Get-Item -LiteralPath $PubKey -Force
  if($pkItem.PSIsContainer -or ($pkItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw "-PubKey must be an existing regular non-reparse file: $PubKey"
  }
}

if(-not [string]::IsNullOrWhiteSpace($BundleUrl)){
  if($BundleUrl -cnotmatch '^https://[^\s]+$'){
    throw '-BundleUrl must use https:// with no whitespace or control characters.'
  }
  if($AllowUnsignedLocal){
    throw '-AllowUnsignedLocal cannot be used with remote -BundleUrl downloads.'
  }
  if([string]::IsNullOrWhiteSpace($PubKey)){
    throw '-BundleUrl requires -PubKey <pem> for PQ signature verification.'
  }
}

$scriptDir=$PSScriptRoot
$checkoutRoot=Split-Path -Parent $scriptDir
$tempStage=$null

function Expand-SafeZipArchive([string]$zipPath,[string]$destDir){
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $resolvedDest=[IO.Path]::GetFullPath($destDir)
  $destPrefix=if($resolvedDest.EndsWith([IO.Path]::DirectorySeparatorChar)){$resolvedDest}else{$resolvedDest+[IO.Path]::DirectorySeparatorChar}
  $archive=[System.IO.Compression.ZipFile]::OpenRead($zipPath)
  try {
    foreach($entry in $archive.Entries){
      $rawName=$entry.FullName
      if([string]::IsNullOrEmpty($rawName)){continue}
      $norm=$rawName.Replace('\','/')
      if($norm.StartsWith('/') -or $norm -match '^[A-Za-z]:' -or $norm.Contains([char]0)){
        throw "Unsafe archive entry path: $rawName"
      }
      $segments=$norm.Split('/')
      if($segments -contains '..'){
        throw "Path traversal rejected in zip archive: $rawName"
      }
      $extAttr=[int]$entry.ExternalAttributes
      $unixMode=($extAttr -shr 16) -band 0xF000
      $winAttr=$extAttr -band 0x0400
      if($unixMode -eq 0xA000 -or $winAttr -ne 0){
        throw "Refusing symbolic link or reparse point inside zip archive: $rawName"
      }
      $relWin=$norm.TrimEnd('/').Replace('/',[IO.Path]::DirectorySeparatorChar)
      if([string]::IsNullOrEmpty($relWin)){continue}
      $targetPath=[IO.Path]::GetFullPath((Join-Path $resolvedDest $relWin))
      if(-not $targetPath.StartsWith($destPrefix,[StringComparison]::OrdinalIgnoreCase)){
        throw "Archive entry escaped destination directory: $rawName"
      }
      if($norm.EndsWith('/')){
        New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
      }else{
        $parent=Split-Path -Parent $targetPath
        if(-not [IO.Directory]::Exists($parent)){
          New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $inStream=$entry.Open()
        $outStream=[IO.File]::Open($targetPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose(); $inStream.Dispose() }
      }
    }
  } finally {
    $archive.Dispose()
  }
}

try {
  $stageBundle=''
  $sourceKind=''

  if(-not [string]::IsNullOrWhiteSpace($BundleUrl)){
    $sourceKind='url'
    if($DryRun){
      [pscustomobject]@{
        dryRun=$true;profile=$Profile;mode=$Mode;stateDir=$StateDir;workspace=if($Workspace){$Workspace}else{$null}
        origin=$Origin;sourceKind='url';bundleUrl=$BundleUrl;pubkey=$PubKey;signatureVerified=$false;signatureRequired=$true;downloaded=$false
      } | ConvertTo-Json -Depth 4
      exit 0
    }
    $tempStage=Join-Path ([IO.Path]::GetTempPath()) ('loomward-install-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempStage -Force | Out-Null
    $dlFile=Join-Path $tempStage 'bundle.zip'
    $extractDir=Join-Path $tempStage 'extracted'
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    $dlScript="import fs from 'node:fs'; import https from 'node:https'; const [url,dest]=process.argv.slice(1); const max=256*1024*1024; const req=https.get(url,{minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ecdhCurve:'X25519MLKEM768',rejectUnauthorized:true,timeout:300000},res=>{if(res.statusCode!==200){res.resume();console.error('HTTP '+res.statusCode);process.exit(1);} const fd=fs.openSync(dest,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600); let b=0; res.on('data',c=>{b+=c.length; if(b>max){res.destroy(); try{fs.closeSync(fd)}catch{}; fs.rmSync(dest,{force:true}); process.exit(1);} fs.writeSync(fd,c);}); res.on('end',()=>{try{fs.fsyncSync(fd);fs.closeSync(fd)}catch{}; if(!res.complete){fs.rmSync(dest,{force:true});process.exit(1);}}); res.on('error',e=>{try{fs.closeSync(fd)}catch{}; fs.rmSync(dest,{force:true}); console.error(e.message); process.exit(1);});}); req.on('error',e=>{fs.rmSync(dest,{force:true});console.error(e.message);process.exit(1);});"
    & $nodeExe --input-type=module -e $dlScript $BundleUrl $dlFile
    if($LASTEXITCODE -ne 0){throw 'Failed to download bundle over TLS 1.3 (X25519MLKEM768).'}
    Expand-SafeZipArchive $dlFile $extractDir
    $stageBundle=$extractDir
  }elseif(-not [string]::IsNullOrWhiteSpace($Bundle)){
    $bItem=Get-Item -LiteralPath $Bundle -Force
    if($bItem.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "-Bundle path must not be a link: $Bundle"}
    if($bItem.PSIsContainer){
      $sourceKind='directory'
      $stageBundle=$bItem.FullName
    }else{
      $sourceKind='archive'
      $tempStage=Join-Path ([IO.Path]::GetTempPath()) ('loomward-install-'+[Guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $tempStage -Force | Out-Null
      $extractDir=Join-Path $tempStage 'extracted'
      New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
      Expand-SafeZipArchive $bItem.FullName $extractDir
      $stageBundle=$extractDir
    }
  }else{
    $sourceKind='checkout'
    if(-not (Test-Path -LiteralPath (Join-Path $checkoutRoot 'components.manifest.json')) -or -not (Test-Path -LiteralPath (Join-Path $checkoutRoot 'scripts\build-release-bundle.mjs'))){
      throw 'No local LoomWard checkout detected. Supply -Bundle <path> -PubKey <pem> or -BundleUrl <https://...> -PubKey <pem>.'
    }
    if(-not $AllowUnsignedLocal){
      throw 'Installing directly from an unsigned checkout requires -AllowUnsignedLocal (or pass a PQ-signed -Bundle with -PubKey).'
    }
    $tempStage=Join-Path ([IO.Path]::GetTempPath()) ('loomward-stage-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempStage -Force | Out-Null
    $stageBundle=Join-Path $tempStage 'bundle'
    $bundler=Join-Path $checkoutRoot 'scripts\build-release-bundle.mjs'
    $bArgs=@($bundler,'build','--source',$checkoutRoot,'--profile',$Profile,'--out',$stageBundle)
    if(Test-Path -LiteralPath (Join-Path $checkoutRoot 'node_modules')){$bArgs+='--include-deps'}
    & $nodeExe @bArgs | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Failed to assemble profile release bundle from checkout.'}
  }

  $verifier=Join-Path $scriptDir 'build-release-bundle.mjs'
  if($sourceKind -ne 'checkout' -and -not (Test-Path -LiteralPath $verifier)){
    $verifier=Join-Path $stageBundle 'scripts\build-release-bundle.mjs'
  }
  if(-not (Test-Path -LiteralPath $verifier)){throw 'Release bundle verifier scripts\build-release-bundle.mjs is missing.'}

  $vArgs=@($verifier,'verify','--bundle',$stageBundle,'--profile',$Profile)
  if(-not [string]::IsNullOrWhiteSpace($PubKey)){
    $vArgs+=@('--pubkey',$PubKey)
  }elseif($AllowUnsignedLocal -and $sourceKind -ne 'url'){
    $vArgs+='--allow-unsigned'
  }
  $verifyOut=(& $nodeExe @vArgs | Out-String)
  if($LASTEXITCODE -ne 0){throw 'Release bundle verification failed.'}
  $verifyObj=$verifyOut | ConvertFrom-Json

  if($DryRun){
    [pscustomobject]@{
      dryRun=$true;profile=$Profile;mode=$Mode;stateDir=$StateDir;workspace=if($Workspace){$Workspace}else{$null}
      origin=$Origin;sourceKind=$sourceKind;signatureVerified=[bool]$verifyObj.verifiedSignature
      allowUnsignedLocal=[bool]$AllowUnsignedLocal;algorithm=$verifyObj.algorithm;bundleFileCount=$verifyObj.fileCount
      includesNodeModules=[bool]$verifyObj.includesNodeModules;rpmManifestHash=$verifyObj.rpmManifestHash;components=$verifyObj.components
    } | ConvertTo-Json -Depth 5
    exit 0
  }

  if([string]::IsNullOrWhiteSpace($Workspace)){throw '-Workspace <dir> is required for installation.'}
  $wsItem=Get-Item -LiteralPath $Workspace -Force
  if(-not $wsItem.PSIsContainer -or ($wsItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw "-Workspace must be an existing non-reparse directory: $Workspace"
  }
  foreach($ex in $ExtraWorkspace){
    $exItem=Get-Item -LiteralPath $ex -Force
    if(-not $exItem.PSIsContainer -or ($exItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
      throw "-ExtraWorkspace must be an existing non-reparse directory: $ex"
    }
  }

  $setupScript=Join-Path $stageBundle 'scripts\Setup.ps1'
  $hardenedScript=Join-Path $stageBundle 'scripts\Install-Hardened.ps1'
  if(-not (Test-Path -LiteralPath $setupScript) -or -not (Test-Path -LiteralPath $hardenedScript)){
    throw 'Staged bundle is missing Windows installation scripts.'
  }
  if(-not (Test-Path -LiteralPath (Join-Path $StateDir 'secrets.dpapi'))){
    $allRoots=@($Workspace)+$ExtraWorkspace
    & $setupScript -StateDir $StateDir -Roots $allRoots -Origin $Origin | Out-Null
  }

  $instParams=@{
    StateDir=$StateDir;Workspace=$Workspace;Mode=$Mode;Profile=$Profile
  }
  if($ExtraWorkspace.Count -gt 0){$instParams['ExtraWorkspace']=$ExtraWorkspace}
  if($Mode -eq 'docker'){
    $instParams['Image']=$Image
    $instParams['Context']=$Context
    $instParams['AllowOutbound']=[bool]$AllowOutbound
  }
  if(-not [string]::IsNullOrWhiteSpace($Proxy)){$instParams['Proxy']=$Proxy}
  if(-not [string]::IsNullOrWhiteSpace($NodeArchive)){$instParams['NodeArchive']=$NodeArchive}
  if($verifyObj.includesNodeModules){$instParams['UseBundledDependencies']=$true}

  & $hardenedScript @instParams
  Write-Output ("LoomWard profile `"" + $Profile + "`" installed under " + $StateDir)
  Write-Output ("Launchers: " + (Join-Path $StateDir 'Start.cmd') + ', ' + (Join-Path $StateDir 'Stop.cmd') + ', ' + (Join-Path $StateDir 'Status.cmd') + ', ' + (Join-Path $StateDir 'Approve.cmd'))
  if($verifyObj.components -contains 'console'){
    Write-Output ('WebUI launcher: ' + (Join-Path $StateDir 'WebUI.cmd'))
  }
} finally {
  if($tempStage -and (Test-Path -LiteralPath $tempStage)){
    Remove-Item -LiteralPath $tempStage -Recurse -Force -ErrorAction SilentlyContinue
  }
}
