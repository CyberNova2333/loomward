# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param(
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.agentdock-bridge')),
  [string]$Workspace='D:\Projects',
  [string]$Image='loomward-dev:2026-10-28',
  [string]$Context='desktop-linux',
  [switch]$AllowOutbound=$true,
  [string]$Proxy,
  [string]$NodeArchive,
  [string]$BootstrapCurl,
  [ValidateSet('docker','native')][string]$Mode,
  [string[]]$ExtraWorkspace=@(),
  [string[]]$ServiceName,
  [switch]$ClearServices,
  [string]$Profile,
  [string]$Origin,
  [switch]$UseBundledDependencies
)
$ErrorActionPreference='Stop'
. ([IO.Path]::Combine($PSScriptRoot, 'State-Safety.ps1'))
$source=Split-Path -Parent $PSScriptRoot
if($PSBoundParameters.ContainsKey('Profile') -and -not [string]::IsNullOrWhiteSpace($Profile)){
  $Profile=$Profile.Trim().ToLowerInvariant()
  if($Profile -notin @('local-core','desktop','remote','full')){throw "Unknown component profile: $Profile"}
}else{$Profile=$null}
$bundleManifestPath=Join-Path $source 'bundle.manifest.json'
$bundleMeta=$null
if(Test-Path -LiteralPath $bundleManifestPath){
  $bmItem=Get-Item -LiteralPath $bundleManifestPath -Force
  if($bmItem.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Bundle manifest must not be a link.'}
  $bundleMeta=[IO.File]::ReadAllText($bmItem.FullName)|ConvertFrom-Json
  if($Profile -and $bundleMeta.profile -and $bundleMeta.profile -ine $Profile){
    throw "Requested profile '$Profile' does not match bundle profile '$($bundleMeta.profile)'."
  }
}
$effectiveProfile=if($Profile){$Profile}elseif($bundleMeta -and $bundleMeta.profile){([string]$bundleMeta.profile).Trim().ToLowerInvariant()}else{$null}
$hasSandbox=(-not $effectiveProfile) -or ($effectiveProfile -ne 'local-core')
$hasConsole=(-not $effectiveProfile) -or ($effectiveProfile -in @('desktop','full'))
if($PSBoundParameters.ContainsKey('Origin')){
  if([string]::IsNullOrWhiteSpace($Origin) -or $Origin -match '\s'){throw 'Configured -Origin must be a valid URL without whitespace.'}
  if($effectiveProfile -eq 'remote' -and $Origin -cnotmatch '^https://[^\s]+$'){throw 'Remote profile requires an https:// -Origin URL.'}
  if($Origin -cnotmatch '^https?://[^\s]+$'){throw 'Configured -Origin must use http:// or https://.'}
}
$statePath=Assert-PrivateState $StateDir
$configFile=Join-Path $statePath 'config.json'
Assert-WriteProtectedPath $configFile
$previous=Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
if($effectiveProfile -eq 'remote'){
  $effOrigin=if($PSBoundParameters.ContainsKey('Origin')){$Origin}else{$previous.origin}
  if([string]::IsNullOrWhiteSpace($effOrigin) -or $effOrigin -cnotmatch '^https://[^\s]+$'){
    throw 'Remote profile requires an https:// -Origin URL.'
  }
}
$previousMode=Get-ProtectedExecutionMode $previous
if(-not $PSBoundParameters.ContainsKey('Mode')){
  if(-not $hasSandbox){$Mode='native'}
  elseif($previousMode){$Mode=$previousMode}
  elseif($null -ne $previous.executionMode){throw 'Invalid active execution mode.'}
  else{$Mode='docker'}
}
$Mode=$Mode.ToLowerInvariant()
if(-not $hasSandbox -and $Mode -eq 'docker'){
  throw "Profile '$effectiveProfile' excludes the 'sandbox' component and requires -Mode native."
}
if($Mode -eq 'native' -and ($PSBoundParameters.ContainsKey('Image') -or $PSBoundParameters.ContainsKey('Context') -or $PSBoundParameters.ContainsKey('AllowOutbound'))){
  throw 'Docker image, context and network options apply only to Docker mode.'
}
if($ClearServices -and $PSBoundParameters.ContainsKey('ServiceName')){throw 'Choose -ClearServices or -ServiceName.'}
if($Mode -eq 'docker' -and ($ClearServices -or $PSBoundParameters.ContainsKey('ServiceName'))){throw 'Named services require native mode.'}
$nativeServices=@()
if($Mode -eq 'native' -and -not $ClearServices){
  if(-not $PSBoundParameters.ContainsKey('ServiceName') -and $previousMode -eq 'native'){$ServiceName=$previous.nativeServices}
  if($ServiceName.Count -gt 64){throw 'Expected at most 64 registered native services.'}
  foreach($name in $ServiceName){
    if($null -eq $name -or $name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\z' -or $name.EndsWith('.')){throw 'Native services require specific service names, without paths or options.'}
    if($nativeServices -notcontains $name){$nativeServices+=@($name)}
  }
}
$candidates=@($Workspace)+$ExtraWorkspace
if(-not $PSBoundParameters.ContainsKey('Workspace')){
  if($ExtraWorkspace.Count){throw 'Specify -Workspace before adding extra workspaces.'}
  if($previousMode){$candidates=@($previous.roots)}
  elseif($Mode -eq 'native'){throw 'An explicit -Workspace directory is required.'}
}
if(-not $candidates.Count -or ($Mode -eq 'docker' -and $candidates.Count -ne 1)){throw 'Docker mode requires one workspace; native mode requires at least one.'}
$workspaceRoots=@()
foreach($candidate in $candidates){
  $resolved=Assert-PlainLocalPath $candidate
  if(-not [IO.Directory]::Exists($resolved)){throw 'Workspace must be an existing directory.'}
  if((Test-PathContains $resolved $statePath) -or (Test-PathContains $statePath $resolved)){throw 'Private runtime must not overlap a workspace.'}
  if($resolved -ieq [IO.Path]::GetPathRoot($resolved) -or (Test-PathContains $resolved ([Environment]::GetFolderPath('UserProfile')))){throw 'A workspace must exclude the home directory and drive roots.'}
  if($workspaceRoots -notcontains $resolved){$workspaceRoots+=@($resolved)}
}
if($Mode -eq 'native' -and $workspaceRoots.Count -gt 32){throw 'Native mode supports up to 32 workspace roots.'}
$workspacePath=$workspaceRoots[0]
Assert-ConnectorStopped $statePath
if(-not(Test-Path -LiteralPath (Join-Path $statePath 'secrets.dpapi'))){throw 'Set up protected credentials before installing the runtime.'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$unexpected=@((Get-Acl -LiteralPath $statePath).Access | Where-Object {$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @($sid,'S-1-5-18')})
if($unexpected.Count){throw 'Private state ACL contains other principals; installation stopped.'}
$nodeRuntime=& (Join-Path $PSScriptRoot 'Install-NodeRuntime.ps1') -StateDir $statePath -Workspace $workspacePath -Proxy $Proxy -NodeArchive $NodeArchive -BootstrapCurl $BootstrapCurl
$node=$nodeRuntime.nodePath
$pnpm=Join-Path $source 'node_modules\pnpm\bin\pnpm.mjs'
$bundledNmDir=Join-Path $source 'node_modules'
$hasBundledDeps=$false
if($bundleMeta -and [object]::Equals($bundleMeta.includesNodeModules,$true) -and (Test-Path -LiteralPath $bundledNmDir)){
  $nmItem=Get-Item -LiteralPath $bundledNmDir -Force
  if($nmItem.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Bundled node_modules must not be a link.'}
  if($UseBundledDependencies -or -not (Test-Path -LiteralPath $pnpm)){$hasBundledDeps=$true}
}
if(-not $hasBundledDeps -and -not(Test-Path -LiteralPath $pnpm)){throw 'Run pnpm install in the reviewed checkout before installing the runtime.'}
Clear-NodeOverrides
$imageId=$null
if($Mode -eq 'docker'){
  if($previousMode -eq 'docker'){
    if(-not $PSBoundParameters.ContainsKey('Image') -and $previous.sandbox.image){$Image=$previous.sandbox.image}
    if(-not $PSBoundParameters.ContainsKey('Context') -and $previous.sandbox.context){$Context=$previous.sandbox.context}
  }
  if($Context -notmatch '^[a-zA-Z0-9_-]{1,64}$'){throw 'Invalid Docker context name.'}
  $docker=if($previousMode -eq 'docker' -and $previous.sandbox.dockerPath){$previous.sandbox.dockerPath}else{(Get-Command docker.exe -ErrorAction Stop).Source}
  $docker=Assert-TrustedBinary $docker $workspacePath
  $inspectedJson=(& $docker --context $Context context inspect $Context | Out-String)
  if($LASTEXITCODE -ne 0){throw 'Cannot inspect Docker context.'}
  $endpoint=(($inspectedJson | ConvertFrom-Json)[0].Endpoints.docker.Host)
  if($endpoint -match '[\\\x00-\x1f\x7f]' -or -not($endpoint -cmatch '^npipe:////\./pipe/[^/]+$' -or $endpoint -cmatch '^unix:///[^/].*$')){throw 'Only a local Docker engine is permitted.'}
  $imageId=(& $docker --context $Context image inspect $Image --format '{{.Id}}').Trim()
  if($LASTEXITCODE -ne 0 -or $imageId -notmatch '^sha256:[a-f0-9]{64}$'){throw 'Build and verify the development image first.'}
}
foreach($root in $workspaceRoots){
  if((Test-PathContains $root $nodeRuntime.nodeRoot) -or (Test-PathContains $nodeRuntime.nodeRoot $root)){throw 'A workspace must exclude the private Node runtime directory.'}
}
$release='runtime-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8)
$destination=Join-Path $statePath $release
New-Item -ItemType Directory -Path $destination | Out-Null
function Copy-FilteredTree([string]$src,[string]$dst,[string[]]$skipDirs=@()){
  $srcRootItem=Get-Item -LiteralPath $src -Force
  if(-not $srcRootItem.PSIsContainer -or ($srcRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Runtime source root must be an ordinary non-reparse directory.'}
  New-Item -ItemType Directory -Path $dst -Force | Out-Null
  foreach($item in Get-ChildItem -LiteralPath $src -Force){
    if($item.Name.StartsWith('.') -or $item.Name -eq 'node_modules' -or $item.Name -eq '__pycache__'){continue}
    if($item.PSIsContainer -and ($skipDirs -contains $item.Name)){continue}
    if(-not $item.PSIsContainer -and $item.Name.EndsWith('.pyc',[StringComparison]::OrdinalIgnoreCase)){continue}
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runtime source must not contain symbolic links or junctions.'}
    $target=Join-Path $dst $item.Name
    if($item.PSIsContainer){Copy-FilteredTree $item.FullName $target $skipDirs}
    else{Copy-Item -LiteralPath $item.FullName -Destination $target}
  }
}
function Copy-BundledNodeModules([string]$src,[string]$dst){
  $srcRootItem=Get-Item -LiteralPath $src -Force
  if(-not $srcRootItem.PSIsContainer -or ($srcRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Bundled node_modules root must be an ordinary non-reparse directory.'}
  New-Item -ItemType Directory -Path $dst -Force | Out-Null
  foreach($item in Get-ChildItem -LiteralPath $src -Force){
    if($item.Name -eq '__pycache__' -or $item.Name -eq '.bin'){continue}
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Bundled dependencies must not contain symbolic links or junctions.'}
    $target=Join-Path $dst $item.Name
    if($item.PSIsContainer){Copy-BundledNodeModules $item.FullName $target}
    elseif(-not $item.Name.EndsWith('.pyc',[StringComparison]::OrdinalIgnoreCase)){Copy-Item -LiteralPath $item.FullName -Destination $target}
  }
}
$selectedPackageDirs=$null
if($effectiveProfile -and (Test-Path -LiteralPath (Join-Path $source 'components.manifest.json'))){
  $resolverScript="import fs from 'node:fs'; import path from 'node:path'; import { pathToFileURL } from 'node:url'; const s=process.argv[1]; const p=process.argv[2]; const { resolveProfileClosure, validateComponentsManifest } = await import(pathToFileURL(path.join(s,'packages','shared','src','index.mjs')).href); const m=validateComponentsManifest(JSON.parse(fs.readFileSync(path.join(s,'components.manifest.json'),'utf8'))); console.log(JSON.stringify(resolveProfileClosure(m,{profile:p}).components.map(c=>c.packageDir)));"
  $dirsJson=(& $node --input-type=module -e $resolverScript $source $effectiveProfile | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or -not $dirsJson){throw 'Failed to resolve component profile closure.'}
  $selectedPackageDirs=@($dirsJson | ConvertFrom-Json)
}elseif($effectiveProfile){
  throw "Profile '$effectiveProfile' requested, but components.manifest.json is missing under $source."
}
foreach($folder in @('local','scripts')){Copy-FilteredTree (Join-Path $source $folder) (Join-Path $destination $folder)}
foreach($folder in @('packages','plugins')){
  $srcFolder=Join-Path $source $folder
  if(-not(Test-Path -LiteralPath $srcFolder)){continue}
  if($null -eq $selectedPackageDirs){Copy-FilteredTree $srcFolder (Join-Path $destination $folder) @('test');continue}
  $dstFolder=Join-Path $destination $folder
  New-Item -ItemType Directory -Path $dstFolder -Force | Out-Null
  foreach($sub in Get-ChildItem -LiteralPath $srcFolder -Force){
    if($sub.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runtime source must not contain symbolic links or junctions.'}
    if(-not $sub.PSIsContainer){continue}
    $relDir=$folder+'/'+$sub.Name
    if($selectedPackageDirs -contains $relDir){Copy-FilteredTree $sub.FullName (Join-Path $dstFolder $sub.Name) @('test')}
  }
}
foreach($file in @('package.json','pnpm-lock.yaml','pnpm-workspace.yaml','components.manifest.json')){
  $srcFile=Join-Path $source $file
  if(-not(Test-Path -LiteralPath $srcFile)){continue}
  $item=Get-Item -LiteralPath $srcFile -Force
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runtime manifest must not be a link.'}
  Copy-Item -LiteralPath $item.FullName -Destination $destination
}
if($hasBundledDeps){
  Copy-BundledNodeModules $bundledNmDir (Join-Path $destination 'node_modules')
}else{
  Push-Location $destination
  try {
    & $node $pnpm install --frozen-lockfile --prod --ignore-scripts
    if($LASTEXITCODE -eq -1073741515){throw 'pnpm could not load a Windows DLL. Check the Microsoft Visual C++ x64 Redistributable.'}
    if($LASTEXITCODE -ne 0){throw 'Protected runtime dependency installation failed.'}
  } finally {Pop-Location}
}
$rpmManifestHash=$null
$rpmGenerator=Join-Path $source 'scripts\generate-rpm.mjs'
if((Test-Path -LiteralPath $rpmGenerator) -and (Test-Path -LiteralPath (Join-Path $destination 'packages\shared\src\index.mjs'))){
  $rpmArgs=@('--source',$source,'--dest',$destination)
  if($effectiveProfile){$rpmArgs+=@('--profile',$effectiveProfile)}
  $rpmOut=(& $node $rpmGenerator @rpmArgs | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or -not $rpmOut){throw 'Protected runtime RPM manifest generation failed.'}
  $rpmManifestHash=($rpmOut | ConvertFrom-Json).manifestHash
  if($rpmManifestHash -notmatch '^sha256:[a-f0-9]{64}$' -or -not(Test-Path -LiteralPath (Join-Path $destination 'rpm.json'))){throw 'Protected runtime RPM manifest verification failed.'}
}
$old=Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
if($old.sourceRoot -ine $previous.sourceRoot -or (Get-ProtectedExecutionMode $old) -ne $previousMode){throw 'Active installation changed during preparation. Retry with the current configuration.'}
Assert-ConnectorStopped $statePath
Copy-Item -LiteralPath $configFile -Destination (Join-Path $statePath ('config-before-'+$release+'.json'))
$sandbox=@{enabled=$false}
$execEnabled=$nativeServices.Count -gt 0 -and ($previousMode -ne 'native' -or -not $old.nativeServices -or [object]::Equals($old.allowExec,$true))
if($Mode -eq 'docker'){
  if($previousMode -eq 'docker' -and -not $PSBoundParameters.ContainsKey('AllowOutbound')){$AllowOutbound=[object]::Equals($old.sandbox.allowOutbound,$true)}
  $execEnabled=($previousMode -ne 'docker' -or [object]::Equals($old.allowExec,$true))
  $sandbox=@{enabled=$true;image=$imageId;dockerPath=$docker;context=$Context;allowOutbound=[bool]$AllowOutbound}
}
$configOrigin=if($PSBoundParameters.ContainsKey('Origin')){$Origin}else{$old.origin}
$config=@{
  origin=$configOrigin;executionMode=$Mode;roots=$workspaceRoots;defaultCwd=$workspacePath;allowExec=$execEnabled
  sourceRoot=$destination;nodePath=$node;nodeRoot=$nodeRuntime.nodeRoot;nodeSha256=$nodeRuntime.nodeSha256;requireLocalApproval=$true
  nativeServices=$nativeServices;sandbox=$sandbox
}
if($effectiveProfile){$config['profile']=$effectiveProfile}
foreach($field in $old.PSObject.Properties){
  if(-not $config.ContainsKey($field.Name) -and $field.Name -ne 'profile'){$config[$field.Name]=$field.Value}
}
# Replace files on the same volume. File.Replace keeps readers on either complete version.
function Publish-Text([string]$target,[string]$text) {
  $temp=Join-Path $statePath ('.publish-'+[Guid]::NewGuid().ToString('N')+'.tmp')
  try {
    [IO.File]::WriteAllText($temp,$text,[Text.UTF8Encoding]::new($false))
    if([IO.File]::Exists($target)){[IO.File]::Replace($temp,$target,[System.Management.Automation.Language.NullString]::Value)}
    else{[IO.File]::Move($temp,$target)}
  } finally {if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}
$powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$launcher=(Join-Path $destination 'scripts\Invoke-ActiveRelease.ps1').Replace('%','%%')
$actions=@('Start','Stop','Status','Password','Approve')
if($hasConsole){$actions+=@('WebUI','WebUIAuth')}
foreach($action in $actions) {
  $suffix=if($action -in @('WebUI','WebUIAuth')){' %*'}else{''}
  $content='@echo off'+"`r`n"+'setlocal DisableDelayedExpansion'+"`r`n"+'chcp 65001 >nul'+"`r`n"+'"'+$powershell+'" -NoProfile -ExecutionPolicy RemoteSigned -File "'+$launcher+'" -Action '+$action+' -StateDir "'+$statePath.Replace('%','%%')+'"'+$suffix+"`r`n"
  Publish-Text (Join-Path $statePath ($action+'.cmd')) $content
}
$manifest=@{installedAt=[DateTime]::UtcNow.ToString('o');runtime=$destination;executionMode=$Mode;workspace=$workspacePath;roots=$workspaceRoots;image=$imageId;rpmManifestHash=$rpmManifestHash;sha256=@{}}
if($effectiveProfile){$manifest['profile']=$effectiveProfile}
function Add-ReleaseHashes([string]$directory) {
  foreach($item in Get-ChildItem -LiteralPath $directory -Force) {
    if($item.PSIsContainer -and $item.Name -in @('node_modules','__pycache__')){continue}
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in protected runtime.'}
    if($item.PSIsContainer){Add-ReleaseHashes $item.FullName}
    elseif(-not $item.Name.EndsWith('.pyc',[StringComparison]::OrdinalIgnoreCase)){
      $relative=$item.FullName.Substring($destination.Length+1).Replace('\','/')
      $manifest.sha256[$relative]=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
  }
}
Add-ReleaseHashes $destination
$manifestPath=Join-Path $statePath 'installation.json'
if($old.sourceRoot -and [IO.Path]::GetDirectoryName($old.sourceRoot) -ieq $statePath -and [IO.Path]::GetFileName($old.sourceRoot) -cmatch '^runtime-\d{8}-\d{6}-[a-f0-9]{8}$'){
  $previous=$old.sourceRoot+'.installation.json'
  if(-not [IO.File]::Exists($previous)){
    Assert-WriteProtectedPath $manifestPath
    $legacy=[IO.File]::ReadAllText($manifestPath)
    if(($legacy|ConvertFrom-Json).runtime -ine $old.sourceRoot){throw 'Active installation manifest mismatch.'}
    Publish-Text $previous $legacy
  }
}
$manifestText=$manifest|ConvertTo-Json -Depth 6
Assert-ConnectorStopped $statePath
Publish-Text ($destination+'.installation.json') $manifestText
Publish-Text $manifestPath $manifestText
Publish-Text $configFile ($config|ConvertTo-Json -Depth 100)
if(-not $hasConsole){
  foreach($staleCmd in @('WebUI.cmd','WebUIAuth.cmd')){
    $stalePath=Join-Path $statePath $staleCmd
    if(Test-Path -LiteralPath $stalePath){Remove-Item -LiteralPath $stalePath -Force -ErrorAction SilentlyContinue}
  }
}
$summary=[ordered]@{runtime=$destination;executionMode=$Mode;workspace=$workspacePath;roots=$workspaceRoots;image=$imageId;context=$sandbox.context;allowOutbound=[bool]$sandbox.allowOutbound;rpmManifestHash=$rpmManifestHash;started=$false}
if($effectiveProfile){$summary['profile']=$effectiveProfile}
[pscustomobject]$summary|ConvertTo-Json
