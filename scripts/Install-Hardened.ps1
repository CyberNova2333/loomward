# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param(
  [string]$StateDir=([IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.agentdock-bridge')),
  [string]$Workspace='D:\Projects',
  [string]$Image='loomward-dev:2026-10-28',
  [string]$Context='desktop-linux',
  [switch]$AllowOutbound=$true,
  [string]$Proxy,
  [ValidateSet('docker','native')][string]$Mode,
  [string[]]$ExtraWorkspace=@(),
  [string[]]$ServiceName,
  [switch]$ClearServices
)
$ErrorActionPreference='Stop'
. ([IO.Path]::Combine($PSScriptRoot, 'State-Safety.ps1'))
$source=Split-Path -Parent $PSScriptRoot
$statePath=Assert-PrivateState $StateDir
$configFile=Join-Path $statePath 'config.json'
Assert-WriteProtectedPath $configFile
$previous=Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
$previousMode=Get-ProtectedExecutionMode $previous
if(-not $PSBoundParameters.ContainsKey('Mode')){
  if($previousMode){$Mode=$previousMode}
  elseif($null -ne $previous.executionMode){throw 'Invalid active execution mode.'}
  else{$Mode='docker'}
}
$Mode=$Mode.ToLowerInvariant()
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
$nodeRuntime=& (Join-Path $PSScriptRoot 'Install-NodeRuntime.ps1') -StateDir $statePath -Workspace $workspacePath -Proxy $Proxy
$node=$nodeRuntime.nodePath
$npm=$nodeRuntime.npmCli
$pnpm=Join-Path $source 'node_modules\pnpm\bin\pnpm.mjs'
if(-not(Test-Path -LiteralPath $pnpm)){throw 'Run pnpm install in the reviewed checkout before installing the runtime.'}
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
foreach($folder in @('local','scripts')){Copy-FilteredTree (Join-Path $source $folder) (Join-Path $destination $folder)}
foreach($folder in @('packages','plugins')){
  $srcFolder=Join-Path $source $folder
  if(Test-Path -LiteralPath $srcFolder){Copy-FilteredTree $srcFolder (Join-Path $destination $folder) @('test')}
}
foreach($file in @('package.json','pnpm-lock.yaml','pnpm-workspace.yaml')){
  $srcFile=Join-Path $source $file
  if(-not(Test-Path -LiteralPath $srcFile)){continue}
  $item=Get-Item -LiteralPath $srcFile -Force
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runtime manifest must not be a link.'}
  Copy-Item -LiteralPath $item.FullName -Destination $destination
}
Push-Location $destination
try {
  & $node $pnpm install --frozen-lockfile --prod --ignore-scripts
  if($LASTEXITCODE -eq -1073741515){throw 'pnpm could not load a Windows DLL. Check the Microsoft Visual C++ x64 Redistributable.'}
  if($LASTEXITCODE -ne 0){throw 'Protected runtime dependency installation failed.'}
} finally {Pop-Location}
$rpmManifestHash=$null
$rpmGenerator=Join-Path $source 'scripts\generate-rpm.mjs'
if((Test-Path -LiteralPath $rpmGenerator) -and (Test-Path -LiteralPath (Join-Path $destination 'packages\shared\src\index.mjs'))){
  $rpmOut=(& $node $rpmGenerator --source $source --dest $destination | Out-String).Trim()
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
$config=@{
  origin=$old.origin;executionMode=$Mode;roots=$workspaceRoots;defaultCwd=$workspacePath;allowExec=$execEnabled
  sourceRoot=$destination;nodePath=$node;nodeRoot=$nodeRuntime.nodeRoot;nodeSha256=$nodeRuntime.nodeSha256;requireLocalApproval=$true
  nativeServices=$nativeServices;sandbox=$sandbox
}
foreach($field in $old.PSObject.Properties){
  if(-not $config.ContainsKey($field.Name)){$config[$field.Name]=$field.Value}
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
foreach($action in @('Start','Stop','Status','Password','Approve')) {
  $content='@echo off'+"`r`n"+'setlocal DisableDelayedExpansion'+"`r`n"+'chcp 65001 >nul'+"`r`n"+'"'+$powershell+'" -NoProfile -ExecutionPolicy RemoteSigned -File "'+$launcher+'" -Action '+$action+' -StateDir "'+$statePath.Replace('%','%%')+'"'+"`r`n"
  Publish-Text (Join-Path $statePath ($action+'.cmd')) $content
}
$manifest=@{installedAt=[DateTime]::UtcNow.ToString('o');runtime=$destination;executionMode=$Mode;workspace=$workspacePath;roots=$workspaceRoots;image=$imageId;rpmManifestHash=$rpmManifestHash;sha256=@{}}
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
Publish-Text ($destination+'.installation.json') $manifestText
Publish-Text $manifestPath $manifestText
Assert-ConnectorStopped $statePath
Publish-Text $configFile ($config|ConvertTo-Json -Depth 100)
[pscustomobject]@{runtime=$destination;executionMode=$Mode;workspace=$workspacePath;roots=$workspaceRoots;image=$imageId;context=$sandbox.context;allowOutbound=[bool]$sandbox.allowOutbound;rpmManifestHash=$rpmManifestHash;started=$false}|ConvertTo-Json
