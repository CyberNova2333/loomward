# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of AgentDock Bridge and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# Shared installation checks. This module never reads or prints secret values.
# A launcher can inherit PowerShell 7's PSModulePath while running Windows
# PowerShell 5.1. Pin core modules to this executable's own installation.
foreach($moduleName in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security')) {
  Import-Module -Name "$PSHOME\Modules\$moduleName\$moduleName.psd1" -ErrorAction Stop
}

function Assert-PlainLocalPath([string]$LiteralPath) {
  if([string]::IsNullOrWhiteSpace($LiteralPath) -or $LiteralPath -notmatch '^[A-Za-z]:[\\/]' -or $LiteralPath.StartsWith('\\')){throw 'A local absolute path is required.'}
  $resolved=[IO.Path]::GetFullPath($LiteralPath)
  if($resolved.Length -gt 3){$resolved=$resolved.TrimEnd('\')}
  if($resolved.StartsWith('\\') -or $resolved -notmatch '^[A-Za-z]:\\'){throw 'A local absolute path is required.'}
  $cursor=$resolved
  while($cursor){
    $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Control paths must not contain symbolic links or junctions.'}
    $parent=[IO.Path]::GetDirectoryName($cursor)
    if(-not $parent -or $parent -eq $cursor){break}
    $cursor=$parent
  }
  return $resolved
}

function Assert-PrivateAccess([string]$LiteralPath) {
  $resolved=Assert-PlainLocalPath $LiteralPath
  # Restrict the entire control path, not just the final directory ACL. A
  # writable ancestor can allow replacement of an otherwise private runtime.
  Assert-WriteProtectedPath $resolved
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $unexpected=@((Get-Acl -LiteralPath $resolved).Access | Where-Object {
    $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @($sid,'S-1-5-18')
  })
  if($unexpected.Count){throw 'Private state allows another principal. Installation or rotation stopped.'}
  return $resolved
}

function Assert-PrivateState([string]$StateDir) {
  $resolved=Assert-PrivateAccess $StateDir
  if(-not (Get-Item -LiteralPath $resolved -Force).PSIsContainer){throw 'Private state must be a directory.'}
  return $resolved
}

function Assert-ConnectorStopped([string]$StateDir) {
  $statePath=Assert-PlainLocalPath $StateDir
  foreach($name in @('supervisor.json','connector-process.json')) {
    $file=Join-Path $statePath $name
    if(-not(Test-Path -LiteralPath $file)){continue}
    $running=$false
    try {
      $record=Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
      $process=Get-Process -Id $record.pid -ErrorAction Stop
      if($process.Path -ieq $record.executable -and $process.StartTime.ToUniversalTime().Ticks.ToString() -ceq $record.startTime){$running=$true}
    } catch {}
    if($running){throw 'Stop the current connector before installing or rotating credentials.'}
  }
}

function Ensure-FileIdentityType {
  if(-not('AgentDockFileIdentity' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AgentDockFileIdentity {
  [StructLayout(LayoutKind.Sequential)] struct Info {
    public uint attributes; public System.Runtime.InteropServices.ComTypes.FILETIME creation, access, write;
    public uint volume, sizeHigh, sizeLow, links, indexHigh, indexLow;
  }
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file, out Info info);
  public static uint Links(string path) {
    using(var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
      Info info; if(!GetFileInformationByHandle(file.SafeFileHandle, out info)) throw new IOException("Cannot verify executable identity");
      return info.links;
    }
  }
}
'@
  }
}

function Assert-TrustedBinary([string]$LiteralPath,[string]$Workspace) {
  $resolved=Assert-PlainLocalPath $LiteralPath
  $work=[IO.Path]::GetFullPath($Workspace).TrimEnd('\')
  if($resolved -ieq $work -or $resolved.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Control executables must be outside the mounted workspace.'}
  Ensure-FileIdentityType
  if([AgentDockFileIdentity]::Links($resolved) -ne 1){throw 'Control executables must not have hard-link aliases.'}
  Assert-WriteProtectedPath $resolved
  return $resolved
}

function Assert-WriteProtectedPath([string]$LiteralPath) {
  $cursor=Assert-PlainLocalPath $LiteralPath
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $trusted=@($sid,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  $level=0
  while($cursor) {
    $acl=Get-Acl -LiteralPath $cursor
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'A control path has an untrusted owner.'}
    # The binary and its directory must also reject file creation/DLL planting.
    # Higher ancestors may allow creating unrelated directories, but never
    # changing/deleting our existing path or changing its security descriptor.
    $mask=if($level -le 1){[long]0x000D0156}else{[long]0x000D0150}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
      if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
      if($rule.IdentityReference.Value -in $trusted){continue}
      $rights=([long]$rule.FileSystemRights -band [long]4294967295)
      if(($rights -band $mask) -or ($rights -band [long]0x50000000)){throw 'A control executable or parent directory is writable by an untrusted principal.'}
    }
    $parent=[IO.Path]::GetDirectoryName($cursor)
    if(-not $parent -or $parent -eq $cursor){break}
    $cursor=$parent; $level++
  }
}

function Get-ProtectedExecutionMode($Config) {
  if(-not [object]::Equals($Config.requireLocalApproval,$true)){return $null}
  if(($null -eq $Config.executionMode -or $Config.executionMode -ceq 'docker') -and [object]::Equals($Config.sandbox.enabled,$true)){return 'docker'}
  if($Config.executionMode -ceq 'native' -and [object]::Equals($Config.sandbox.enabled,$false)){return 'native'}
  return $null
}

function Test-PathContains([string]$Parent,[string]$Path) {
  return $Parent -ieq $Path -or $Path.StartsWith($Parent.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)
}

function Assert-PinnedNode($Config,[string]$StateDir) {
  $private=Assert-PrivateState $StateDir
  if($Config.nodeRoot){$private=Assert-PrivateState $Config.nodeRoot}
  if(-not $Config.roots -or -not $Config.roots[0]){throw 'A workspace root is required for pinned Node verification.'}
  $node=Assert-TrustedBinary $Config.nodePath $Config.roots[0]
  foreach($root in $Config.roots){
    if(Test-PathContains $root $node){throw 'Pinned Node must be outside all workspaces.'}
  }
  if(-not $node.StartsWith($private+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Node must be installed inside its private runtime directory.'}
  if($Config.nodeSha256 -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash -ine $Config.nodeSha256){throw 'Pinned Node integrity check failed.'}
  return $node
}

function Clear-NodeOverrides {
  foreach($name in @('NODE_OPTIONS','NODE_PATH','NODE_TLS_REJECT_UNAUTHORIZED','NODE_EXTRA_CA_CERTS','NODE_USE_ENV_PROXY','ELECTRON_RUN_AS_NODE')) {
    [Environment]::SetEnvironmentVariable($name,$null,'Process')
  }
}

function Assert-InstalledReleaseIntegrity([string]$ReleaseDir,[string]$StateDir) {
  $state=Assert-PrivateState $StateDir
  $release=Assert-PrivateState $ReleaseDir
  if([IO.Path]::GetDirectoryName($release) -ine $state -or [IO.Path]::GetFileName($release) -cnotmatch '^runtime-\d{8}-\d{6}-[a-f0-9]{8}$') {
    throw 'Invalid protected release directory.'
  }
  $perReleaseManifest=$release+'.installation.json'
  $stateManifest=Join-Path $state 'installation.json'
  $manifestPath=$null
  if([IO.File]::Exists($perReleaseManifest)) {
    $manifestPath=$perReleaseManifest
  } elseif([IO.File]::Exists($stateManifest)) {
    $manifestPath=$stateManifest
  } else {
    throw 'Missing installation integrity manifest for protected release.'
  }
  $manifestPath=Assert-PrivateAccess $manifestPath
  Ensure-FileIdentityType
  if([AgentDockFileIdentity]::Links($manifestPath) -ne 1){throw 'Installation manifest must not have hard-link aliases.'}
  $manifestItem=Get-Item -LiteralPath $manifestPath -Force
  if($manifestItem.PSIsContainer -or $manifestItem.Length -gt 8388608){throw 'Invalid installation manifest size or type.'}
  $manifest=[IO.File]::ReadAllText($manifestPath,[Text.Encoding]::UTF8) | ConvertFrom-Json
  if(-not $manifest.runtime){throw 'Installation manifest missing runtime path.'}
  $manifestRuntime=[IO.Path]::GetFullPath([string]$manifest.runtime).TrimEnd('\')
  if($manifestRuntime -ine $release){throw 'Installation manifest runtime path mismatch.'}
  if($null -eq $manifest.sha256 -or $manifest.sha256 -is [array]){throw 'Installation manifest missing sha256 file inventory.'}
  $expectedHashes=@{}
  foreach($prop in $manifest.sha256.PSObject.Properties) {
    $rel=[string]$prop.Name
    $hash=[string]$prop.Value
    if([string]::IsNullOrEmpty($rel) -or $rel.Length -gt 512 -or $rel.StartsWith('/') -or $rel.Contains('\') -or $rel.Contains([char]0) -or $rel -match '^[A-Za-z]:') {
      throw ('Unsafe path key in installation manifest: '+$rel)
    }
    $segs=$rel.Split('/')
    foreach($seg in $segs) {
      if([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..' -or $seg -eq 'node_modules' -or $seg -eq '__pycache__') {
        throw ('Disallowed path segment in installation manifest: '+$rel)
      }
    }
    if($segs[$segs.Length-1].EndsWith('.pyc',[StringComparison]::OrdinalIgnoreCase)) {
      throw ('Compiled bytecode entry disallowed in installation manifest: '+$rel)
    }
    if($hash -cnotmatch '^[a-f0-9]{64}$') {
      throw ('Invalid SHA-256 digest recorded for '+$rel)
    }
    $expectedHashes[$rel]=$hash
  }
  if($expectedHashes.Count -eq 0){throw 'Installation manifest file inventory cannot be empty.'}
  $actualHashes=@{}
  function Collect-ReleaseFileHashes([string]$directory) {
    foreach($item in Get-ChildItem -LiteralPath $directory -Force) {
      if($item.PSIsContainer -and $item.Name -in @('node_modules','__pycache__')){continue}
      if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw ('Refusing link inside protected release: '+$item.Name)}
      if($item.PSIsContainer) {
        Collect-ReleaseFileHashes $item.FullName
      } else {
        if($item.Name.EndsWith('.pyc',[StringComparison]::OrdinalIgnoreCase)){continue}
        if([AgentDockFileIdentity]::Links($item.FullName) -ne 1){throw ('Refusing hard-link alias inside protected release: '+$item.Name)}
        $rel=$item.FullName.Substring($release.Length+1).Replace('\','/')
        $actualHashes[$rel]=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
      }
    }
  }
  Collect-ReleaseFileHashes $release
  if($actualHashes.Count -ne $expectedHashes.Count){throw 'Installed release file set mismatch.'}
  foreach($rel in $expectedHashes.Keys) {
    if(-not $actualHashes.ContainsKey($rel)){throw ('Missing installed release file: '+$rel)}
    if($actualHashes[$rel] -cne $expectedHashes[$rel]){throw ('Installed release file integrity check failed for '+$rel)}
  }
  if($null -ne $manifest.rpmManifestHash -and -not [string]::IsNullOrWhiteSpace([string]$manifest.rpmManifestHash)) {
    $rpmFile=Join-Path $release 'rpm.json'
    if(-not [IO.File]::Exists($rpmFile)){throw 'Installed release is missing rpm.json required by installation manifest.'}
    $rpmItem=Get-Item -LiteralPath $rpmFile -Force
    if($rpmItem.Attributes -band [IO.FileAttributes]::ReparsePoint -or $rpmItem.PSIsContainer -or $rpmItem.Length -gt 2097152) {
      throw 'Invalid rpm.json inside protected release.'
    }
    $rpmDoc=[IO.File]::ReadAllText($rpmFile,[Text.Encoding]::UTF8) | ConvertFrom-Json
    if($rpmDoc.manifestHash -cne [string]$manifest.rpmManifestHash) {
      throw 'Installed release rpm.json manifestHash does not match installation.json.'
    }
  }
}
