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
$modeExplicit=$PSBoundParameters.ContainsKey('Mode')
$originExplicit=$PSBoundParameters.ContainsKey('Origin')
if($Profile -eq 'local-core'){
  if(-not $modeExplicit){$Mode='native'}
  elseif($Mode.ToLowerInvariant() -eq 'docker'){
    throw "Profile 'local-core' excludes the 'sandbox' component and does not support -Mode docker."
  }
}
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
  $zipItem=Get-Item -LiteralPath $zipPath -Force
  if($zipItem.PSIsContainer -or ($zipItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw "Archive must be a regular non-reparse file: $zipPath"
  }
  if($zipItem.Length -gt 268435456){
    throw "Zip archive exceeded 256 MiB limit: $zipPath"
  }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $resolvedDest=[IO.Path]::GetFullPath($destDir)
  $destPrefix=if($resolvedDest.EndsWith([IO.Path]::DirectorySeparatorChar)){$resolvedDest}else{$resolvedDest+[IO.Path]::DirectorySeparatorChar}
  $archive=[System.IO.Compression.ZipFile]::OpenRead($zipPath)
  $entryCount=0
  $totalBytes=[int64]0
  $maxEntries=20000
  $maxTotalBytes=[int64]536870912
  $buf=New-Object byte[] 65536
  try {
    foreach($entry in $archive.Entries){
      $entryCount+=1
      if($entryCount -gt $maxEntries){
        throw "Zip archive exceeded $maxEntries entry limit."
      }
      $rawName=$entry.FullName
      if([string]::IsNullOrEmpty($rawName)){continue}
      $norm=$rawName.Replace('\','/')
      while($norm.StartsWith('./')){$norm=$norm.Substring(2)}
      if([string]::IsNullOrEmpty($norm) -or $norm -eq '.'){continue}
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
      if($unixMode -eq 0xA000 -or $winAttr -ne 0 -or ($unixMode -ne 0 -and $unixMode -notin @(0x4000,0x8000))){
        throw "Refusing symbolic link, reparse point, or special file inside zip archive: $rawName"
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
        try {
          while(($read=$inStream.Read($buf,0,$buf.Length)) -gt 0){
            $totalBytes+=$read
            if($totalBytes -gt $maxTotalBytes){
              throw "Zip archive uncompressed bytes exceeded 512 MiB limit."
            }
            $outStream.Write($buf,0,$read)
          }
        } finally {
          $outStream.Dispose()
          $inStream.Dispose()
        }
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
    $dlScript="import fs from 'node:fs'; import https from 'node:https'; const [url,dest]=process.argv.slice(1); const max=256*1024*1024; const req=https.get(url,{minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ecdhCurve:'X25519MLKEM768',rejectUnauthorized:true,timeout:300000},res=>{if(res.statusCode!==200){res.resume();console.error('HTTP '+res.statusCode);process.exit(1);} const fd=fs.openSync(dest,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600); let b=0; res.on('data',c=>{b+=c.length; if(b>max){res.destroy(); try{fs.closeSync(fd)}catch{}; fs.rmSync(dest,{force:true}); process.exit(1);} fs.writeSync(fd,c);}); res.on('end',()=>{try{fs.fsyncSync(fd);fs.closeSync(fd)}catch{}; if(!res.complete){fs.rmSync(dest,{force:true});process.exit(1);}}); res.on('error',e=>{try{fs.closeSync(fd)}catch{}; fs.rmSync(dest,{force:true}); console.error(e.message); process.exit(1);});}); req.on('timeout',()=>{req.destroy(new Error('Bundle download timed out.'));}); req.on('error',e=>{fs.rmSync(dest,{force:true});console.error(e.message);process.exit(1);});"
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
  $useTrustedLocalVerifier=$false
  if(Test-Path -LiteralPath $verifier){
    $vItem=Get-Item -LiteralPath $verifier -Force
    if(-not $vItem.PSIsContainer -and -not ($vItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
      $useTrustedLocalVerifier=$true
    }
  }
  if($useTrustedLocalVerifier){
    $vArgs=@($verifier,'verify','--bundle',$stageBundle,'--profile',$Profile)
    if(-not [string]::IsNullOrWhiteSpace($PubKey)){
      $vArgs+=@('--pubkey',$PubKey)
    }elseif($AllowUnsignedLocal -and $sourceKind -ne 'url'){
      $vArgs+='--allow-unsigned'
    }
    $verifyOut=(& $nodeExe @vArgs | Out-String)
    if($LASTEXITCODE -ne 0){throw 'Release bundle verification failed.'}
  }else{
    $standaloneVerify=@'
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const [bundleDir, expectedProfile, pubkeyPath, allowUnsignedArg] = process.argv.slice(1);
const allowUnsigned = allowUnsignedArg === '1';
const BUNDLE_SCHEMA_VERSION = 1;
const BUNDLE_FORMAT = 'loomward-release-bundle/v1';
const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const ALLOWED_PQ_SIGN_ALGORITHMS = ['ml-dsa-65', 'ml-dsa-87', 'slh-dsa-sha2-128f', 'slh-dsa-shake-128f'];
const PQ_ALG_SET = new Set(ALLOWED_PQ_SIGN_ALGORITHMS);
const MAX_JSON_BYTES = 16 * 1024 * 1024;
const MAX_CANONICAL_DEPTH = 64;
function canonical(value, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) throw new RangeError('Canonical JSON nesting depth exceeded.');
  if (value && typeof value === 'object' && typeof value.toJSON === 'function') value = value.toJSON();
  if (Array.isArray(value)) {
    return '[' + Array.from(value, item => (item === undefined || typeof item === 'function' || typeof item === 'symbol' ? 'null' : canonical(item, depth + 1))).join(',') + ']';
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).filter(key => value[key] !== undefined && typeof value[key] !== 'function' && typeof value[key] !== 'symbol').sort();
    return '{' + keys.map(key => JSON.stringify(key) + ':' + canonical(value[key], depth + 1)).join(',') + '}';
  }
  return JSON.stringify(value);
}
function readRegularFileSync(filePath, { encoding = null, maxBytes = MAX_JSON_BYTES } = {}) {
  const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile() || st.size > maxBytes) throw new Error('Invalid or oversized file: ' + filePath);
  const buf = fs.readFileSync(filePath);
  if (buf.length > maxBytes) throw new Error('File exceeds maximum allowed size: ' + filePath);
  return encoding ? buf.toString(encoding) : buf;
}
function readRegularJsonSync(filePath) {
  return JSON.parse(readRegularFileSync(filePath, { encoding: 'utf8' }));
}
function sha256FileSync(filePath) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) throw new Error('Expected regular file: ' + filePath);
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY);
  try {
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (!n) break;
      h.update(buf.subarray(0, n));
    }
    return h.digest('hex');
  } finally { fs.closeSync(fd); }
}
function assertNonSymlinkDir(dirPath, label) {
  const resolved = path.resolve(dirPath);
  const st = fs.lstatSync(resolved, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isDirectory()) throw new Error(label + ' must be an ordinary non-linked directory: ' + resolved);
  return resolved;
}
function assertSafeRelKey(rel) {
  if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.includes('\\') || rel.includes('\0')) throw new Error('Unsafe release bundle path key: ' + String(rel));
  const segs = rel.split('/');
  if (segs.some(s => !s || s === '.' || s === '..')) throw new Error('Unsafe release bundle relative path: ' + rel);
  return rel;
}
function collectDeterministicFilesSync(baseDir, { skipRootFiles = new Set(), skipRootDirs = new Set(), includeNodeModulesOnly = false } = {}) {
  const files = new Map();
  const rootPrefix = includeNodeModulesOnly ? path.join(baseDir, 'node_modules') : baseDir;
  if (includeNodeModulesOnly && !fs.existsSync(rootPrefix)) throw new Error('Bundle declares includesNodeModules=true but node_modules directory is missing.');
  function walk(currentDir, currentRelPrefix) {
    const st = fs.lstatSync(currentDir);
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('Refusing symbolic link or non-directory inside release bundle: ' + (currentRelPrefix || '.'));
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) throw new Error('Refusing symbolic link inside release bundle: ' + (currentRelPrefix ? currentRelPrefix + '/' + entry.name : entry.name));
      const rel = currentRelPrefix ? currentRelPrefix + '/' + entry.name : entry.name;
      const full = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!includeNodeModulesOnly && currentDir === baseDir && skipRootDirs.has(entry.name)) continue;
        if (entry.name === '__pycache__') continue;
        walk(full, rel);
      } else if (entry.isFile()) {
        if (!includeNodeModulesOnly && currentDir === baseDir && skipRootFiles.has(entry.name)) continue;
        if (entry.name.toLowerCase().endsWith('.pyc')) continue;
        files.set(rel, sha256FileSync(full));
      } else {
        throw new Error('Refusing non-regular entry inside release bundle: ' + rel);
      }
    }
  }
  walk(rootPrefix, '');
  return Object.fromEntries([...files.entries()].sort(([a], [b]) => a.localeCompare(b)));
}
function computeNodeModulesDigest(root) {
  const map = collectDeterministicFilesSync(root, { includeNodeModulesOnly: true });
  const h = crypto.createHash('sha256');
  for (const [rel, sha] of Object.entries(map)) h.update(rel + ':' + sha + '\n');
  return 'sha256:' + h.digest('hex');
}
function verifyCanonicalPq(payload, sigDoc, publicKeyPem) {
  if (!sigDoc || typeof sigDoc !== 'object' || Array.isArray(sigDoc)) throw new TypeError('Invalid signature envelope.');
  const alg = sigDoc.algorithm;
  if (typeof alg !== 'string' || !PQ_ALG_SET.has(alg)) throw new TypeError('Unsupported PQ signing algorithm: ' + String(alg));
  if (typeof sigDoc.signature !== 'string' || !sigDoc.signature.length) return false;
  const keyObj = crypto.createPublicKey(publicKeyPem);
  if (!keyObj || (keyObj.type !== 'public' && keyObj.type !== 'private')) throw new TypeError('Expected valid PQ public key.');
  if (!PQ_ALG_SET.has(keyObj.asymmetricKeyType) || keyObj.asymmetricKeyType !== alg) throw new TypeError('Public key algorithm mismatch.');
  const encoded = Buffer.from(canonical(payload), 'utf8');
  const sigBytes = Buffer.from(sigDoc.signature, 'base64');
  return sigBytes.length > 0 && crypto.verify(null, encoded, keyObj, sigBytes);
}
function resolveClosureIds(compManifest, { profileName, ids }) {
  if (!compManifest || !Array.isArray(compManifest.components) || !compManifest.profiles || typeof compManifest.profiles !== 'object') {
    throw new Error('Invalid components.manifest.json in release bundle.');
  }
  const byId = Object.fromEntries(compManifest.components.map(c => [c.id, c]));
  const selected = new Set();
  for (const comp of compManifest.components) { if (comp.mandatory) selected.add(comp.id); }
  let mandatoryInspectors = [];
  if (profileName) {
    const entry = compManifest.profiles[profileName];
    if (!entry || !Array.isArray(entry.components)) throw new Error('Unknown profile in components.manifest.json.');
    for (const cid of entry.components) selected.add(cid);
    mandatoryInspectors = Array.isArray(entry.mandatoryInspectors) ? [...entry.mandatoryInspectors] : [];
  }
  if (Array.isArray(ids)) {
    for (const cid of ids) { if (!Object.hasOwn(byId, cid)) throw new Error('Unknown component id: ' + String(cid)); selected.add(cid); }
  }
  const resolved = new Set(), visiting = new Set();
  function addDeps(id) {
    if (resolved.has(id)) return;
    if (visiting.has(id)) throw new Error('Dependency cycle in components.manifest.json.');
    const comp = byId[id];
    if (!comp) throw new Error('Unknown component id: ' + id);
    visiting.add(id);
    for (const dep of (comp.dependsOn || [])) addDeps(dep);
    visiting.delete(id);
    resolved.add(id);
  }
  for (const id of selected) addDeps(id);
  for (const insp of mandatoryInspectors) addDeps(insp);
  return [...resolved].sort();
}
const resolvedBundle = assertNonSymlinkDir(bundleDir, 'bundleDir');
const manifest = readRegularJsonSync(path.join(resolvedBundle, 'bundle.manifest.json'));
if (manifest?.schemaVersion !== BUNDLE_SCHEMA_VERSION || manifest?.format !== BUNDLE_FORMAT) throw new Error('Unsupported release bundle format.');
if (!pubkeyPath && !allowUnsigned) throw new Error('Release bundle PQ signature verification requires -PubKey (or -AllowUnsignedLocal).');
let sigDoc = null;
if (pubkeyPath) {
  const pubkeyPem = readRegularFileSync(path.resolve(pubkeyPath), { encoding: 'utf8', maxBytes: 1024 * 1024 });
  sigDoc = readRegularJsonSync(path.join(resolvedBundle, 'bundle.manifest.sig.json'));
  if (sigDoc?.schemaVersion !== BUNDLE_SCHEMA_VERSION) throw new Error('Invalid release bundle signature schemaVersion.');
  const manifestSha256 = crypto.createHash('sha256').update(Buffer.from(canonical(manifest), 'utf8')).digest('hex');
  if (sigDoc.manifestSha256 !== manifestSha256) throw new Error('Release bundle signature manifestSha256 mismatch.');
  if (!verifyCanonicalPq(manifest, sigDoc, pubkeyPem)) throw new Error('Release bundle PQ signature verification failed.');
}
if (!manifest.files || typeof manifest.files !== 'object' || Array.isArray(manifest.files)) throw new Error('Release bundle manifest missing files inventory.');
if (expectedProfile && manifest.profile !== expectedProfile) throw new Error('Release bundle profile mismatch.');
if (!Array.isArray(manifest.components) || !manifest.components.length) throw new Error('Release bundle manifest missing components.');
const compManifest = readRegularJsonSync(path.join(resolvedBundle, 'components.manifest.json'));
const expectedClosure = resolveClosureIds(compManifest, { profileName: manifest.profile || null, ids: manifest.components });
const actualSorted = [...manifest.components].sort();
if (actualSorted.length !== expectedClosure.length || !actualSorted.every((c, i) => c === expectedClosure[i])) throw new Error('Release bundle component list does not match closure.');
if (manifest.profile) {
  const baseIds = resolveClosureIds(compManifest, { profileName: manifest.profile, ids: null });
  const actualSet = new Set(manifest.components);
  for (const reqId of baseIds) { if (!actualSet.has(reqId)) throw new Error('Release bundle missing profile component: ' + reqId); }
}
const expectedHashes = new Map();
for (const [rawKey, rawHash] of Object.entries(manifest.files)) {
  const rel = assertSafeRelKey(rawKey);
  if (typeof rawHash !== 'string' || !HEX_SHA256_RE.test(rawHash)) throw new Error('Invalid SHA-256 digest in bundle manifest for ' + rel);
  expectedHashes.set(rel, rawHash);
}
if (expectedHashes.size === 0 || manifest.fileCount !== expectedHashes.size) throw new Error('Release bundle manifest fileCount mismatch.');
const nmPath = path.join(resolvedBundle, 'node_modules');
const nmStat = fs.lstatSync(nmPath, { throwIfNoEntry: false });
if (nmStat?.isSymbolicLink()) throw new Error('Refusing symbolic link at node_modules.');
if (manifest.includesNodeModules === true) {
  if (!nmStat) throw new Error('Bundle missing node_modules.');
  if (computeNodeModulesDigest(resolvedBundle) !== manifest.nodeModulesDigest) throw new Error('Release bundle node_modules digest mismatch.');
} else if (nmStat) throw new Error('Unexpected node_modules in bundle.');
const actualFiles = collectDeterministicFilesSync(resolvedBundle, { skipRootDirs: new Set(['node_modules']), skipRootFiles: new Set(['bundle.manifest.json', 'bundle.manifest.sig.json']) });
const expectedKeys = [...expectedHashes.keys()].sort();
const actualKeys = Object.keys(actualFiles).sort();
if (expectedKeys.length !== actualKeys.length || !expectedKeys.every((k, i) => k === actualKeys[i])) throw new Error('Release bundle file inventory mismatch.');
for (const rel of expectedKeys) {
  if (actualFiles[rel] !== expectedHashes.get(rel)) throw new Error('Release bundle SHA-256 verification failed for ' + rel);
}
const rpmDoc = readRegularJsonSync(path.join(resolvedBundle, 'rpm.json'));
if (rpmDoc?.manifestHash !== manifest.rpmManifestHash) throw new Error('Release bundle rpm.json manifestHash mismatch.');
console.log(JSON.stringify({ bundleDir: resolvedBundle, profile: manifest.profile ?? null, version: manifest.version, components: manifest.components, rootPlugins: manifest.rootPlugins || [], extensions: manifest.extensions || [], mandatoryInspectors: manifest.mandatoryInspectors || [], rpmManifestHash: manifest.rpmManifestHash, fileCount: manifest.fileCount, includesNodeModules: Boolean(manifest.includesNodeModules), verifiedSignature: Boolean(pubkeyPath), algorithm: sigDoc?.algorithm ?? null }));
'@
    $standaloneUnsigned=if([string]::IsNullOrWhiteSpace($PubKey) -and $AllowUnsignedLocal -and $sourceKind -ne 'url'){'1'}else{'0'}
    $verifyOut=(& $nodeExe --input-type=module -e $standaloneVerify $stageBundle $Profile $PubKey $standaloneUnsigned | Out-String)
    if($LASTEXITCODE -ne 0){throw 'Release bundle verification failed.'}
  }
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
  if($originExplicit){$instParams['Origin']=$Origin}
  if($ExtraWorkspace.Count -gt 0){$instParams['ExtraWorkspace']=$ExtraWorkspace}
  if($Mode -eq 'docker'){
    if($PSBoundParameters.ContainsKey('Image')){$instParams['Image']=$Image}
    if($PSBoundParameters.ContainsKey('Context')){$instParams['Context']=$Context}
    if($PSBoundParameters.ContainsKey('AllowOutbound')){$instParams['AllowOutbound']=[bool]$AllowOutbound}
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
