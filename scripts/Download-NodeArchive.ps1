# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of LoomWard and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
param([Parameter(Mandatory)][Uri]$Uri,[Parameter(Mandatory)][string]$Destination,[Parameter(Mandatory)][string]$Workspace,[string]$Proxy,[string]$BootstrapCurl)
$ErrorActionPreference='Stop'
. ([IO.Path]::Combine($PSScriptRoot, 'State-Safety.ps1'))
if($Uri.Scheme -cne 'https' -or $Uri.UserInfo){throw 'A trusted HTTPS distribution URL is required.'}
$choices=if($BootstrapCurl){@($BootstrapCurl)}else{
  $programFiles=[Environment]::GetFolderPath('ProgramFiles')
  @((Join-Path $programFiles 'Git\mingw64\bin\curl.exe'), (Join-Path $programFiles 'curl\bin\curl.exe'), (Join-Path ([Environment]::SystemDirectory) 'curl.exe'))
}
# Network requests must not use TLS to a proxy whose group curl cannot constrain.
if(-not $Proxy) {
  $systemProxy=[Net.WebRequest]::DefaultWebProxy
  if($systemProxy -and -not $systemProxy.IsBypassed($Uri)){
    $candidateProxy=$systemProxy.GetProxy($Uri)
    if($candidateProxy -and $candidateProxy.AbsoluteUri -cne $Uri.AbsoluteUri){ $Proxy=$candidateProxy.AbsoluteUri }
  }
}
$route=@('--noproxy','*')
if($Proxy) {
  $proxyUri=[Uri]$Proxy
  if(-not $proxyUri.IsAbsoluteUri -or $proxyUri.Scheme -cne 'http' -or $proxyUri.UserInfo){throw 'Use a trusted HTTP CONNECT proxy without credentials in its URL, a direct route, or -NodeArchive.'}
  $route=@('--proxy',$proxyUri.AbsoluteUri,'--noproxy','no-bypass.invalid')
}
$clean=@('OPENSSL_CONF','OPENSSL_MODULES','OPENSSL_ENGINES','SSLKEYLOGFILE','CURL_SSL_BACKEND','CURL_CA_BUNDLE','SSL_CERT_FILE','SSL_CERT_DIR')
$saved=@{}
$lastError=$null
try {
  foreach($name in $clean){$saved[$name]=[Environment]::GetEnvironmentVariable($name);[Environment]::SetEnvironmentVariable($name,$null,'Process')}
  foreach($candidate in $choices){
    if(-not [IO.Path]::IsPathRooted($candidate) -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)){continue}
    try { $curl=Assert-TrustedBinary $candidate $Workspace } catch { if($BootstrapCurl){throw};continue }
    $curlDir=Split-Path -Parent $curl
    Push-Location $curlDir
    try {
      $version=(& $curl --disable --version | Select-Object -First 1)
      if($version -notmatch '\bOpenSSL/(\d+)\.(\d+)'){continue}
      $sslMajor=[int]$Matches[1]; $sslMinor=[int]$Matches[2]
      if($sslMajor -lt 3 -or ($sslMajor -eq 3 -and $sslMinor -lt 5)){
        if($BootstrapCurl){throw "Specified curl uses OpenSSL $sslMajor.$sslMinor; OpenSSL 3.5+ with X25519MLKEM768 is required."}
        continue
      }
      $caArgs=@()
      if($version -match '\bcurl\s+(\d+)\.(\d+)'){
        $curlMajor=[int]$Matches[1]; $curlMinor=[int]$Matches[2]
        if($curlMajor -gt 8 -or ($curlMajor -eq 8 -and $curlMinor -ge 2)){ $caArgs+=@('--ca-native') }
      }
      foreach($bundleCandidate in @((Join-Path $curlDir 'curl-ca-bundle.crt'), (Join-Path (Split-Path -Parent $curlDir) 'etc\ssl\certs\ca-bundle.crt'))){
        if(Test-Path -LiteralPath $bundleCandidate -PathType Leaf) {
          $bundle=Assert-PlainLocalPath $bundleCandidate
          Assert-WriteProtectedPath $bundle
          $caArgs+=@('--cacert',$bundle)
          break
        }
      }
      Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
      $code=& $curl --disable --silent --show-error --fail @caArgs --proto '=https' --tlsv1.3 --tls-max 1.3 --curves X25519MLKEM768 --max-time 300 @route --output $Destination --write-out '%{response_code}' -- $Uri.AbsoluteUri
      if($LASTEXITCODE -eq 0 -and $code -eq '200'){ return }
      $lastError='Official Node download failed. Check TLS 1.3 / X25519MLKEM768 and the CA trust store, or use -NodeArchive.'
      if($BootstrapCurl){throw $lastError}
    } catch {
      if($BootstrapCurl){throw}
      $lastError=$_.Exception.Message
    } finally { Pop-Location }
  }
  if($lastError){throw $lastError}
  throw 'No protected OpenSSL 3.5+ curl was found for X25519MLKEM768. Provide -BootstrapCurl with an absolute protected path, or -NodeArchive with the pinned official ZIP.'
} finally {
  foreach($name in $saved.Keys){[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')}
}
