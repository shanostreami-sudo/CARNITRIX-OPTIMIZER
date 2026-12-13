<#
SHANO OPTIMIZER - Manual update-public-key migration (v1.0.6 -> v1.0.7)
Purpose:
  Safely replace ONLY update-public.pem in an existing SHANO OPTIMIZER install
  so v1.0.6 clients can verify v1.0.7 manifests signed by the new update key.

Security rules:
  - Requires an independently verified SHA-256 fingerprint (ExpectedSha256).
  - Downloads the public key only over HTTPS (or uses an explicit offline file for testing).
  - Verifies downloaded key hash + PEM format before replacing anything.
  - Backs up existing update-public.pem before replacement.
  - Never accesses/displays/copies/distributes any private key.
  - Does NOT download/execute updater/packages and does NOT disable manifest/ZIP verification.

Usage (online):
  powershell -ExecutionPolicy Bypass -File scripts\migrate-update-key-v106-to-v107.ps1 `
    -InstallDir "C:\Path\To\SHANO OPTIMIZER" `
    -PublicKeyUrl "https://pub-47aed183f10846d1a5b3ae9e9f56ff6c.r2.dev/update-public.pem" `
    -ExpectedSha256 "<INDEPENDENTLY_VERIFIED_SHA256>"

Optional post-check only (reads manifest, does not download ZIP/updater):
  -VerifyManifestUrl "https://pub-47aed183f10846d1a5b3ae9e9f56ff6c.r2.dev/latest.json"
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$InstallDir,
  [string]$PublicKeyUrl = "",
  [string]$PublicKeyPath = "", # Offline/testing only; requires explicit path and same hash verification.
  [Parameter(Mandatory = $true)][string]$ExpectedSha256,
  [string]$VerifyManifestUrl = "https://pub-47aed183f10846d1a5b3ae9e9f56ff6c.r2.dev/latest.json",
  [switch]$SkipManifestVerification
)

$ErrorActionPreference = 'Stop'

function Write-Info([string]$m) { Write-Host "[INFO] $m" -ForegroundColor Cyan }
function Write-Ok([string]$m)   { Write-Host "[OK]   $m" -ForegroundColor Green }
function Write-Warn([string]$m) { Write-Host "[WARN] $m" -ForegroundColor Yellow }
function Fail([string]$m) { Write-Host "[FAIL] $m" -ForegroundColor Red; exit 1 }

function Normalize-Sha256([string]$value) {
  if ([string]::IsNullOrWhiteSpace($value)) { return "" }
  $hex = ($value.Trim().ToLowerInvariant() -replace '[^0-9a-f]', '')
  if ($hex.Length -ne 64) { return "" }
  return $hex
}

function Get-Sha256Hex([string]$path) {
  return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-HttpsUrl([string]$url, [string]$name) {
  if ([string]::IsNullOrWhiteSpace($url)) { Fail "$name is required." }
  $uri = $null
  if (-not [Uri]::TryCreate($url.Trim(), [UriKind]::Absolute, [ref]$uri)) { Fail "$name is not a valid absolute URL: $url" }
  if ($uri.Scheme -ne [Uri]::UriSchemeHttps) { Fail "$name must use HTTPS. Refusing non-HTTPS URL: $url" }
  return $uri
}

function Assert-PublicKeyPem([string]$path) {
  $text = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
  if ([string]::IsNullOrWhiteSpace($text)) { Fail "Downloaded public key is empty." }
  if ($text -notmatch '-----BEGIN PUBLIC KEY-----' -or $text -notmatch '-----END PUBLIC KEY-----') {
    Fail "Downloaded file does not look like an RSA PUBLIC KEY PEM."
  }
  # Parse check (no private key handling). This validates format before replacement.
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
  $base64 = ($text -replace '-----BEGIN PUBLIC KEY-----','' -replace '-----END PUBLIC KEY-----','' -replace '\s','')
  if ([string]::IsNullOrWhiteSpace($base64)) { Fail "Public key PEM body is empty." }
  try { [void][Convert]::FromBase64String($base64) } catch { Fail "Public key PEM body is not valid Base64." }
  # RSA PEM parse check (best-effort, cross-compatible). Hash verification is the primary trust gate.
  try {
    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
      $importPem = $rsa.GetType().GetMethod('ImportFromPem', [Type[]]@([string]))
      if ($null -ne $importPem) {
        $importPem.Invoke($rsa, @($text)) | Out-Null
      } else {
        # Windows PowerShell 5.1 / .NET Framework: ImportFromPem unavailable; format+base64+hash already verified.
        Write-Warn "RSA.ImportFromPem() not available on this PowerShell runtime; skipped runtime parse (hash+PEM format checks passed)."
      }
    } finally { $rsa.Dispose() }
  } catch {
    Fail "Public key PEM could not be parsed as an RSA public key."
  }
  return $text
}

function Test-IsWritable([string]$dir) {
  $probe = Join-Path $dir ("._shano_write_test_" + [Guid]::NewGuid().ToString('N') + ".tmp")
  try {
    [IO.File]::WriteAllText($probe, "test", [Text.UTF8Encoding]::new($false))
    Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
    return $true
  } catch {
    try { if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue } } catch {}
    return $false
  }
}

function Get-ManifestJson([string]$url) {
  $uri = Assert-HttpsUrl $url "VerifyManifestUrl"
  $resp = Invoke-WebRequest -Uri $uri.AbsoluteUri -UseBasicParsing -ErrorAction Stop
  $content = $resp.Content
  if ($null -eq $content) { Fail "Manifest download returned empty content." }
  $clean = $content.TrimStart([char]0xFEFF)
  try { return $clean | ConvertFrom-Json -ErrorAction Stop } catch { Fail "Manifest is not valid JSON." }
}

function Verify-ManifestSignature([string]$manifestUrl, [string]$publicKeyPemPath) {
  $manifest = Get-ManifestJson $manifestUrl
  foreach ($name in @('latestVersion','downloadUrl','sha256','signature','releaseDate','minSupportedVersion','mandatory')) {
    if ($null -eq $manifest.PSObject.Properties[$name]) { Fail "Manifest is missing required field: $name" }
  }
  $latestVersion = [string]$manifest.latestVersion
  $downloadUrl = [string]$manifest.downloadUrl
  $sha256 = [string]$manifest.sha256
  $signature = [string]$manifest.signature
  $releaseDate = [string]$manifest.releaseDate
  $minSupportedVersion = [string]$manifest.minSupportedVersion
  $mandatory = [bool]$manifest.mandatory

  if ([string]::IsNullOrWhiteSpace($latestVersion)) { Fail "Manifest latestVersion is empty." }
  if ([string]::IsNullOrWhiteSpace($downloadUrl)) { Fail "Manifest downloadUrl is empty." }
  $null = Assert-HttpsUrl $downloadUrl "Manifest downloadUrl"
  if ([string]::IsNullOrWhiteSpace($sha256)) { Fail "Manifest sha256 is empty." }
  if ([string]::IsNullOrWhiteSpace($signature)) { Fail "Manifest signature is empty." }

  $payload = [string]::Join('|', $latestVersion.Trim(), $downloadUrl.Trim(), $sha256.Trim().ToLowerInvariant(), $releaseDate.Trim(), ($(if ($mandatory) { 'true' } else { 'false' })), $minSupportedVersion.Trim())
  $pubPem = Get-Content -LiteralPath $publicKeyPemPath -Raw -ErrorAction Stop
  $data = [System.Text.Encoding]::UTF8.GetBytes($payload)
  $sigBytes = [Convert]::FromBase64String($signature.Trim())

  $ok = $null
  $rsa = [System.Security.Cryptography.RSA]::Create()
  try {
    $importPem = $rsa.GetType().GetMethod('ImportFromPem', [Type[]]@([string]))
    if ($null -ne $importPem) {
      $importPem.Invoke($rsa, @($pubPem)) | Out-Null
      $ok = $rsa.VerifyData($data, $sigBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
  } finally {
    $rsa.Dispose()
  }

  if ($null -eq $ok) {
    # Fallback for Windows PowerShell 5.1 / .NET Framework where ImportFromPem is unavailable.
    $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($null -eq $dotnet) { throw "Cannot verify manifest signature on this PowerShell runtime (RSA.ImportFromPem unavailable, dotnet not found)." }
    $tmpd = Join-Path ([IO.Path]::GetTempPath()) ("ShanoSigCheck_" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpd -Force | Out-Null
    try {
      @'
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>
'@ | Set-Content -LiteralPath (Join-Path $tmpd 't.csproj') -Encoding UTF8
      @'
using System.Security.Cryptography;
using System.Text;
var pub = File.ReadAllText(args[0]);
var payload = File.ReadAllText(args[1]);
var sig = Convert.FromBase64String(File.ReadAllText(args[2]).Trim());
using var rsa = RSA.Create();
rsa.ImportFromPem(pub);
Console.WriteLine(rsa.VerifyData(Encoding.UTF8.GetBytes(payload), sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) ? "True" : "False");
'@ | Set-Content -LiteralPath (Join-Path $tmpd 'Program.cs') -Encoding UTF8
      $payloadPath = Join-Path $tmpd 'payload.txt'
      $sigPath = Join-Path $tmpd 'sig.txt'
      [IO.File]::WriteAllText($payloadPath, $payload, [Text.UTF8Encoding]::new($false))
      [IO.File]::WriteAllText($sigPath, $signature.Trim(), [Text.UTF8Encoding]::new($false))
      $out = & dotnet run --project (Join-Path $tmpd 't.csproj') -- $publicKeyPemPath $payloadPath $sigPath 2>&1 | Select-Object -Last 1
      if ($LASTEXITCODE -ne 0) { throw "dotnet signature verification fallback failed: $out" }
      $ok = ([string]$out).Trim().Equals('True', [System.StringComparison]::OrdinalIgnoreCase)
    } finally {
      try { Remove-Item -LiteralPath $tmpd -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    }
  }

  return [pscustomobject]@{
    LatestVersion = $latestVersion
    DownloadUrl = $downloadUrl
    Sha256 = $sha256.Trim().ToLowerInvariant()
    SignatureValid = [bool]$ok
  }
}

# ----------------------------
# Validate inputs
# ----------------------------
$expected = Normalize-Sha256 $ExpectedSha256
if ([string]::IsNullOrWhiteSpace($expected)) {
  Fail "ExpectedSha256 must be a 64-character SHA-256 hex string (independently verified)."
}

if ([string]::IsNullOrWhiteSpace($PublicKeyUrl) -and [string]::IsNullOrWhiteSpace($PublicKeyPath)) {
  Fail "Provide -PublicKeyUrl (HTTPS, official source) or -PublicKeyPath (offline/testing only)."
}
if (-not [string]::IsNullOrWhiteSpace($PublicKeyUrl) -and -not [string]::IsNullOrWhiteSpace($PublicKeyPath)) {
  Fail "Use either -PublicKeyUrl or -PublicKeyPath, not both."
}

$install = $null
try { $install = (Resolve-Path -LiteralPath $InstallDir -ErrorAction Stop).Path } catch { Fail "InstallDir not found: $InstallDir" }

$appExe = Join-Path $install 'ShanoOptimizer.exe'
$keyPath = Join-Path $install 'update-public.pem'
$configPath = Join-Path $install 'update-config.json'

if (-not (Test-Path -LiteralPath $appExe)) { Fail "ShanoOptimizer.exe not found in InstallDir. Refusing to modify: $install" }
if (-not (Test-Path -LiteralPath $keyPath)) { Fail "update-public.pem not found in InstallDir. Refusing to modify: $install" }
if (-not (Test-Path -LiteralPath $configPath)) { Write-Warn "update-config.json not found in InstallDir (continuing; manifest URL verification may be skipped if not provided)." }

if (-not (Test-IsWritable $install)) {
  Fail "InstallDir is not writable: $install. Run PowerShell as Administrator or use a writable install copy."
}

$currentHash = Get-Sha256Hex $keyPath
Write-Info "InstallDir: $install"
Write-Info "Current update-public.pem SHA-256: $currentHash"
Write-Info "Expected new update-public.pem SHA-256: $expected"

if ($currentHash -eq $expected) {
  Write-Ok "Installed update-public.pem already matches the expected SHA-256. No change needed."
  if (-not $SkipManifestVerification) {
    try {
      $m = Verify-ManifestSignature -manifestUrl $VerifyManifestUrl -publicKeyPemPath $keyPath
      if ($m.SignatureValid) { Write-Ok "Manifest signature verifies with installed key (latestVersion=$($m.LatestVersion))." } else { Write-Warn "Manifest signature does NOT verify with installed key (latestVersion=$($m.LatestVersion))." }
    } catch { Write-Warn "Manifest verification skipped/failed: $($_.Exception.Message)" }
  }
  exit 0
}

# ----------------------------
# Obtain official new public key (HTTPS transport) / offline explicit path
# ----------------------------
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("ShanoKeyMigration_" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$downloadedPath = Join-Path $tempRoot 'update-public.pem'

try {
  if (-not [string]::IsNullOrWhiteSpace($PublicKeyUrl)) {
    $uri = Assert-HttpsUrl $PublicKeyUrl "PublicKeyUrl"
    Write-Info "Downloading official public key over HTTPS (transport only): $($uri.AbsoluteUri)"
    $resp = Invoke-WebRequest -Uri $uri.AbsoluteUri -OutFile $downloadedPath -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop
    # If a redirect was returned (should not with MaximumRedirection 0), fail closed.
    if ($resp.StatusCode -ge 300 -and $resp.StatusCode -lt 400) { Fail "PublicKeyUrl returned a redirect. Use the final official HTTPS URL directly." }
  } else {
    $src = $null
    try { $src = (Resolve-Path -LiteralPath $PublicKeyPath -ErrorAction Stop).Path } catch { Fail "PublicKeyPath not found: $PublicKeyPath" }
    Write-Warn "Using offline PublicKeyPath (testing/airgapped mode). Hash verification is still required: $src"
    Copy-Item -LiteralPath $src -Destination $downloadedPath -Force -ErrorAction Stop
  }

  if (-not (Test-Path -LiteralPath $downloadedPath)) { Fail "Public key download/copy failed (no file produced)." }

  $downloadedHash = Get-Sha256Hex $downloadedPath
  Write-Info "Downloaded public key SHA-256: $downloadedHash"

  # Verify hash BEFORE replacement.
  if ($downloadedHash -ne $expected) {
    Fail "SHA-256 mismatch. Downloaded key does NOT match the independently verified fingerprint. No files were changed."
  }
  Write-Ok "Downloaded key SHA-256 matches the independently verified fingerprint."

  # Verify PEM format BEFORE replacement.
  [void](Assert-PublicKeyPem $downloadedPath)
  Write-Ok "Downloaded key PEM format/parsing check passed."

  # ----------------------------
  # Backup existing key
  # ----------------------------
  $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
  $backupPath = Join-Path $install ("update-public.pem.bak_$timestamp")
  Copy-Item -LiteralPath $keyPath -Destination $backupPath -Force -ErrorAction Stop
  if (-not (Test-Path -LiteralPath $backupPath)) { Fail "Backup creation failed. No replacement performed." }
  $backupHash = Get-Sha256Hex $backupPath
  if ($backupHash -ne $currentHash) {
    Fail "Backup hash mismatch after copy. No replacement performed. Backup: $backupPath"
  }
  Write-Ok "Backup created: $backupPath"
  Write-Info "Backup SHA-256: $backupHash"

  # ----------------------------
  # Replace ONLY update-public.pem
  # ----------------------------
  $tempTarget = Join-Path $install ("update-public.pem.new_" + [Guid]::NewGuid().ToString('N') + ".tmp")
  Copy-Item -LiteralPath $downloadedPath -Destination $tempTarget -Force -ErrorAction Stop
  $tempHash = Get-Sha256Hex $tempTarget
  if ($tempHash -ne $expected) {
    try { Remove-Item -LiteralPath $tempTarget -Force -ErrorAction SilentlyContinue } catch {}
    Fail "Staged key hash mismatch. No replacement performed."
  }

  # Replace target file (single-file change).
  Move-Item -LiteralPath $tempTarget -Destination $keyPath -Force -ErrorAction Stop

  $finalHash = Get-Sha256Hex $keyPath
  if ($finalHash -ne $expected) {
    Write-Warn "Post-replacement hash mismatch. Attempting rollback from backup."
    try {
      Copy-Item -LiteralPath $backupPath -Destination $keyPath -Force -ErrorAction Stop
      $rolled = Get-Sha256Hex $keyPath
      if ($rolled -eq $currentHash) { Fail "Replacement failed verification; original key restored from backup." }
      Fail "Replacement failed verification and rollback did not restore the expected original key. Backup: $backupPath"
    } catch {
      Fail "Replacement failed verification and rollback failed: $($_.Exception.Message). Backup: $backupPath"
    }
  }

  Write-Ok "update-public.pem replaced successfully."
  Write-Info "New installed update-public.pem SHA-256: $finalHash"
  Write-Info "Only file changed: $keyPath"
  Write-Info "Backup retained: $backupPath"

  # ----------------------------
  # Optional post-migration manifest verification (read-only)
  # ----------------------------
  if (-not $SkipManifestVerification) {
    try {
      Write-Info "Verifying published manifest signature with installed key (read-only)..."
      $result = Verify-ManifestSignature -manifestUrl $VerifyManifestUrl -publicKeyPemPath $keyPath
      if ($result.SignatureValid) {
        Write-Ok "Manifest signature verifies with the installed key."
        Write-Info "Manifest latestVersion: $($result.LatestVersion)"
        Write-Info "Manifest downloadUrl:   $($result.DownloadUrl)"
        Write-Info "Manifest sha256:        $($result.Sha256)"
        Write-Ok "v1.0.6 install can cryptographically accept this manifest after key migration (subject to normal app update flow)."
      } else {
        Write-Warn "Manifest signature did NOT verify with the installed key. The app will reject this manifest."
        Write-Warn "Manifest latestVersion: $($result.LatestVersion)"
        Write-Warn "No other files were changed. Backup remains at: $backupPath"
        exit 2
      }
    } catch {
      Write-Warn "Manifest verification could not be completed: $($_.Exception.Message)"
      Write-Warn "Key replacement succeeded locally, but remote manifest verification was not confirmed."
      Write-Warn "You can rerun with -VerifyManifestUrl <official HTTPS manifest URL> or -SkipManifestVerification."
      exit 3
    }
  } else {
    Write-Warn "Manifest verification skipped by request (-SkipManifestVerification)."
  }

  Write-Ok "Migration completed successfully."
  exit 0
}
finally {
  try { if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue } } catch {}
}
