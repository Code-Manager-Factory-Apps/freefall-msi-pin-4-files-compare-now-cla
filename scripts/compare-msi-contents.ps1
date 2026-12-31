[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SignedMsi,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$UpstreamMsiUrl,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$UpstreamSha256,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutJson,

    [Parameter(Mandatory = $false)]
    [string]$MirrorJson = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-FileSha256Lower {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Invoke-DownloadWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$DestPath,
        [int]$MaxAttempts = 3
    )
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            Write-Host "Downloading upstream MSI (attempt $attempt/$MaxAttempts): $Url"
            Invoke-WebRequest -Uri $Url -OutFile $DestPath -UseBasicParsing
            if ((Test-Path -LiteralPath $DestPath) -and ((Get-Item -LiteralPath $DestPath).Length -gt 0)) {
                return
            }
        } catch {
            Write-Warning "Download attempt $attempt failed: $($_.Exception.Message)"
            if ($attempt -eq $MaxAttempts) {
                throw
            }
            Start-Sleep -Seconds (2 * $attempt)
        }
    }
}

function Resolve-CanonicalPath {
    param([Parameter(Mandatory = $true)][string]$Path)

    $candidate = $Path
    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        if (-not ([System.Management.Automation.PSTypeName]'NativePathHelper').Type) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class NativePathHelper {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

    public static string GetLongPath(string path) {
        if (string.IsNullOrEmpty(path)) {
            return path;
        }
        uint required = GetLongPathNameW(path, null, 0);
        if (required == 0) {
            return path;
        }
        StringBuilder sb = new StringBuilder((int)required + 1);
        uint len = GetLongPathNameW(path, sb, (uint)sb.Capacity);
        if (len == 0) {
            return path;
        }
        return sb.ToString();
    }
}
"@
        }
        $candidate = [NativePathHelper]::GetLongPath($candidate)
    }

    $full = [System.IO.Path]::GetFullPath($candidate)
    if ($full.Length -gt 1 -and $full -notmatch '^[A-Za-z]:[\\/]$') {
        $full = $full.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    }
    return $full
}

function Invoke-MsiAdminExtract {
    param(
        [Parameter(Mandatory = $true)][string]$MsiPath,
        [Parameter(Mandatory = $true)][string]$TargetDir
    )
    if (-not (Test-Path -LiteralPath $TargetDir)) {
        New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
    }
    $resolvedMsi = Resolve-CanonicalPath -Path $MsiPath
    $resolvedTarget = Resolve-CanonicalPath -Path $TargetDir
    $args = @("/a", "`"$resolvedMsi`"", "/qn", "TARGETDIR=`"$resolvedTarget`"")
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $args -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "msiexec /a failed for '$resolvedMsi' with exit code $($proc.ExitCode)."
    }
}

function Get-ExtractedInventory {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$SourceContainerName
    )

    $expectedContainerLeaf = [System.IO.Path]::GetFileName($SourceContainerName)
    if ([string]::IsNullOrWhiteSpace($expectedContainerLeaf) -or $expectedContainerLeaf -notmatch '(?i)\.msi$') {
        throw "SourceContainerName must be an .msi filename; got '$SourceContainerName'."
    }

    $canonicalRoot = Resolve-CanonicalPath -Path $RootDir
    if ($canonicalRoot.EndsWith([System.IO.Path]::DirectorySeparatorChar) -or $canonicalRoot.EndsWith([System.IO.Path]::AltDirectorySeparatorChar)) {
        $expectedPrefix = $canonicalRoot
    } else {
        $expectedPrefix = $canonicalRoot + [System.IO.Path]::DirectorySeparatorChar
    }
    $prefixCmp = if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        [System.StringComparison]::OrdinalIgnoreCase
    } else {
        [System.StringComparison]::Ordinal
    }

    $map = [ordered]@{}
    $ignoredMsiContainers = New-Object 'System.Collections.Generic.List[string]'
    $files = @(Get-ChildItem -LiteralPath $canonicalRoot -File -Recurse -Force | Sort-Object FullName)
    foreach ($f in $files) {
        $canonicalFile = Resolve-CanonicalPath -Path $f.FullName
        if (-not $canonicalFile.StartsWith($expectedPrefix, $prefixCmp)) {
            throw "Extracted file path '$canonicalFile' does not start with canonical root prefix '$expectedPrefix'."
        }
        $rel = $canonicalFile.Substring($expectedPrefix.Length).Replace('\', '/').TrimStart('/')
        # msiexec /a copies only the extracted source .msi into the root of TARGETDIR;
        # exclude ONLY that exact source container at the extraction root (never nested or extra root MSIs).
        if ($rel.IndexOf('/') -lt 0 -and [string]::Equals($rel, $expectedContainerLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
            [void]$ignoredMsiContainers.Add($rel)
            continue
        }
        $map[$rel] = [ordered]@{
            path       = $rel
            full_path  = $canonicalFile
            size_bytes = [int64]$f.Length
            sha256     = (Get-FileSha256Lower -Path $canonicalFile)
        }
    }
    return [ordered]@{
        files                  = $map
        ignored_msi_containers = @($ignoredMsiContainers.ToArray())
    }
}

function Split-CsvRecordLine {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Line)

    $fields = New-Object 'System.Collections.Generic.List[string]'
    $len = $Line.Length
    $i = 0

    while ($true) {
        if ($i -lt $len -and $Line[$i] -eq '"') {
            $i++
            $sb = New-Object System.Text.StringBuilder
            $closed = $false
            while ($i -lt $len) {
                $ch = $Line[$i]
                if ($ch -eq '"') {
                    if (($i + 1) -lt $len -and $Line[$i + 1] -eq '"') {
                        [void]$sb.Append('"')
                        $i += 2
                    } else {
                        $closed = $true
                        $i++
                        break
                    }
                } else {
                    [void]$sb.Append($ch)
                    $i++
                }
            }
            if (-not $closed) {
                return [ordered]@{
                    ok     = $false
                    fields = @()
                    error  = "Unclosed quoted field in CSV line."
                }
            }
            [void]$fields.Add($sb.ToString())
            if ($i -lt $len) {
                if ($Line[$i] -eq ',') {
                    $i++
                    if ($i -eq $len) {
                        [void]$fields.Add('')
                        break
                    }
                    continue
                }
                return [ordered]@{
                    ok     = $false
                    fields = @()
                    error  = "Trailing characters after closing quote at index $i."
                }
            }
            break
        } else {
            $sb = New-Object System.Text.StringBuilder
            $hitComma = $false
            while ($i -lt $len) {
                $ch = $Line[$i]
                if ($ch -eq '"') {
                    return [ordered]@{
                        ok     = $false
                        fields = @()
                        error  = "Unexpected quote in unquoted CSV field at index $i."
                    }
                }
                if ($ch -eq ',') {
                    $hitComma = $true
                    $i++
                    break
                }
                [void]$sb.Append($ch)
                $i++
            }
            [void]$fields.Add($sb.ToString())
            if ($hitComma) {
                if ($i -eq $len) {
                    [void]$fields.Add('')
                    break
                }
                continue
            }
            break
        }
    }

    return [ordered]@{
        ok     = $true
        fields = @($fields.ToArray())
        error  = ''
    }
}

function Read-DistInfoRecordCsv {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
    $content = $null
    try {
        $content = [System.IO.File]::ReadAllText($FilePath, $utf8Strict)
    } catch {
        return [ordered]@{
            ok    = $false
            rows  = @()
            error = "Failed to read '$FilePath' as UTF-8: $($_.Exception.Message)"
        }
    }

    if ([string]::IsNullOrWhiteSpace($content)) {
        return [ordered]@{
            ok    = $false
            rows  = @()
            error = "RECORD CSV file '$FilePath' is empty."
        }
    }

    $rawLines = @($content -split "\r\n|\n|\r")
    $lastIdx = $rawLines.Count - 1
    while ($lastIdx -ge 0 -and [string]::IsNullOrWhiteSpace($rawLines[$lastIdx])) {
        $lastIdx--
    }
    if ($lastIdx -lt 0) {
        return [ordered]@{
            ok    = $false
            rows  = @()
            error = "RECORD CSV file '$FilePath' has zero data rows."
        }
    }

    $rows = New-Object 'System.Collections.Generic.List[object]'
    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    for ($idx = 0; $idx -le $lastIdx; $idx++) {
        $lineNum = $idx + 1
        $parsed = Split-CsvRecordLine -Line $rawLines[$idx]
        if (-not $parsed.ok) {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV parse error in '$FilePath' at line ${lineNum}: $($parsed.error)"
            }
        }
        if ($parsed.fields.Count -ne 3) {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV line $lineNum in '$FilePath' has $($parsed.fields.Count) field(s); expected 3 (path,hash,size)."
            }
        }

        $recPath = $parsed.fields[0]
        $recHash = $parsed.fields[1]
        $recSize = $parsed.fields[2]

        if ([string]::IsNullOrEmpty($recPath)) {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV line $lineNum in '$FilePath' has an empty path."
            }
        }
        if (-not $seenPaths.Add($recPath)) {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV line $lineNum in '$FilePath' has duplicate path '$recPath'."
            }
        }
        if ($recHash -ne '' -and $recHash -cnotmatch '^[A-Za-z0-9_-]+=[A-Za-z0-9_-]+$') {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV line $lineNum in '$FilePath' has invalid hash '$recHash' for path '$recPath'."
            }
        }
        if ($recSize -ne '' -and $recSize -cnotmatch '^\d+$') {
            return [ordered]@{
                ok    = $false
                rows  = @()
                error = "RECORD CSV line $lineNum in '$FilePath' has invalid size '$recSize' for path '$recPath'."
            }
        }

        [void]$rows.Add([ordered]@{
            path = $recPath
            hash = $recHash
            size = $recSize
        })
    }

    return [ordered]@{
        ok    = $true
        rows  = @($rows.ToArray())
        error = ''
    }
}

function Compare-DistInfoRecord {
    param(
        [Parameter(Mandatory = $true)][string]$RelPath,
        [Parameter(Mandatory = $true)][string]$UpstreamPath,
        [Parameter(Mandatory = $true)][string]$SignedPath
    )

    $up = Read-DistInfoRecordCsv -FilePath $UpstreamPath
    if (-not $up.ok) {
        return [ordered]@{
            allowed         = $false
            reason          = "Upstream RECORD parse failed: $($up.error)"
            entry_count     = 0
            changed_entries = @()
        }
    }

    $sig = Read-DistInfoRecordCsv -FilePath $SignedPath
    if (-not $sig.ok) {
        return [ordered]@{
            allowed         = $false
            reason          = "Signed RECORD parse failed: $($sig.error)"
            entry_count     = 0
            changed_entries = @()
        }
    }

    $upMap = New-Object 'System.Collections.Generic.Dictionary[string, object]' ([System.StringComparer]::Ordinal)
    foreach ($r in $up.rows) {
        $upMap[$r.path] = $r
    }
    $sigMap = New-Object 'System.Collections.Generic.Dictionary[string, object]' ([System.StringComparer]::Ordinal)
    foreach ($r in $sig.rows) {
        $sigMap[$r.path] = $r
    }

    $added = @($sig.rows | Where-Object { -not $upMap.ContainsKey($_.path) } | ForEach-Object { $_.path })
    $removed = @($up.rows | Where-Object { -not $sigMap.ContainsKey($_.path) } | ForEach-Object { $_.path })
    if ($added.Count -gt 0 -or $removed.Count -gt 0) {
        return [ordered]@{
            allowed         = $false
            reason          = "RECORD path set mismatch for '$RelPath': added=$($added.Count) [$($added -join ', ')], removed=$($removed.Count) [$($removed -join ', ')]."
            entry_count     = $up.rows.Count
            changed_entries = @()
        }
    }

    $changedEntries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $up.rows) {
        $sr = $sigMap[$r.path]
        if (($r.hash -cne $sr.hash) -or ($r.size -cne $sr.size)) {
            [void]$changedEntries.Add([ordered]@{
                record_file   = $RelPath
                path          = $r.path
                upstream_hash = $r.hash
                signed_hash   = $sr.hash
                upstream_size = $r.size
                signed_size   = $sr.size
            })
        }
    }

    return [ordered]@{
        allowed         = $true
        reason          = "RECORD metadata-only diff ($($changedEntries.Count) of $($up.rows.Count) entries changed hash/size; path set identical)."
        entry_count     = $up.rows.Count
        changed_entries = @($changedEntries.ToArray())
    }
}

if (-not (Test-Path -LiteralPath $SignedMsi)) {
    throw "SignedMsi does not exist: $SignedMsi"
}

$signedMsiResolved = Resolve-CanonicalPath -Path $SignedMsi
$expectedUpstreamSha = $UpstreamSha256.ToLowerInvariant()
$workDir = Join-Path $env:TEMP ("msi-compare-" + [System.Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
    $upstreamMsiPath = Join-Path $workDir "upstream.msi"
    $upstreamExtractDir = Join-Path $workDir "upstream-extracted"
    $signedExtractDir = Join-Path $workDir "signed-extracted"

    Invoke-DownloadWithRetry -Url $UpstreamMsiUrl -DestPath $upstreamMsiPath
    $actualUpstreamSha = Get-FileSha256Lower -Path $upstreamMsiPath
    if ($actualUpstreamSha -ne $expectedUpstreamSha) {
        throw "Upstream MSI SHA-256 mismatch! Expected '$expectedUpstreamSha', got '$actualUpstreamSha'."
    }

    Write-Host "Extracting upstream MSI..."
    Invoke-MsiAdminExtract -MsiPath $upstreamMsiPath -TargetDir $upstreamExtractDir
    Write-Host "Extracting signed MSI..."
    Invoke-MsiAdminExtract -MsiPath $signedMsiResolved -TargetDir $signedExtractDir

    $upstreamContainerName = Split-Path -Leaf $upstreamMsiPath
    $signedContainerName = Split-Path -Leaf $signedMsiResolved
    $upstreamInventory = Get-ExtractedInventory -RootDir $upstreamExtractDir -SourceContainerName $upstreamContainerName
    $signedInventory = Get-ExtractedInventory -RootDir $signedExtractDir -SourceContainerName $signedContainerName
    $upstreamFiles = $upstreamInventory.files
    $signedFiles = $signedInventory.files
    $upstreamIgnoredMsi = @($upstreamInventory.ignored_msi_containers)
    $signedIgnoredMsi = @($signedInventory.ignored_msi_containers)

    if ($upstreamIgnoredMsi.Count -gt 0 -or $signedIgnoredMsi.Count -gt 0) {
        Write-Host "Ignored extraction-root MSI containers: upstream=[$($upstreamIgnoredMsi -join ', ')], signed=[$($signedIgnoredMsi -join ', ')]"
    }

    $addedFiles = @()
    $removedFiles = @()
    $identicalCount = 0
    $allowedDiffs = @()
    $unexpectedDiffs = @()
    $recordDiffs = @()

    foreach ($rel in $signedFiles.Keys) {
        if (-not $upstreamFiles.Contains($rel)) {
            $addedFiles += $rel
        }
    }

    foreach ($rel in $upstreamFiles.Keys) {
        if (-not $signedFiles.Contains($rel)) {
            $removedFiles += $rel
            continue
        }

        $upInfo = $upstreamFiles[$rel]
        $sigInfo = $signedFiles[$rel]
        if ($upInfo.sha256 -eq $sigInfo.sha256) {
            $identicalCount++
            continue
        }

        if ($rel -match '(?i)(^|/)[^/]+\.dist-info/RECORD$') {
            $recordCheck = Compare-DistInfoRecord -RelPath $rel -UpstreamPath $upInfo.full_path -SignedPath $sigInfo.full_path
            if ($recordCheck.allowed) {
                $allowedDiffs += [ordered]@{
                    path               = $rel
                    classification     = "dist_info_record_metadata_only"
                    reason             = $recordCheck.reason
                    upstream_sha256    = $upInfo.sha256
                    signed_sha256      = $sigInfo.sha256
                    entry_count        = $recordCheck.entry_count
                    changed_line_count = $recordCheck.changed_entries.Count
                }
                $recordDiffs += @($recordCheck.changed_entries)
                continue
            }
            $unexpectedDiffs += [ordered]@{
                path            = $rel
                reason          = $recordCheck.reason
                upstream_sha256 = $upInfo.sha256
                signed_sha256   = $sigInfo.sha256
            }
            continue
        }

        if ($rel -match '(?i)^PFiles64/Freefall/bin/(freefall-windows|freefall-brain|freefall)\.exe$') {
            $allowedDiffs += [ordered]@{
                path              = $rel
                classification    = "build_generated_executable"
                reason            = "Expected rebuild variance: PyInstaller brain archive / compiled launcher / intentionally Authenticode-signed client exe."
                upstream_sha256   = $upInfo.sha256
                signed_sha256     = $sigInfo.sha256
            }
            continue
        }

        $unexpectedDiffs += [ordered]@{
            path            = $rel
            reason          = "Unexpected content modification (upstream=$($upInfo.sha256), signed=$($sigInfo.sha256))."
            upstream_sha256 = $upInfo.sha256
            signed_sha256   = $sigInfo.sha256
        }
    }

    if ($recordDiffs.Count -gt 0) {
        $previewLimit = 40
        $previewCount = [Math]::Min($recordDiffs.Count, $previewLimit)
        Write-Host "Allowed dist-info/RECORD metadata-only diffs ($($recordDiffs.Count) changed line(s); previewing first $previewCount):"
        for ($idx = 0; $idx -lt $previewCount; $idx++) {
            $entry = $recordDiffs[$idx]
            Write-Host "  [$($entry.record_file)] $($entry.path): $($entry.upstream_hash) (size=$($entry.upstream_size)) -> $($entry.signed_hash) (size=$($entry.signed_size))"
        }
        if ($recordDiffs.Count -gt $previewLimit) {
            $remaining = $recordDiffs.Count - $previewLimit
            Write-Host "Remaining $remaining changed RECORD line(s) (full run log):"
            for ($idx = $previewLimit; $idx -lt $recordDiffs.Count; $idx++) {
                $entry = $recordDiffs[$idx]
                Write-Host "  [$($entry.record_file)] $($entry.path): $($entry.upstream_hash) (size=$($entry.upstream_size)) -> $($entry.signed_hash) (size=$($entry.signed_size))"
            }
        }
    }

    $passed = ($addedFiles.Count -eq 0 -and $removedFiles.Count -eq 0 -and $unexpectedDiffs.Count -eq 0)

    $report = [ordered]@{
        compared_at_utc         = (Get-Date).ToUniversalTime().ToString("o")
        status                  = if ($passed) { "PASS" } else { "FAIL" }
        signed_msi              = $signedMsiResolved
        upstream_msi_url        = $UpstreamMsiUrl
        upstream_sha256         = $actualUpstreamSha
        upstream_verified       = $true
        counts                  = [ordered]@{
            upstream_files                  = $upstreamFiles.Count
            signed_files                    = $signedFiles.Count
            identical                       = $identicalCount
            added                           = $addedFiles.Count
            removed                         = $removedFiles.Count
            allowed_diffs                   = $allowedDiffs.Count
            unexpected_diffs                = $unexpectedDiffs.Count
            record_diff_lines               = $recordDiffs.Count
            ignored_msi_containers_upstream = $upstreamIgnoredMsi.Count
            ignored_msi_containers_signed   = $signedIgnoredMsi.Count
        }
        ignored_msi_containers = [ordered]@{
            upstream = @($upstreamIgnoredMsi)
            signed   = @($signedIgnoredMsi)
        }
        added_files             = @($addedFiles)
        removed_files           = @($removedFiles)
        allowed_diffs           = @($allowedDiffs)
        record_diffs            = @($recordDiffs)
        unexpected_diffs        = @($unexpectedDiffs)
    }

    $reportJson = $report | ConvertTo-Json -Depth 8
    Write-Utf8NoBom -Path $OutJson -Content $reportJson
    if (-not [string]::IsNullOrWhiteSpace($MirrorJson)) {
        Write-Utf8NoBom -Path $MirrorJson -Content $reportJson
    }

    if (-not $passed) {
        Write-Host "MSI content comparison FAILED:"
        Write-Host "  Added ($($addedFiles.Count)): $($addedFiles -join ', ')"
        Write-Host "  Removed ($($removedFiles.Count)): $($removedFiles -join ', ')"
        foreach ($ud in $unexpectedDiffs) {
            Write-Host "  Unexpected diff [$($ud.path)]: $($ud.reason)"
        }
        exit 1
    }

    Write-Host "MSI content comparison PASSED: upstream=$($upstreamFiles.Count), signed=$($signedFiles.Count), identical=$identicalCount, allowed_diffs=$($allowedDiffs.Count), added=0, removed=0."
    exit 0
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
