<#
.SYNOPSIS
    Builds LabDeck and verifies PRD 7.4 resource budgets and smoke checks on Windows.
.DESCRIPTION
    Compatible with Windows PowerShell 5.1+ and PowerShell 7+.
    Measures binary size, gzipped frontend bundle size, cold start latency,
    smoke endpoints (/healthz and /), and idle WorkingSet64 memory usage.
#>

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Invoke-LocalHttpGet {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$TimeoutMs = 1000
    )

    $request = [System.Net.WebRequest]::CreateHttp($Url)
    $request.Method = "GET"
    $request.Proxy = $null
    $request.Timeout = $TimeoutMs
    $request.ReadWriteTimeout = $TimeoutMs

    try {
        $response = $request.GetResponse()
    }
    catch [System.Net.WebException] {
        if ($null -eq $_.Exception.Response) {
            throw
        }
        $response = $_.Exception.Response
    }

    try {
        $statusCode = [int]$response.StatusCode
        $stream = $response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream)
        try {
            $content = $reader.ReadToEnd()
        }
        finally {
            $reader.Dispose()
            $stream.Dispose()
        }
        return [PSCustomObject]@{
            StatusCode = $statusCode
            Content    = $content
        }
    }
    finally {
        $response.Dispose()
    }
}

function Ensure-ToolInPath {
    param(
        [Parameter(Mandatory = $true)][string]$CommandName,
        [Parameter(Mandatory = $true)][string[]]$CandidateDirs
    )

    if (Get-Command $CommandName -ErrorAction SilentlyContinue) {
        return
    }

    foreach ($dir in $CandidateDirs) {
        if ($dir -and (Test-Path $dir)) {
            $env:PATH = "$dir;$env:PATH"
            if (Get-Command $CommandName -ErrorAction SilentlyContinue) {
                return
            }
        }
    }

    throw "Required tool '$CommandName' was not found in PATH or standard install locations."
}

function Get-GzipByteCount {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    $rawBytes = [System.IO.File]::ReadAllBytes($FilePath)
    $memStream = New-Object System.IO.MemoryStream
    try {
        $gzipStream = New-Object System.IO.Compression.GZipStream(
            $memStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        try {
            $gzipStream.Write($rawBytes, 0, $rawBytes.Length)
        }
        finally {
            $gzipStream.Dispose()
        }
        return [int64]$memStream.Length
    }
    finally {
        $memStream.Dispose()
    }
}

function Get-BudgetStatus {
    param(
        [Parameter(Mandatory = $true)][double]$Measured,
        [Parameter(Mandatory = $true)][double]$Target,
        [Parameter(Mandatory = $true)][double]$HardLimit
    )

    if ($Measured -gt $HardLimit) {
        return "FAIL"
    }
    if ($Measured -gt $Target) {
        return "WARN"
    }
    return "PASS"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$hadCgoEnabled = Test-Path Env:CGO_ENABLED
$origCgoEnabled = if ($hadCgoEnabled) { $env:CGO_ENABLED } else { $null }
$hadListen = Test-Path Env:LABDECK_LISTEN
$origListen = if ($hadListen) { $env:LABDECK_LISTEN } else { $null }
$hadAuthHash = Test-Path Env:LABDECK_AUTH_PASSWORD_HASH
$origAuthHash = if ($hadAuthHash) { $env:LABDECK_AUTH_PASSWORD_HASH } else { $null }

$tempDir = $null
$proc = $null
$results = New-Object System.Collections.Generic.List[object]
$hardFailure = $false

Push-Location $repoRoot
try {
    Ensure-ToolInPath -CommandName "pnpm" -CandidateDirs @(
        (Join-Path $env:LOCALAPPDATA "pnpm\bin"),
        (Join-Path $env:LOCALAPPDATA "pnpm"),
        (Join-Path $env:APPDATA "npm")
    )
    Ensure-ToolInPath -CommandName "go" -CandidateDirs @(
        "C:\Program Files\Go\bin",
        "C:\Go\bin",
        (Join-Path $env:LOCALAPPDATA "Programs\Go\bin"),
        (Join-Path $env:USERPROFILE "go\bin")
    )

    Write-Host "==> Step 1: Building frontend (pnpm --dir web run build)" -ForegroundColor Cyan
    & pnpm --dir web run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build failed with exit code $LASTEXITCODE."
    }

    Write-Host "==> Step 2: Building stripped Go binary (labdeck.exe)" -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $binaryPath = Join-Path $repoRoot "labdeck.exe"
    & go build -trimpath -ldflags="-s -w" -o $binaryPath ./cmd/labdeck
    if ($LASTEXITCODE -ne 0) {
        throw "Go build failed with exit code $LASTEXITCODE."
    }

    Write-Host "==> Step 3: Measuring binary size" -ForegroundColor Cyan
    $binBytes = [int64](Get-Item $binaryPath).Length
    $binMB = $binBytes / 1MB
    $binStatus = Get-BudgetStatus -Measured $binBytes -Target (20 * 1MB) -HardLimit (40 * 1MB)
    if ($binStatus -eq "FAIL") { $hardFailure = $true }
    $results.Add([PSCustomObject]@{
        Metric     = "Binary Size"
        Measured   = ("{0:N2} MB ({1:N0} B)" -f $binMB, $binBytes)
        Target     = "< 20 MB"
        HardLimit  = "< 40 MB"
        Status     = $binStatus
    })

    Write-Host "==> Step 4: Measuring frontend gzipped bundle size" -ForegroundColor Cyan
    $assetsDir = Join-Path $repoRoot "web\dist\assets"
    if (-not (Test-Path $assetsDir)) {
        throw "Frontend assets directory not found: $assetsDir"
    }

    $assetFiles = @(Get-ChildItem -Path $assetsDir -Recurse -File | Where-Object {
        $_.Extension -eq ".js" -or $_.Extension -eq ".css"
    })
    if ($assetFiles.Count -eq 0) {
        throw "No .js or .css files found in $assetsDir"
    }

    [int64]$gzipTotalBytes = 0
    foreach ($asset in $assetFiles) {
        $gzBytes = Get-GzipByteCount -FilePath $asset.FullName
        $gzipTotalBytes += $gzBytes
    }
    $gzipKB = $gzipTotalBytes / 1KB
    $bundleStatus = Get-BudgetStatus -Measured $gzipTotalBytes -Target (150 * 1KB) -HardLimit (300 * 1KB)
    if ($bundleStatus -eq "FAIL") { $hardFailure = $true }
    $results.Add([PSCustomObject]@{
        Metric     = "Frontend Bundle (gzip)"
        Measured   = ("{0:N2} KB ({1:N0} B)" -f $gzipKB, $gzipTotalBytes)
        Target     = "< 150 KB"
        HardLimit  = "< 300 KB"
        Status     = $bundleStatus
    })

    Write-Host "==> Step 5: Cold start, smoke test & idle RSS check" -ForegroundColor Cyan
    $tempDir = Join-Path $env:TEMP ("labdeck-smoke-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    $smokeExe = Join-Path $tempDir "labdeck.exe"
    Copy-Item -Path $binaryPath -Destination $smokeExe -Force

    $env:LABDECK_LISTEN = "127.0.0.1:18080"

    $ephemeralPassword = "smoke-" + [guid]::NewGuid().ToString("N")
    $hashPsi = New-Object System.Diagnostics.ProcessStartInfo
    $hashPsi.FileName = $smokeExe
    $hashPsi.Arguments = "hash-password"
    $hashPsi.WorkingDirectory = $tempDir
    $hashPsi.UseShellExecute = $false
    $hashPsi.CreateNoWindow = $true
    $hashPsi.RedirectStandardInput = $true
    $hashPsi.RedirectStandardOutput = $true
    $hashPsi.RedirectStandardError = $true

    $hashProc = [System.Diagnostics.Process]::Start($hashPsi)
    try {
        $hashProc.StandardInput.WriteLine($ephemeralPassword)
        $hashProc.StandardInput.Close()
        $hashOut = $hashProc.StandardOutput.ReadToEnd()
        $hashErr = $hashProc.StandardError.ReadToEnd()
        $hashProc.WaitForExit()
        if ($hashProc.ExitCode -ne 0) {
            throw "labdeck.exe hash-password failed with exit code $($hashProc.ExitCode): $hashErr"
        }
        $env:LABDECK_AUTH_PASSWORD_HASH = $hashOut.Trim()
    }
    finally {
        $hashProc.Dispose()
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $smokeExe
    $psi.WorkingDirectory = $tempDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)

    $healthOk = $false
    $maxWaitMs = 5000
    while ($stopwatch.ElapsedMilliseconds -lt $maxWaitMs) {
        if ($proc.HasExited) {
            throw "labdeck.exe exited prematurely with code $($proc.ExitCode)."
        }

        try {
            $resp = Invoke-LocalHttpGet -Url "http://127.0.0.1:18080/healthz" -TimeoutMs 1000
            if ($resp.StatusCode -eq 200) {
                $payload = $resp.Content | ConvertFrom-Json
                if ($payload.status -eq "ok") {
                    $healthOk = $true
                    break
                }
            }
        }
        catch {
        }
        Start-Sleep -Milliseconds 25
    }
    $stopwatch.Stop()

    $coldStartMs = [math]::Round($stopwatch.Elapsed.TotalMilliseconds, 1)
    if (-not $healthOk) {
        $coldStatus = "FAIL"
        $hardFailure = $true
    }
    else {
        $coldStatus = Get-BudgetStatus -Measured $coldStartMs -Target 1000 -HardLimit 3000
        if ($coldStatus -eq "FAIL") { $hardFailure = $true }
    }
    $results.Add([PSCustomObject]@{
        Metric     = "Cold Start"
        Measured   = ("{0:N1} ms" -f $coldStartMs)
        Target     = "< 1,000 ms"
        HardLimit  = "< 3,000 ms"
        Status     = $coldStatus
    })

    $smokePass = $false
    $smokeDetail = "FAILED"
    if ($healthOk) {
        try {
            $rootResp = Invoke-LocalHttpGet -Url "http://127.0.0.1:18080/" -TimeoutMs 2000
            $apiResp = Invoke-LocalHttpGet -Url "http://127.0.0.1:18080/api/resources" -TimeoutMs 2000
            if ($rootResp.StatusCode -eq 200 -and ($rootResp.Content -match "LabDeck") -and $apiResp.StatusCode -eq 401) {
                $smokePass = $true
                $smokeDetail = "200 (/healthz & /) + 401 (/api/resources)"
            }
            else {
                $smokeDetail = "Unexpected responses (/ HTTP $($rootResp.StatusCode), /api/resources HTTP $($apiResp.StatusCode))"
            }
        }
        catch {
            $smokeDetail = $_.Exception.Message
        }
    }
    else {
        $smokeDetail = "/healthz failed"
    }

    if (-not $smokePass) { $hardFailure = $true }
    $results.Add([PSCustomObject]@{
        Metric     = "Smoke Test"
        Measured   = $smokeDetail
        Target     = "200 + HTML + 401 API"
        HardLimit  = "200 + HTML + 401 API"
        Status     = if ($smokePass) { "PASS" } else { "FAIL" }
    })

    Start-Sleep -Milliseconds 1000
    $proc.Refresh()
    if ($proc.HasExited) {
        throw "labdeck.exe exited unexpectedly before idle RSS measurement (exit code $($proc.ExitCode))."
    }
    $rssBytes = [int64]$proc.WorkingSet64
    $rssMB = $rssBytes / 1MB
    $rssStatus = Get-BudgetStatus -Measured $rssBytes -Target (50 * 1MB) -HardLimit (128 * 1MB)
    if ($rssStatus -eq "FAIL") { $hardFailure = $true }
    $results.Add([PSCustomObject]@{
        Metric     = "Idle RSS (WorkingSet64)"
        Measured   = ("{0:N2} MB ({1:N0} B)" -f $rssMB, $rssBytes)
        Target     = "< 50 MB"
        HardLimit  = "< 128 MB"
        Status     = $rssStatus
    })
}
finally {
    if ($proc -and -not $proc.HasExited) {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            $null = $proc.WaitForExit(3000)
        }
        catch {
        }
    }

    if ($tempDir -and (Test-Path $tempDir)) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($hadCgoEnabled) {
        $env:CGO_ENABLED = $origCgoEnabled
    }
    else {
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }

    if ($hadListen) {
        $env:LABDECK_LISTEN = $origListen
    }
    else {
        Remove-Item Env:LABDECK_LISTEN -ErrorAction SilentlyContinue
    }

    if ($hadAuthHash) {
        $env:LABDECK_AUTH_PASSWORD_HASH = $origAuthHash
    }
    else {
        Remove-Item Env:LABDECK_AUTH_PASSWORD_HASH -ErrorAction SilentlyContinue
    }

    Pop-Location
}

Write-Host ""
Write-Host "LabDeck Resource Budget & Smoke Verification Summary" -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String | Write-Host

if ($hardFailure) {
    Write-Host "RESULT: FAILED (one or more hard limits or smoke checks failed)" -ForegroundColor Red
    exit 1
}

Write-Host "RESULT: PASSED" -ForegroundColor Green
exit 0
