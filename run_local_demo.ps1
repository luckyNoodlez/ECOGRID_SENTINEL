<#
.SYNOPSIS
  EcoGrid Sentinel v2.0 - one-command native build + end-to-end verification (Windows PowerShell 5.1+ / pwsh 7).

.DESCRIPTION
  Runs every course's build and self-test, then the live chain
      C++ sector_sim (12 RTUs) --UDP 5001, Hamming(7,4)+AES-GCM, 1.5 % BER--> Java gateway --JDBC--> PostgreSQL 16
                                                                                   \--HTTP/SSE 8443--> NOC web
  and drives the scripted scenario through the gateway REST API:
      Edge SIS rejects (F2 LOTO, B1 SoC < 20 %, VIEWER role), an approved command,
      ACID reservations (201 receipt, 409 EG001 for F2), Chaos #3 flood (token bucket + S3 entropy alert),
      Chaos #4 database blackout (breaker OPEN -> WAL spill -> HALF_OPEN -> CLOSED, exactly-once replay),
  and finally the headless-browser WCAG/console checks of all 4 NOC pages, offline and live.

  Tools are found on PATH, or in a portable toolchain folder (default: ..\_toolchain next to the repo) with
  jdk\, apache-maven-*\, cmake\, w64devkit\, python\tools\, pgsql\ (+ pgdata\), dl\axe.min.js.

.PARAMETER SkipDb          Run the gateway with its in-memory store (no PostgreSQL steps).
.PARAMETER SkipBuild       Reuse existing build outputs (1_edge-cpp\build, 4_middleware-java\target).
.PARAMETER SkipBrowser     Skip the headless browser checks.
.PARAMETER KeepRunning     After the checks, leave gateway + RTU running (Ctrl+C or close the windows to stop).
.PARAMETER OpenBrowser     Open http://localhost:8443/ when the stack is up (implies -KeepRunning).
.PARAMETER Toolchain       Portable toolchain folder.
.PARAMETER PgPort          PostgreSQL port (default 55432 for the portable server, else set PGPORT).
.PARAMETER PgUser          PostgreSQL user (password from the PGPASSWORD environment variable).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run_local_demo.ps1
.EXAMPLE
  .\run_local_demo.ps1 -SkipBrowser -OpenBrowser
#>
[CmdletBinding()]
param(
    [switch]$SkipDb,
    [switch]$SkipBuild,
    [switch]$SkipBrowser,
    [switch]$KeepRunning,
    [switch]$OpenBrowser,
    [string]$Toolchain = "",
    [int]$PgPort = 0,
    [string]$PgUser = "ecogrid",
    [int]$HttpPort = 8443
)

$ErrorActionPreference = "Continue"
$Root = $PSScriptRoot
if (-not $Root) { $Root = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Toolchain) { $Toolchain = Join-Path (Split-Path -Parent $Root) "_toolchain" }
$Run = Join-Path $Root "var\demo"
$env:PYTHONIOENCODING = "utf-8"
if ($OpenBrowser) { $KeepRunning = $true }
$Results = New-Object System.Collections.ArrayList
$Started = New-Object System.Collections.ArrayList
$script:PgStartedHere = $false
$IsWin = ($env:OS -eq "Windows_NT")
$Exe = ""
if ($IsWin) { $Exe = ".exe" }

# ------------------------------------------------------------------------------------------ helpers
function Write-Banner([string]$Text) {
    Write-Host ""
    Write-Host ("=" * 96) -ForegroundColor DarkCyan
    Write-Host (" " + $Text) -ForegroundColor Cyan
    Write-Host ("=" * 96) -ForegroundColor DarkCyan
}

function Add-Result([string]$Step, [string]$Status, [string]$Detail) {
    [void]$Results.Add([pscustomobject]@{ Step = $Step; Status = $Status; Detail = $Detail })
    $color = "Green"
    if ($Status -eq "FAIL") { $color = "Red" } elseif ($Status -eq "SKIP") { $color = "Yellow" }
    Write-Host ("  [{0}] {1}  {2}" -f $Status, $Step, $Detail) -ForegroundColor $color
}

function Find-Tool([string]$Name, [string[]]$Candidates) {
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path $c)) { return (Resolve-Path $c).Path }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Invoke-Native([string]$File, [string[]]$Arguments, [string]$WorkDir = $Root) {
    # Runs a native program, streams its output, returns its exit code.
    Push-Location $WorkDir
    try {
        & $File @Arguments 2>&1 | ForEach-Object { Write-Host ("    " + $_) }
        return $LASTEXITCODE
    } finally { Pop-Location }
}

function Invoke-Captured([string]$File, [string[]]$Arguments, [string]$WorkDir = $Root) {
    Push-Location $WorkDir
    try {
        $out = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($out -join "`n") }
    } finally { Pop-Location }
}

function Quote-Arg([string]$a) {
    if ($a -match '[\s"]') { return '"' + ($a -replace '"', '\"') + '"' }
    return $a
}

function Start-Daemon([string]$Name, [string]$File, [string[]]$Arguments) {
    $log = Join-Path $Run "$Name.log"
    $err = Join-Path $Run "$Name.err.log"
    $argLine = ($Arguments | ForEach-Object { Quote-Arg $_ }) -join " "
    $p = Start-Process -FilePath $File -ArgumentList $argLine -RedirectStandardOutput $log -RedirectStandardError $err `
        -PassThru -NoNewWindow -WorkingDirectory $Root
    $null = $p.Handle
    [void]$Started.Add($p)
    return $p
}

function Invoke-Api([string]$Method, [string]$Path, $Body = $null) {
    # Returns @{ Status = int; Json = object; Raw = string } and never throws on 4xx/5xx.
    $uri = "http://localhost:$HttpPort$Path"
    $params = @{ Uri = $uri; Method = $Method; UseBasicParsing = $true; TimeoutSec = 30 }
    if ($null -ne $Body) {
        $params.Body = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 6 -Compress))
        $params.ContentType = "application/json"
    }
    $status = 0; $raw = ""
    try {
        $r = Invoke-WebRequest @params
        $status = [int]$r.StatusCode
        $raw = $r.Content
    } catch {
        $resp = $_.Exception.Response
        if ($resp) {
            $status = [int]$resp.StatusCode
            if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                $raw = $_.ErrorDetails.Message
            } else {
                try {
                    $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    $raw = $sr.ReadToEnd()
                } catch { $raw = "" }
            }
        } else {
            $raw = $_.Exception.Message
        }
    }
    if ($raw -is [byte[]]) { $raw = [System.Text.Encoding]::UTF8.GetString($raw) }
    $json = $null
    try { $json = $raw | ConvertFrom-Json } catch { }
    return [pscustomobject]@{ Status = $status; Json = $json; Raw = $raw }
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds, [int]$PollMs = 500) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try { if (& $Condition) { return $true } } catch { }
        Start-Sleep -Milliseconds $PollMs
    }
    return $false
}

function Get-State { return (Invoke-Api GET "/api/state").Json }

function Get-LastMatch([string]$Text, [string]$Pattern) {
    $m = @($Text -split "`n" | Where-Object { $_ -match $Pattern }) | Select-Object -Last 1
    if ($null -eq $m) { return "" }
    return "$m".Trim()
}

function Start-Stack([int]$Duration) {
    # Gateway (+ PostgreSQL when available) and the 12-RTU daemon; $Duration 0 = run until stopped.
    Remove-Item -Recurse -Force "$Run\gateway-state", "$Run\rtu-state" -ErrorAction SilentlyContinue
    $gwArgs = @("-jar", $Jar, "--http-port", "$HttpPort", "--state-dir", "$Run\gateway-state", "--web-root", "$Root\6_noc-web",
                "--summary-file", "$Run\gateway-summary.json")
    if ($Duration -gt 0) { $gwArgs += @("--duration", "$Duration") }
    if ($DbUrl) {
        $gwArgs += @("--db-url", $DbUrl, "--db-user", $PgUser)
        if ($env:PGPASSWORD) { $gwArgs += @("--db-password", $env:PGPASSWORD) }
    }
    $g = Start-Daemon "gateway" $Java $gwArgs
    if (-not (Wait-Until { (Invoke-Api GET "/api/health").Json.status -eq "UP" } 40)) { return $null }
    $rtuArgs = @("--gateway", "127.0.0.1", "--rate-hz", "10", "--ber", "0.015", "--sim-hour", "11", "--state-dir", "$Run\rtu-state", "--quiet")
    if ($Duration -gt 0) { $rtuArgs += @("--duration", "$([Math]::Max(10, $Duration - 8))") }
    $t = Start-Daemon "rtu" $SectorSim $rtuArgs
    return @($g, $t)
}

function Stop-Started([switch]$IncludePostgres) {
    foreach ($p in $Started) {
        try { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } } catch { }
    }
    if ($IncludePostgres -and $script:PgStartedHere -and $PgCtl) {
        Write-Host "  stopping the portable PostgreSQL server this script started"
        & $PgCtl -D $PgData stop -m fast 2>&1 | Out-Null
    }
}

# ------------------------------------------------------------------------------------------ toolchain
Write-Banner "EcoGrid Sentinel v2.0 - native build + end-to-end verification"
New-Item -ItemType Directory -Force -Path $Run | Out-Null
Write-Host "  repository : $Root"
Write-Host "  toolchain  : $Toolchain"

$Python = Find-Tool "python" @("$Toolchain\python\tools\python.exe", "$Toolchain/python/bin/python3")
if (-not $Python) { $Python = Find-Tool "python3" @() }
if ($Python -and $Python -like "*WindowsApps*") {
    $py = Find-Tool "py" @()
    if ($py) { $Python = $py }
}
$JavaHome = $null
if (Test-Path "$Toolchain\jdk\bin\java$Exe") { $JavaHome = (Resolve-Path "$Toolchain\jdk").Path }
elseif ($env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\java$Exe")) { $JavaHome = $env:JAVA_HOME }
$Java = $null
if ($JavaHome) { $Java = "$JavaHome\bin\java$Exe"; $env:JAVA_HOME = $JavaHome; $env:PATH = "$JavaHome\bin;$env:PATH" }
else { $Java = Find-Tool "java" @() }
$MavenDir = Get-ChildItem -Path $Toolchain -Directory -Filter "apache-maven-*" -ErrorAction SilentlyContinue | Select-Object -First 1
$Mvn = $null
if ($MavenDir) { $Mvn = Join-Path $MavenDir.FullName "bin\mvn.cmd" } else { $Mvn = Find-Tool "mvn" @() }
$CMake = Find-Tool "cmake" @("$Toolchain\cmake\bin\cmake$Exe")
if (Test-Path "$Toolchain\w64devkit\bin") { $env:PATH = "$Toolchain\w64devkit\bin;$env:PATH" }
$PgBin = $null
if (Test-Path "$Toolchain\pgsql\bin\psql$Exe") { $PgBin = (Resolve-Path "$Toolchain\pgsql\bin").Path }
else { $psqlCmd = Get-Command psql -ErrorAction SilentlyContinue; if ($psqlCmd) { $PgBin = Split-Path $psqlCmd.Source } }
$Psql = $null; $PgCtl = $null; $PgData = "$Toolchain\pgdata"
if ($PgBin) { $Psql = Join-Path $PgBin "psql$Exe"; $PgCtl = Join-Path $PgBin "pg_ctl$Exe" }
$Axe = "$Toolchain\dl\axe.min.js"

foreach ($t in @(@("python", $Python), @("java", $Java), @("maven", $Mvn), @("cmake", $CMake), @("psql", $Psql))) {
    $v = $t[1]; if (-not $v) { $v = "(not found)" }
    Write-Host ("  {0,-10} : {1}" -f $t[0], $v)
}
if (-not $Python -or -not $Java) {
    Write-Host "Python 3 and a JDK 17+ are required. Install them or put them in $Toolchain." -ForegroundColor Red
    exit 2
}

try {
# ------------------------------------------------------------------------------------------ 1. SSOT
Write-Banner "1/9  Single source of truth (XSD-valid XML -> C++/Java/SQL/JS + golden vectors)"
$c = Invoke-Native $Python @("tools\sync_topology.py", "--check")
if ($c -eq 0) { Add-Result "SSOT sync --check" "PASS" "XML valid against XSD, every generated file up to date" }
else { Add-Result "SSOT sync --check" "FAIL" "exit $c (run: python tools\sync_topology.py)" }

$c = Invoke-Native $Python @("tools\verify_xpath.py")
if ($c -eq 0) { Add-Result "XPath audit queries" "PASS" "xpath_queries.md answers match the manifest" } else { Add-Result "XPath audit queries" "FAIL" "exit $c" }

# ------------------------------------------------------------------------------------------ 2. Course 2
Write-Banner "2/9  Course 2 - information theory & channel coding lab"
$c = Invoke-Native $Python @("2_coding-infotheory\entropy_and_fec_lab.py", "selftest")
if ($c -eq 0) { Add-Result "Info-theory lab selftest" "PASS" "NIST AES/GCM, Huffman, Hamming, Miller-Madow" } else { Add-Result "Info-theory lab selftest" "FAIL" "exit $c" }

# ------------------------------------------------------------------------------------------ 3. Course 3
Write-Banner "3/9  Course 3 - IEC 62443 conduit matrix (Cisco dual-stack ACL model)"
$c = Invoke-Native $Python @("tools\verify_acl_matrix.py")
if ($c -eq 0) { Add-Result "ACL conduit matrix" "PASS" "every allow/deny flow matches verification_matrix.md" } else { Add-Result "ACL conduit matrix" "FAIL" "exit $c" }

# ------------------------------------------------------------------------------------------ 4. Course 1
Write-Banner "4/9  Course 1 - C++17 edge RTU (build, 10 golden vectors, daemon self-test)"
$Build = Join-Path $Root "1_edge-cpp\build"
$SectorSim = Join-Path $Build "sector_sim$Exe"
$TestVec = Join-Path $Build "test_vectors_cpp$Exe"
if (-not $SkipBuild) {
    if (-not $CMake) {
        Add-Result "C++ build" "FAIL" "cmake not found"
    } else {
        $gen = @()
        if ($IsWin -and (Get-Command mingw32-make -ErrorAction SilentlyContinue) -and -not (Test-Path "$Build\CMakeCache.txt")) { $gen = @("-G", "MinGW Makefiles") }
        $c = Invoke-Native $CMake (@("-S", "1_edge-cpp", "-B", $Build, "-DCMAKE_BUILD_TYPE=Release") + $gen)
        if ($c -eq 0) { $c = Invoke-Native $CMake @("--build", $Build, "-j", "4") }
        if ($c -eq 0) { Add-Result "C++ build" "PASS" "sector_sim + test_vectors_cpp" } else { Add-Result "C++ build" "FAIL" "exit $c" }
    }
}
if (Test-Path $TestVec) {
    $r = Invoke-Captured $TestVec @("shared\test_vectors.json")
    $r.Text -split "`n" | Select-Object -Last 4 | ForEach-Object { Write-Host "    $_" }
    if ($r.Code -eq 0) { Add-Result "C++ golden vectors" "PASS" (Get-LastMatch $r.Text "pass") }
    else { Add-Result "C++ golden vectors" "FAIL" "exit $($r.Code)" }
    $r = Invoke-Captured $SectorSim @("--self-test")
    $r.Text -split "`n" | Select-Object -Last 3 | ForEach-Object { Write-Host "    $_" }
    if ($r.Code -eq 0) { Add-Result "RTU daemon self-test" "PASS" (Get-LastMatch $r.Text ".") }
    else { Add-Result "RTU daemon self-test" "FAIL" "exit $($r.Code)" }
} else {
    Add-Result "C++ golden vectors" "FAIL" "binary missing: $TestVec"
}

# ------------------------------------------------------------------------------------------ 5. Course 4
Write-Banner "5/9  Course 4 - Java 17 DMZ gateway (Maven build + offline self-test)"
$Jar = Join-Path $Root "4_middleware-java\target\ecogrid-gateway.jar"
if (-not $SkipBuild) {
    if (-not $Mvn) {
        Add-Result "Java build + self-test" "FAIL" "Maven not found"
    } else {
        $mvnArgs = @("-q", "-B", "verify")
        if (Test-Path "$Toolchain\m2") { $mvnArgs = @("-q", "-B", "-o", "-Dmaven.repo.local=$Toolchain\m2", "verify") }
        $r = Invoke-Captured $Mvn $mvnArgs (Join-Path $Root "4_middleware-java")
        $r.Text -split "`n" | Select-Object -Last 3 | ForEach-Object { Write-Host "    $_" }
        $line = Get-LastMatch $r.Text "SELF-TEST"
        if ($r.Code -eq 0 -and $line -match "PASSED") { Add-Result "Java build + self-test" "PASS" $line }
        else { Add-Result "Java build + self-test" "FAIL" "exit $($r.Code) $line" }
    }
} elseif (Test-Path $Jar) {
    $r = Invoke-Captured $Java @("-jar", $Jar, "--self-test")
    $line = Get-LastMatch $r.Text "SELF-TEST"
    if ($r.Code -eq 0) { Add-Result "Java self-test" "PASS" $line } else { Add-Result "Java self-test" "FAIL" "exit $($r.Code)" }
}

# ------------------------------------------------------------------------------------------ 6. Course 5
Write-Banner "6/9  Course 5 - PostgreSQL 16 schema, ACID functions, audit triggers, FOR UPDATE race"
$DbName = "ecogrid_demo"
$DbUrl = $null
if ($SkipDb) {
    Add-Result "PostgreSQL" "SKIP" "-SkipDb: gateway uses its in-memory store"
} elseif (-not $Psql) {
    Add-Result "PostgreSQL" "SKIP" "psql not found: gateway uses its in-memory store"
} else {
    if ($PgPort -eq 0) {
        if ($env:PGPORT) { $PgPort = [int]$env:PGPORT } elseif (Test-Path $PgData) { $PgPort = 55432 } else { $PgPort = 5432 }
    }
    $ping = Invoke-Captured $Psql @("-h", "localhost", "-p", "$PgPort", "-U", $PgUser, "-d", "postgres", "-tAc", "select 1")
    if ($ping.Code -ne 0 -and (Test-Path $PgData) -and $PgCtl) {
        Write-Host "  starting the portable PostgreSQL server ($PgData, port $PgPort)"
        # postgres.exe inherits pg_ctl's stdout/stderr: if those were PowerShell pipes they would never close and
        # the script would hang. So pg_ctl gets log files instead, and we wait for it (and pg_isready) with timeouts.
        $pgArgs = "-D " + (Quote-Arg $PgData) + " -o " + (Quote-Arg "-p $PgPort -c listen_addresses=localhost") + " -l " + (Quote-Arg "$Toolchain\pg.log") + " -w -t 60 start"
        $pgp = Start-Process -FilePath $PgCtl -ArgumentList $pgArgs -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput "$Run\pg_ctl_start.out.log" -RedirectStandardError "$Run\pg_ctl_start.err.log"
        $null = $pgp.Handle
        if (-not $pgp.WaitForExit(90000)) { Write-Host "  pg_ctl did not return within 90 s" -ForegroundColor Yellow }
        $PgIsReady = Join-Path $PgBin "pg_isready$Exe"
        if (Test-Path $PgIsReady) {
            [void](Wait-Until { & $PgIsReady -h localhost -p $PgPort -q 2>$null; $LASTEXITCODE -eq 0 } 30)
        }
        $script:PgStartedHere = $true
        $ping = Invoke-Captured $Psql @("-h", "localhost", "-p", "$PgPort", "-U", $PgUser, "-d", "postgres", "-tAc", "select 1")
    }
    if ($ping.Code -ne 0) {
        Add-Result "PostgreSQL" "SKIP" "no server on localhost:$PgPort ($($ping.Text.Trim())) - gateway uses its in-memory store"
    } else {
        $pg = @("-h", "localhost", "-p", "$PgPort", "-U", $PgUser)
        [void](Invoke-Captured $Psql ($pg + @("-d", "postgres", "-qAtc", "DROP DATABASE IF EXISTS $DbName")))
        $r = Invoke-Captured $Psql ($pg + @("-d", "postgres", "-qAtc", "CREATE DATABASE $DbName"))
        $ok = ($r.Code -eq 0)
        foreach ($f in @("01_schema_3nf.sql", "02_procs_triggers.sql", "03_seed_topology.sql")) {
            if (-not $ok) { break }
            $r = Invoke-Captured $Psql ($pg + @("-d", $DbName, "-q", "-v", "ON_ERROR_STOP=1", "-f", "5_database-sql-xml\$f"))
            if ($r.Code -ne 0) { $ok = $false; Write-Host $r.Text -ForegroundColor Red }
        }
        if ($ok) { Add-Result "Schema 01-03 loaded" "PASS" "3NF schema, PL/pgSQL functions, JSONB audit triggers, 12-node seed" }
        else { Add-Result "Schema 01-03 loaded" "FAIL" "see output above" }

        $r = Invoke-Captured $Psql ($pg + @("-d", $DbName, "-v", "ON_ERROR_STOP=1", "-f", "5_database-sql-xml\04_acid_selftest.sql"))
        $line = Get-LastMatch $r.Text "passed|PASS"
        if ($r.Code -eq 0) { Add-Result "DB self-test (04)" "PASS" ("$line".Trim()) } else { Add-Result "DB self-test (04)" "FAIL" ((($r.Text -split "`n") | Select-Object -Last 3) -join " ") }

        # Two concurrent sessions book the same S4 slot (60 % + 60 % > 95 % ceiling). Session A holds the
        # FOR UPDATE row lock for 2 s; session B must wait for it and then fail with EG005 (no over-booking).
        $day = (Get-Date).AddDays(20).ToString("yyyy-MM-dd")
        $sqlA = "SELECT receipt_code FROM reserve_resource('S4','UOB-2024-11111','race.a@uobabylon.edu.iq','$day',2,60,'normal'); SELECT pg_sleep(2);"
        $sqlB = "SELECT receipt_code FROM reserve_resource('S4','UOB-2024-22222','race.b@uobabylon.edu.iq','$day',2,60,'normal');"
        $argA = (($pg + @("-d", $DbName, "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-tAc", $sqlA)) | ForEach-Object { Quote-Arg $_ }) -join " "
        $argB = (($pg + @("-d", $DbName, "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-tAc", $sqlB)) | ForEach-Object { Quote-Arg $_ }) -join " "
        $t0 = Get-Date
        $pa = Start-Process -FilePath $Psql -ArgumentList $argA -PassThru -NoNewWindow -RedirectStandardOutput "$Run\raceA.out" -RedirectStandardError "$Run\raceA.err"
        $null = $pa.Handle   # Windows PowerShell 5.1 only reports ExitCode if the handle was opened
        Start-Sleep -Milliseconds 500
        $pb = Start-Process -FilePath $Psql -ArgumentList $argB -PassThru -NoNewWindow -RedirectStandardOutput "$Run\raceB.out" -RedirectStandardError "$Run\raceB.err"
        $null = $pb.Handle
        $pa.WaitForExit(); $pb.WaitForExit()
        $waited = ((Get-Date) - $t0).TotalSeconds
        $errB = Get-Content "$Run\raceB.err" -Raw -ErrorAction SilentlyContinue
        $outA = Get-Content "$Run\raceA.out" -Raw -ErrorAction SilentlyContinue
        if ($pa.ExitCode -eq 0 -and $pb.ExitCode -ne 0 -and "$errB" -match "EG005" -and $waited -ge 2) {
            Add-Result "FOR UPDATE race" "PASS" ("A booked {0}; B blocked on the row lock, then EG005 ({1:N1} s)" -f "$outA".Trim().Split("`n")[0], $waited)
        } else {
            Add-Result "FOR UPDATE race" "FAIL" "A exit $($pa.ExitCode), B exit $($pb.ExitCode): $errB"
        }
        $DbUrl = "jdbc:postgresql://localhost:$PgPort/$DbName"
    }
}

# ------------------------------------------------------------------------------------------ 7. live E2E
Write-Banner "7/9  Live end-to-end: RTU -> (UDP 5001, 1.5 % BER) -> gateway -> PostgreSQL + NOC API"
$busy = Get-NetTCPConnection -LocalPort $HttpPort -State Listen -ErrorAction SilentlyContinue
if ($busy) {
    Add-Result "Live E2E" "FAIL" "port $HttpPort is already in use (another gateway running?)"
} elseif (-not (Test-Path $Jar) -or -not (Test-Path $SectorSim)) {
    Add-Result "Live E2E" "FAIL" "build outputs missing"
} else {
    $GwDuration = 180
    $stack = Start-Stack $GwDuration
    if (-not $stack) {
        Add-Result "Gateway start" "FAIL" ("not healthy; see " + (Join-Path $Run "gateway.log"))
    } else {
        $gw = $stack[0]; $rtu = $stack[1]
        $h = (Invoke-Api GET "/api/health").Json
        Add-Result "Gateway start" "PASS" "UP on :$HttpPort, database mode '$($h.dbMode)', breaker $($h.circuitBreaker)"
        $online = Wait-Until { (Get-State).totals.onlineNodes -eq 12 } 30
        $s = Get-State
        if ($online) { Add-Result "12 RTUs online" "PASS" ("accepted {0} frames, FEC repaired {1}, measured BER {2} %" -f $s.pipeline.accepted, $s.pipeline.fecFramesRepaired, $s.pipeline.measuredBerPercent) }
        else { Add-Result "12 RTUs online" "FAIL" "online $($s.totals.onlineNodes)/12" }

        # --- Edge SIS (the RTU decides, the gateway only relays a signed command; ARQ retries lost ACKs)
        $cases = @(
            @{ Name = "SIS: start F2 (LOTO)";            Body = @{ node = "F2"; opcode = "SET_STATE"; state = "ACTIVE"; role = "OPERATOR" };      Want = "REJECT_MAINTENANCE_LOTO" },
            @{ Name = "SIS: B1 SoC floor 15 % (< 20 %)"; Body = @{ node = "B1"; opcode = "SET_TARGET_SOC"; value = 15; role = "OPERATOR" };       Want = "REJECT_BATTERY_DOD_LIMIT" },
            @{ Name = "SIS: stop S1 as VIEWER";          Body = @{ node = "S1"; opcode = "SET_STATE"; state = "STANDBY"; role = "VIEWER" };       Want = "REJECT_UNAUTHORIZED_ROLE" },
            @{ Name = "SIS: B2 SoC floor 40 %";          Body = @{ node = "B2"; opcode = "SET_TARGET_SOC"; value = 40; role = "OPERATOR" };       Want = "APPROVED" }
        )
        foreach ($case in $cases) {
            $verdict = ""; $tries = 0
            for ($i = 0; $i -lt 3 -and $verdict -ne $case.Want; $i++) {
                $r = Invoke-Api POST "/api/command" $case.Body
                $verdict = "$($r.Json.verdict)"; $tries += [int]$r.Json.attempts
            }
            if ($verdict -eq $case.Want) { Add-Result $case.Name "PASS" "$verdict after $tries ARQ attempt(s)" } else { Add-Result $case.Name "FAIL" "got '$verdict', want $($case.Want)" }
        }

        # --- ACID reservations through the gateway (PostgreSQL reserve_resource(), or the in-memory mirror)
        $day = (Get-Date).AddDays(3).ToString("yyyy-MM-dd")
        $r = Invoke-Api POST "/api/reserve" @{ node = "S1"; requester_id = "UOB-2024-12345"; email = "demo.student@uobabylon.edu.iq"; start_date = $day; duration = 2; threshold = 40; priority = "critical"; channels = @("dashboard", "sms"); notes = "run_local_demo.ps1" }
        if ($r.Status -eq 201 -and $r.Json.receipt.receipt_code) { Add-Result "Reserve S1 40 %" "PASS" "201, receipt $($r.Json.receipt.receipt_code) ($($r.Json.receipt.reserved_quantity) kWp)" }
        else { Add-Result "Reserve S1 40 %" "FAIL" "HTTP $($r.Status) $($r.Raw)" }
        $r = Invoke-Api POST "/api/reserve" @{ node = "F2"; requester_id = "UOB-2024-12345"; email = "demo.student@uobabylon.edu.iq"; start_date = $day; duration = 2; threshold = 30; priority = "normal"; channels = @("dashboard") }
        if ($r.Status -eq 409 -and $r.Json.code -eq "EG001") { Add-Result "Reserve F2 (LOTO)" "PASS" "409 EG001: $($r.Json.error)" } else { Add-Result "Reserve F2 (LOTO)" "FAIL" "HTTP $($r.Status) $($r.Raw)" }
        $r = Invoke-Api POST "/api/reserve" @{ node = "B3"; requester_id = "UOB-2024-12345"; email = "demo.student@uobabylon.edu.iq"; start_date = $day; duration = 2; threshold = 85; priority = "normal"; channels = @("dashboard") }
        if ($r.Status -ge 400 -and "$($r.Json.code)" -match "EG00[23]") { Add-Result "Reserve B3 85 % (DoD)" "PASS" "$($r.Status) $($r.Json.code): $($r.Json.error)" } else { Add-Result "Reserve B3 85 % (DoD)" "FAIL" "HTTP $($r.Status) $($r.Raw)" }

        # --- Chaos #3: 10,000 msg/s flood + fuzzed S3 payloads
        $rl0 = (Get-State).pipeline.rateLimited
        $r = Invoke-Api POST "/api/chaos" @{ type = "flood"; enabled = $true; seconds = 30 }
        $shed = Wait-Until { ((Get-State).pipeline.rateLimited - $rl0) -gt 1000 } 20
        $s = Get-State
        if ($shed) { Add-Result "Chaos #3 flood: token bucket" "PASS" ("{0:N0} datagrams shed before the WAL" -f ($s.pipeline.rateLimited - $rl0)) } else { Add-Result "Chaos #3 flood: token bucket" "FAIL" "rateLimited +$($s.pipeline.rateLimited - $rl0)" }
        $fuzz = Wait-Until { @((Get-State).anomalies | Where-Object { $_.type -eq "ANOMALY_FUZZING_SPOOF" }).Count -gt 0 } 45 1000
        $a = @((Get-State).anomalies | Where-Object { $_.type -eq "ANOMALY_FUZZING_SPOOF" }) | Select-Object -First 1
        if ($fuzz) { Add-Result "Chaos #3 flood: entropy detector" "PASS" "ANOMALY_FUZZING_SPOOF on node $($a.node): $($a.detail)" } else { Add-Result "Chaos #3 flood: entropy detector" "FAIL" "no fuzzing anomaly" }
        [void](Wait-Until { -not (Get-State).chaos.flood } 40 1000)

        # --- Chaos #4: database blackout -> breaker OPEN -> WAL spill -> restore -> HALF_OPEN -> CLOSED
        $r = Invoke-Api POST "/api/chaos" @{ type = "db"; enabled = $true }
        $open = Wait-Until { $x = (Get-State).resilience; $x.circuitBreaker -eq "OPEN" -and $x.walPending -gt 0 } 30
        $x = (Get-State).resilience
        if ($open) { Add-Result "Chaos #4 DB blackout: breaker OPEN" "PASS" "WAL holds $($x.walPending) frames (fsync'd), ring $($x.ringSize)" } else { Add-Result "Chaos #4 DB blackout: breaker OPEN" "FAIL" "breaker $($x.circuitBreaker), WAL $($x.walPending)" }
        Start-Sleep -Seconds 4
        $r = Invoke-Api POST "/api/chaos" @{ type = "db"; enabled = $false }
        $closed = Wait-Until { $x = (Get-State).resilience; $x.circuitBreaker -eq "CLOSED" -and $x.walPending -eq 0 } 45
        $x = (Get-State).resilience
        if ($closed) { Add-Result "Chaos #4 restore: WAL drained" "PASS" "breaker CLOSED, $($x.writtenReplay) rows replayed, $($x.duplicatesAbsorbed) duplicates absorbed" } else { Add-Result "Chaos #4 restore: WAL drained" "FAIL" "breaker $($x.circuitBreaker), WAL $($x.walPending)" }

        # --- let the timed run finish so the gateway writes its summary, then check exactly-once persistence
        Write-Host "  waiting for the timed run to finish (gateway --duration $GwDuration s) ..."
        $gw.WaitForExit(($GwDuration + 60) * 1000) | Out-Null
        if (-not $rtu.HasExited) { $rtu.WaitForExit(15000) | Out-Null }
        $sumPath = "$Run\gateway-summary.json"
        if (Test-Path $sumPath) {
            $sum = Get-Content $sumPath -Raw | ConvertFrom-Json
            $acc = [long]$sum.pipeline.accepted
            $written = [long]$sum.resilience.writtenLive + [long]$sum.resilience.writtenReplay
            if ($DbUrl) {
                $q = Invoke-Captured $Psql @("-h", "localhost", "-p", "$PgPort", "-U", $PgUser, "-d", $DbName, "-tAc", "select count(*), count(distinct (node_id, boot_epoch, seq_nonce)) from telemetry_readings")
                $parts = $q.Text.Trim().Split("|")
                $rows = [long]$parts[0]; $distinct = [long]$parts[1]
                if ($rows -eq $distinct -and $rows -eq $written -and $rows -ge 0.999 * $acc) {
                    Add-Result "Exactly-once persistence" "PASS" ("{0:N0} telemetry rows = {1:N0} written (live + WAL replay), no duplicate keys; {2:N0} frames accepted" -f $rows, $written, $acc)
                } else {
                    Add-Result "Exactly-once persistence" "FAIL" "rows $rows, distinct $distinct, written $written, accepted $acc"
                }
            } else {
                Add-Result "Exactly-once persistence" "SKIP" "in-memory store ($written rows written, $acc accepted)"
            }
            Add-Result "Run summary" "PASS" ("survival {0} % at {1} % measured BER, {2:N0} FEC-repaired frames, {3} % compressed, {4} entropy alerts" -f $sum.pipeline.frameSurvivalPct, $sum.pipeline.measuredBerPercent, $sum.pipeline.fecFramesRepaired, $sum.pipeline.compressedPct, $sum.pipeline.entropyAlerts)
        } else {
            Add-Result "Exactly-once persistence" "FAIL" "gateway summary missing ($sumPath)"
        }
    }
}

# ------------------------------------------------------------------------------------------ 8. live NOC
Write-Banner "8/9  Course 6 - NOC web served by the live gateway (strict CSP, SSE, PostgreSQL receipts)"
$Live = $null
if ($SkipBrowser) {
    Add-Result "NOC browser checks (live)" "SKIP" "-SkipBrowser"
} elseif (-not (Test-Path $Axe)) {
    Add-Result "NOC browser checks (live)" "SKIP" "axe-core not found at $Axe (download axe.min.js 4.x there)"
} elseif (Test-Path $Jar) {
    $Live = Start-Stack 900
    if ($Live) {
        Write-Host "  running the headless browser checks against http://localhost:$HttpPort (a few minutes) ..."
        $r = Invoke-Captured $Python @("tools\verify_noc_web.py", "--axe", $Axe, "--base", "http://localhost:$HttpPort", "--json", "$Run\noc-live.json")
        $r.Text -split "`n" | Where-Object { $_ -match "^FAIL|checks passed" } | ForEach-Object { Write-Host "    $_" }
        $line = Get-LastMatch $r.Text "checks passed"
        if ($r.Code -eq 0) { Add-Result "NOC browser checks (live)" "PASS" $line } elseif ($r.Code -eq 2) { Add-Result "NOC browser checks (live)" "SKIP" "no Chromium-based browser found" } else { Add-Result "NOC browser checks (live)" "FAIL" $line }
        Stop-Started
        $Started.Clear()
        Start-Sleep -Seconds 2
    } else {
        Add-Result "NOC browser checks (live)" "FAIL" "gateway did not start (see $Run\gateway.log)"
    }
}

# ------------------------------------------------------------------------------------------ 9. offline NOC
Write-Banner "9/9  Course 6 - NOC web offline (file://, in-browser Digital Twin)"
if ($SkipBrowser) {
    Add-Result "NOC browser checks (offline)" "SKIP" "-SkipBrowser"
} elseif (-not (Test-Path $Axe)) {
    Add-Result "NOC browser checks (offline)" "SKIP" "axe-core not found at $Axe (download axe.min.js 4.x there)"
} else {
    Write-Host "  running the headless browser checks on file:// (about 4 minutes) ..."
    $r = Invoke-Captured $Python @("tools\verify_noc_web.py", "--axe", $Axe, "--base", "file", "--json", "$Run\noc-offline.json")
    $r.Text -split "`n" | Where-Object { $_ -match "^FAIL|checks passed" } | ForEach-Object { Write-Host "    $_" }
    $line = Get-LastMatch $r.Text "checks passed"
    if ($r.Code -eq 0) { Add-Result "NOC browser checks (offline)" "PASS" $line } elseif ($r.Code -eq 2) { Add-Result "NOC browser checks (offline)" "SKIP" "no Chromium-based browser found" } else { Add-Result "NOC browser checks (offline)" "FAIL" $line }
}
    if ($KeepRunning) {
        Write-Banner "Leaving the stack running (-KeepRunning)"
        $Live = Start-Stack 0
        if ($Live) {
            Write-Host "  NOC  http://localhost:$HttpPort/      API  http://localhost:$HttpPort/api/state" -ForegroundColor Green
            Write-Host "  Logs $Run      Stop with Ctrl+C."
            if ($OpenBrowser) { Start-Process "http://localhost:$HttpPort/" }
        }
    }
} finally {
    if (-not $KeepRunning) { Stop-Started -IncludePostgres }
}

# ------------------------------------------------------------------------------------------ summary
Write-Banner "Summary"
$Results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
$fail = @($Results | Where-Object { $_.Status -eq "FAIL" }).Count
$pass = @($Results | Where-Object { $_.Status -eq "PASS" }).Count
$skip = @($Results | Where-Object { $_.Status -eq "SKIP" }).Count
$Results | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 (Join-Path $Run "summary.json")
if ($fail -eq 0) {
    Write-Host ("ALL CHECKS PASSED: {0} passed, {1} skipped. Logs and reports: {2}" -f $pass, $skip, $Run) -ForegroundColor Green
} else {
    Write-Host ("{0} CHECK(S) FAILED ({1} passed, {2} skipped). Logs: {3}" -f $fail, $pass, $skip, $Run) -ForegroundColor Red
}
if ($KeepRunning -and $fail -eq 0) {
    try { while ($true) { Start-Sleep -Seconds 5; if ($Started.Count -gt 0 -and $Started[0].HasExited) { break } } }
    finally { Stop-Started -IncludePostgres }
}
exit [int]($fail -gt 0)
