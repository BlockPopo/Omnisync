<#
.SYNOPSIS
    OmniSync 라이브 시연 환경을 한 번에 초기화하고 실행합니다.

.DESCRIPTION
    1. 기존 uvicorn / log_generator / incident_shipper / Vite(node) 프로세스와
       8000·5173 포트 점유 프로세스를 종료합니다.
    2. backend/logs/dummy_raw.log 를 비웁니다.
    3. log_generator.py, FastAPI(uvicorn, reload 없음), Vite 를 백그라운드로 실행합니다.
    4. 서버가 응답하면 기본 브라우저로 http://localhost:5173 을 엽니다.
    백그라운드 프로세스의 출력은 .demo-logs\ 폴더에 저장됩니다.

.EXAMPLE
    # ExecutionPolicy 오류 없이 실행하기 (프로젝트 루트에서)
    powershell -ExecutionPolicy Bypass -File .\start.ps1

.EXAMPLE
    # 시연 종료 후 백그라운드 프로세스만 정리
    powershell -ExecutionPolicy Bypass -File .\start.ps1 -Stop

.EXAMPLE
    # 리허설에서 차단한 IP/대응 이력(backend\soar_blocks.json)까지 초기화하고 시작 (본 시연 직전 권장)
    powershell -ExecutionPolicy Bypass -File .\start.ps1 -ResetBlocks

.NOTES
    "이 시스템에서 스크립트를 실행할 수 없으므로..." 오류가 나면 위처럼
    -ExecutionPolicy Bypass 로 실행하세요. 현재 터미널 세션에만 적용하려면 다음도 가능합니다.
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#>
param(
    [switch]$Stop,
    [switch]$ResetBlocks
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$RootDir = $PSScriptRoot
$BackendDir = Join-Path $RootDir 'backend'
$FrontendDir = Join-Path $RootDir 'frontend'
$DemoLogDir = Join-Path $RootDir '.demo-logs'
$PythonExe = Join-Path $BackendDir 'venv\Scripts\python.exe'
$RawLogPath = Join-Path $BackendDir 'logs\dummy_raw.log'
$SoarStorePath = Join-Path $BackendDir 'soar_blocks.json'
$RuntimeConfigPath = Join-Path $BackendDir 'runtime_config.json'
$ScenarioBlockedEventsPerIp = 6

$BackendPort = 8000
$FrontendPort = 5173
$DashboardUrl = "http://localhost:$FrontendPort"
$PythonScriptPattern = 'uvicorn.*main:app|log_generator\.py|incident_shipper\.py'
$ViteCommandPattern = "vite.*$([regex]::Escape($FrontendDir))|$([regex]::Escape($FrontendDir)).*vite"
$ProtectedPidCeiling = 4
$StartupTimeoutSeconds = 60

function Write-Step([string]$Message) {
    Write-Host "▶ $Message" -ForegroundColor Cyan
}

function Write-Detail([string]$Message, [ConsoleColor]$Color = 'DarkGray') {
    Write-Host "   $Message" -ForegroundColor $Color
}

function Test-PortOpen([int]$Port) {
    foreach ($address in [System.Net.IPAddress]::Loopback, [System.Net.IPAddress]::IPv6Loopback) {
        $client = $null
        try {
            $client = [System.Net.Sockets.TcpClient]::new($address.AddressFamily)
            if ($client.ConnectAsync($address, $Port).Wait(300)) { return $true }
        } catch {
        } finally {
            if ($client) { $client.Dispose() }
        }
    }
    return $false
}

function Get-DemoProcessTargets {
    $targets = @{}

    Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='uvicorn.exe'" |
        Where-Object { $_.CommandLine -match $PythonScriptPattern } |
        ForEach-Object { $targets[[int]$_.ProcessId] = "$($_.Name) ($([regex]::Match($_.CommandLine, $PythonScriptPattern).Value))" }

    Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
        Where-Object { $_.CommandLine -match $ViteCommandPattern } |
        ForEach-Object { $targets[[int]$_.ProcessId] = 'node.exe (vite)' }

    Get-NetTCPConnection -LocalPort $BackendPort, $FrontendPort -State Listen -ErrorAction SilentlyContinue |
        ForEach-Object {
            $ownerId = [int]$_.OwningProcess
            if (-not $targets.ContainsKey($ownerId)) { $targets[$ownerId] = "port $($_.LocalPort) owner" }
        }

    foreach ($protectedId in @($targets.Keys | Where-Object { $_ -le $ProtectedPidCeiling -or $_ -eq $PID })) {
        $targets.Remove($protectedId)
    }
    return $targets
}

function Stop-DemoProcesses {
    Write-Step '기존 시연 프로세스 정리'
    $targets = Get-DemoProcessTargets
    if ($targets.Count -eq 0) {
        Write-Detail '종료할 프로세스 없음'
        return
    }

    foreach ($entry in $targets.GetEnumerator()) {
        Write-Detail "kill PID $($entry.Key) · $($entry.Value)"
        & cmd.exe /c "taskkill /PID $($entry.Key) /T /F >nul 2>&1"
    }

    $deadline = (Get-Date).AddSeconds(10)
    while ((Test-PortOpen $BackendPort) -or (Test-PortOpen $FrontendPort)) {
        if ((Get-Date) -gt $deadline) {
            throw "포트 $BackendPort 또는 $FrontendPort 가 아직 사용 중입니다. 'Get-NetTCPConnection -LocalPort $BackendPort,$FrontendPort' 로 점유 프로세스를 확인하세요."
        }
        Start-Sleep -Milliseconds 300
    }
}

function Clear-RawLog {
    Write-Step 'dummy_raw.log 초기화'
    New-Item -ItemType Directory -Path (Split-Path $RawLogPath) -Force | Out-Null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            [System.IO.File]::WriteAllText($RawLogPath, '')
            Write-Detail $RawLogPath
            return
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    throw "$RawLogPath 를 비우지 못했습니다. 파일을 열고 있는 프로그램을 닫고 다시 실행하세요."
}

function Get-PersistedBlockCount {
    if (-not (Test-Path $SoarStorePath)) { return 0 }
    try {
        $store = Get-Content -LiteralPath $SoarStorePath -Raw -Encoding UTF8 | ConvertFrom-Json
        return @($store.blocked_ips.PSObject.Properties).Count
    } catch {
        return -1
    }
}

function Sync-SoarBlockStore {
    if ($ResetBlocks) {
        Write-Step 'SOAR 차단 이력 초기화 (-ResetBlocks)'
        Remove-Item -LiteralPath $SoarStorePath -Force -ErrorAction SilentlyContinue
        Write-Detail "$SoarStorePath 삭제"
        return
    }
    $blockCount = Get-PersistedBlockCount
    if ($blockCount -gt 0) {
        Write-Detail "⚠ 저장된 차단 IP ${blockCount}건이 유지됩니다. 리허설 이력을 지우려면 -ResetBlocks 로 실행하세요." Yellow
    }
}

function Show-RuntimeSettings {
    if (-not (Test-Path $RuntimeConfigPath)) { return }
    try {
        $settings = (Get-Content -LiteralPath $RuntimeConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json).settings
    } catch {
        Write-Detail "⚠ $RuntimeConfigPath 를 읽지 못했습니다. 서버가 기본값으로 시작합니다." Yellow
        return
    }
    $aiEngine = if ($settings.ai_provider -eq 'ollama') { '로컬 Ollama' } else { "Gemini $($settings.ai_model) (마스킹)" }
    Write-Detail "저장된 런타임 설정: 탐지 임계치 $($settings.alert_threshold)회 · AI 엔진 $aiEngine"
    if ($settings.ai_provider -eq 'ollama') {
        Write-Detail "⚠ AI 엔진이 로컬 Ollama입니다. Ollama가 실행 중이 아니면 AI 분석이 '로컬 LLM 연결 실패'로 끝납니다. 리허설한 캐시는 영향이 없습니다." Yellow
    }
    if ([int]$settings.alert_threshold -gt $ScenarioBlockedEventsPerIp) {
        Write-Detail "⚠ 임계치가 시나리오 공격의 차단 건수(${ScenarioBlockedEventsPerIp}건)보다 높아 중요 알람이 뜨지 않습니다. Settings에서 5회 이하로 바꾸세요." Yellow
    }
}

function Start-DemoProcess([string]$Name, [string]$FilePath, [string[]]$Arguments, [string]$WorkingDirectory) {
    $stdoutPath = Join-Path $DemoLogDir "$Name.out.log"
    $stderrPath = Join-Path $DemoLogDir "$Name.err.log"
    $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory `
        -WindowStyle Hidden -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
    Write-Detail "$Name 시작 (PID $($process.Id)) · 로그: .demo-logs\$Name.*.log"
    return $process
}

function Wait-DemoPort([string]$Name, [int]$Port, [System.Diagnostics.Process]$Process) {
    $deadline = (Get-Date).AddSeconds($StartupTimeoutSeconds)
    while (-not (Test-PortOpen $Port)) {
        if ($Process.HasExited) {
            throw "$Name 이(가) 시작 직후 종료되었습니다. .demo-logs\$Name.err.log 를 확인하세요."
        }
        if ((Get-Date) -gt $deadline) {
            throw "$Name 이(가) ${StartupTimeoutSeconds}초 안에 포트 $Port 를 열지 못했습니다. .demo-logs\$Name.*.log 를 확인하세요."
        }
        Start-Sleep -Milliseconds 500
    }
    Write-Detail "$Name 응답 확인 (port $Port)" Green
}

function Assert-Prerequisites {
    if (-not (Test-Path $PythonExe)) {
        throw "Python venv 가 없습니다: $PythonExe  (backend 에서 'python -m venv venv' 후 의존성을 설치하세요)"
    }
    if (-not (Test-Path (Join-Path $FrontendDir 'node_modules'))) {
        throw "frontend\node_modules 가 없습니다. frontend 에서 'npm install' 을 먼저 실행하세요."
    }
    if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
        throw 'npm 을 찾을 수 없습니다. Node.js 가 설치되어 PATH 에 등록되어 있는지 확인하세요.'
    }
}

try {
    Stop-DemoProcesses
    if ($Stop) {
        Write-Host "`n■ 시연 프로세스를 모두 종료했습니다." -ForegroundColor Yellow
        exit 0
    }

    Assert-Prerequisites
    Clear-RawLog
    Sync-SoarBlockStore
    Show-RuntimeSettings
    New-Item -ItemType Directory -Path $DemoLogDir -Force | Out-Null

    Write-Step 'log_generator.py 실행 (백그라운드)'
    $generator = Start-DemoProcess 'log_generator' $PythonExe @('-u', 'log_generator.py') $BackendDir

    Write-Step "FastAPI 서버 실행 (백그라운드, port $BackendPort, reload 없음)"
    $backend = Start-DemoProcess 'backend' $PythonExe @('-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', "$BackendPort") $BackendDir

    Write-Step "Vite 개발 서버 실행 (백그라운드, port $FrontendPort)"
    $frontend = Start-DemoProcess 'frontend' 'npm.cmd' @('run', 'dev', '--', '--strictPort', '--port', "$FrontendPort") $FrontendDir

    Write-Step '서버 응답 대기'
    Wait-DemoPort 'backend' $BackendPort $backend
    Wait-DemoPort 'frontend' $FrontendPort $frontend
    if ($generator.HasExited) {
        throw 'log_generator 가 종료되었습니다. .demo-logs\log_generator.err.log 를 확인하세요.'
    }

    Write-Step "브라우저 열기 ($DashboardUrl)"
    Start-Process $DashboardUrl

    Write-Host ''
    Write-Host '✅ 시연 환경 준비 완료! 대시보드가 열리면 1~2분 대기 후 시나리오를 시작하세요.' -ForegroundColor Green
    Write-Detail '공격 시나리오 시작: powershell -ExecutionPolicy Bypass -File .\attack.ps1' Gray
    Write-Detail '시연 종료 후 정리 : powershell -ExecutionPolicy Bypass -File .\start.ps1 -Stop' Gray
} catch {
    Write-Host "`n❌ 시연 환경 준비 실패: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
