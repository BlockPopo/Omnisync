<#
.SYNOPSIS
    OmniSync 침해 사고 시나리오를 실시간으로 주입합니다 (발표용 터미널에서 실행).

.DESCRIPTION
    backend 폴더에서 incident_shipper.py --loop 를 포그라운드로 실행해
    컬러 로그 스트리밍을 이 터미널에 그대로 출력합니다. Ctrl+C 로 중지합니다.
    추가 인자는 그대로 시퍼에 전달됩니다 (예: --min-delay 0.2 --max-delay 0.8).

.EXAMPLE
    # ExecutionPolicy 오류 없이 실행하기 (프로젝트 루트에서)
    powershell -ExecutionPolicy Bypass -File .\attack.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\attack.ps1 --min-delay 0.2 --max-delay 0.8

.NOTES
    "이 시스템에서 스크립트를 실행할 수 없으므로..." 오류가 나면 위처럼
    -ExecutionPolicy Bypass 로 실행하세요. 현재 터미널 세션에만 적용하려면 다음도 가능합니다.
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    start.ps1 로 시연 환경을 먼저 띄운 뒤 실행하세요.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$BackendDir = Join-Path $PSScriptRoot 'backend'
$PythonExe = Join-Path $BackendDir 'venv\Scripts\python.exe'
$BackendPort = 8000

function Test-BackendListening {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        return $client.ConnectAsync('127.0.0.1', $BackendPort).Wait(300)
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

if (-not (Test-Path $PythonExe)) {
    Write-Host "❌ Python venv 가 없습니다: $PythonExe" -ForegroundColor Red
    exit 1
}
if (-not (Test-BackendListening)) {
    Write-Host "⚠ 백엔드(port $BackendPort)가 응답하지 않습니다. 대시보드에 반영되지 않을 수 있습니다 (먼저 start.ps1 실행)." -ForegroundColor Yellow
}

$env:PYTHONIOENCODING = 'utf-8'
Push-Location $BackendDir
try {
    & $PythonExe -u incident_shipper.py --loop @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
