# PHANTOM War Room - demarrage
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$TargetPort = 8765

Write-Host ""
Write-Host "  PHANTOM War Room" -ForegroundColor Cyan
Write-Host ""

function Stop-PortListener {
    param([int]$Port)
    for ($i = 0; $i -lt 5; $i++) {
        $lines = netstat -ano | Select-String ":${Port}\s+.*LISTENING"
        if (-not $lines) { return $true }
        foreach ($line in $lines) {
            $procId = ($line -split '\s+')[-1]
            if ($procId -match '^\d+$' -and [int]$procId -gt 0) {
                Write-Host "Port $Port occupe (PID $procId) - arret..." -ForegroundColor Yellow
                taskkill /F /PID $procId 2>$null | Out-Null
            }
        }
        Start-Sleep -Milliseconds 800
    }
    return -not (netstat -ano | Select-String ":${Port}\s+.*LISTENING")
}

if (-not (Stop-PortListener -Port $TargetPort)) {
    Write-Host "ERREUR: port $TargetPort toujours occupe. Lance .\stop.ps1 puis reessaie." -ForegroundColor Red
    Write-Host ""
    exit 1
}

Write-Host "[1/3] Backend Python..." -ForegroundColor Yellow
Set-Location "$Root\backend"
python -m pip install -q -r requirements.txt

Write-Host "[2/3] Frontend React..." -ForegroundColor Yellow
Set-Location "$Root\frontend"
if (-not (Test-Path "node_modules")) {
    npm install
}
npm run build

Write-Host "[3/3] Lancement sur http://localhost:${TargetPort}" -ForegroundColor Green
Write-Host ""
Write-Host "  Astuce: saisis une URL personnalisee dans l'UI pour scanner ta cible" -ForegroundColor DarkGray
Write-Host "  Arret:  .\stop.ps1" -ForegroundColor DarkGray
Write-Host ""
Set-Location "$Root\backend"
Start-Process "http://localhost:${TargetPort}"
python -m uvicorn main:app --host 0.0.0.0 --port $TargetPort