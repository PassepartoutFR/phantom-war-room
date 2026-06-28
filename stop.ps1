# Arrete PHANTOM et libere le port 8765
$TargetPort = 8765

Write-Host ""
Write-Host "  PHANTOM - arret" -ForegroundColor Yellow
Write-Host ""

function Stop-PortListener {
    param([int]$Port)
    for ($i = 0; $i -lt 5; $i++) {
        $lines = netstat -ano | Select-String ":${Port}\s+.*LISTENING"
        if (-not $lines) { return $true }

        foreach ($line in $lines) {
            $procId = ($line -split '\s+')[-1]
            if ($procId -match '^\d+$' -and [int]$procId -gt 0) {
                Write-Host "  Arret PID $procId sur port $Port" -ForegroundColor DarkGray
                taskkill /F /PID $procId 2>$null | Out-Null
            }
        }
        Start-Sleep -Milliseconds 800
    }
    return -not (netstat -ano | Select-String ":${Port}\s+.*LISTENING")
}

if (Stop-PortListener -Port $TargetPort) {
    Write-Host "  Port $TargetPort libre." -ForegroundColor Green
    Write-Host ""
} else {
    Write-Host "  Impossible de liberer le port $TargetPort" -ForegroundColor Red
    netstat -ano | Select-String ":${TargetPort}"
    Write-Host ""
}