# Tắt toàn bộ hệ thống SOC/UEBA: web SOC, Kibana, Elasticsearch.
$Repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$Py = Join-Path $Repo "ml\.venv\Scripts\python.exe"
$Host.UI.RawUI.WindowTitle = "SOC/UEBA - dang tat"

# Web: các tiến trình python chạy soc.start / soc.api.main.
$web = Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
    Where-Object { $_.CommandLine -match "soc\.start|soc\.api\.main" }
foreach ($p in $web) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    Write-Host "Da tat web (pid $($p.ProcessId))"
}
if (-not $web) { Write-Host "Web khong chay." }

Set-Location $Repo
$env:PYTHONIOENCODING = "utf-8"
& $Py -m soc.elastic.elastic_ctl stop
Write-Host ""
Write-Host "Da tat xong." -ForegroundColor Green
Start-Sleep -Seconds 4
