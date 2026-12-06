# Bật toàn bộ hệ thống SOC/UEBA: Elasticsearch + Kibana (chạy nền, tách khỏi cửa sổ) rồi web SOC.
# Dùng qua shortcut "SOC-UEBA Start" ngoài Desktop (tạo bằng scripts\windows\make_shortcuts.ps1).
# Web chạy trong cửa sổ này: ĐỪNG đóng cửa sổ khi đang dùng. Tắt hết: shortcut "SOC-UEBA Stop".
$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$Py = Join-Path $Repo "ml\.venv\Scripts\python.exe"
$ElasticHome = "F:\soc-ueba-data\elastic"
$Host.UI.RawUI.WindowTitle = "SOC/UEBA - dang chay (dung dong cua so nay)"

function Test-Port($port) {
    [bool](Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue)
}

function Open-WhenReady {
    # Tiến trình ẩn: chờ web trả lời rồi mở trình duyệt (web SOC + Kibana).
    $cmd = @'
for ($i = 0; $i -lt 360; $i++) {
    try { if ((Invoke-WebRequest "http://127.0.0.1:8000/healthz" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200) { break } } catch {}
    Start-Sleep -Seconds 5
}
Start-Process "http://127.0.0.1:8000"
Start-Process "http://127.0.0.1:5601"
'@
    Start-Process powershell -WindowStyle Hidden -ArgumentList "-NoProfile", "-Command", $cmd
}

if (-not (Test-Path $Py)) {
    Write-Host "Khong tim thay Python cua du an: $Py" -ForegroundColor Red
    Read-Host "Nhan Enter de dong"; exit 1
}
if (-not (Test-Path "F:\")) {
    Write-Host "Khong thay o F: (du lieu + Elastic nam o F:\soc-ueba-data)" -ForegroundColor Red
    Read-Host "Nhan Enter de dong"; exit 1
}

# Web đã chạy rồi → chỉ mở trình duyệt.
if (Test-Port 8000) {
    Write-Host "He thong dang chay san - mo trinh duyet." -ForegroundColor Green
    Start-Process "http://127.0.0.1:8000"; Start-Process "http://127.0.0.1:5601"
    Start-Sleep -Seconds 3; exit 0
}

# Dọn file PID cũ (sau khi khởi động lại máy, PID có thể trỏ sang tiến trình khác → bị tưởng là đang chạy).
foreach ($svc in @(@{n = "es"; port = 9200 }, @{n = "kibana"; port = 5601 })) {
    $f = Join-Path $ElasticHome "$($svc.n).pid"
    if ((Test-Path $f) -and -not (Test-Port $svc.port)) {
        $id = (Get-Content $f -Raw).Trim()
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if (-not $p -or $p.ProcessName -notin @("cmd", "java", "node")) {
            Remove-Item $f -Force
            Write-Host "Da xoa file PID cu: $f"
        }
    }
}

Write-Host "Dang bat Elasticsearch -> Kibana -> web. Kibana tren may nay mat 5-10 phut." -ForegroundColor Cyan
Write-Host "Trinh duyet se tu mo khi web san sang: http://127.0.0.1:8000 (Kibana: http://127.0.0.1:5601)"
Write-Host ""
Open-WhenReady
Set-Location $Repo
$env:PYTHONIOENCODING = "utf-8"
& $Py -m soc.start
Write-Host ""
Write-Host "Web da dung. (Elasticsearch/Kibana van chay nen - tat bang shortcut SOC-UEBA Stop.)" -ForegroundColor Yellow
Read-Host "Nhan Enter de dong"
