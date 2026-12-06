# Tạo 2 shortcut ngoài Desktop: "SOC-UEBA Start" và "SOC-UEBA Stop".
# Chạy:  powershell -ExecutionPolicy Bypass -File scripts\windows\make_shortcuts.ps1
$Here = $PSScriptRoot
$Desktop = [Environment]::GetFolderPath("Desktop")
$Shell = New-Object -ComObject WScript.Shell
$Ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

foreach ($s in @(
        @{ name = "SOC-UEBA Start"; file = "soc_start.ps1"; icon = "imageres.dll,1"; desc = "Bat Elasticsearch, Kibana va web SOC/UEBA" },
        @{ name = "SOC-UEBA Stop"; file = "soc_stop.ps1"; icon = "imageres.dll,93"; desc = "Tat web SOC/UEBA, Kibana va Elasticsearch" })) {
    $lnk = $Shell.CreateShortcut((Join-Path $Desktop "$($s.name).lnk"))
    $lnk.TargetPath = $Ps
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Here $s.file)`""
    $lnk.WorkingDirectory = (Resolve-Path "$Here\..\..").Path
    $lnk.IconLocation = "$env:SystemRoot\System32\$($s.icon)"
    $lnk.Description = $s.desc
    $lnk.Save()
    Write-Host "Da tao: $(Join-Path $Desktop "$($s.name).lnk")"
}
