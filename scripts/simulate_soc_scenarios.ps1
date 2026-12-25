param(
    [ValidateSet("run", "cleanup")]
    [string]$Action = "run"
)

$dropFile    = "C:\Users\Public\soc_lab_drop.txt"
$startupFile = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\SOCLabSim.cmd"
$runKey      = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$valName     = "SOCLabSim"

if ($Action -eq "cleanup") {
    Get-Process cmd -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "*SOC-LAB-SIM*" } | Stop-Process -Force -ErrorAction SilentlyContinue
    if (Get-ItemProperty -Path $runKey -Name $valName -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $runKey -Name $valName -Force -ErrorAction SilentlyContinue
        Write-Output "[CLEANUP] Removed Registry Run key: $runKey\$valName"
    }
    foreach ($f in @($startupFile, $dropFile)) {
        if (Test-Path $f) {
            Remove-Item -Path $f -Force
            Write-Output "[CLEANUP] Removed file: $f"
        }
    }
    Write-Output "[CLEANUP] Lab artifacts removed cleanly."
    exit 0
}

Write-Output "=== [1/2] Running TRUE POSITIVE simulation (Encoded PowerShell + Drop + Persistence + Local Beacon) ==="
# Harmless lab commands encoded in Base64 to trigger Sysmon Event IDs 1, 3, 11, and 13
$tpScript = @"
Set-Content -Path '$dropFile' -Value 'SOC Lab 2 simulated artifact (safe to delete)'
Set-Content -Path '$startupFile' -Value '@echo off & rem SOC Lab 2 benign persistence test (T1547.001)'
try { New-ItemProperty -Path '$runKey' -Name '$valName' -Value 'cmd.exe /c echo SOCLabSim' -PropertyType String -Force | Out-Null } catch {}
try { Invoke-WebRequest -Uri 'http://127.0.0.1:8080/login.php?lab=beacon_check' -UseBasicParsing -TimeoutSec 3 | Out-Null } catch {}
Start-Process cmd.exe -ArgumentList '/k title SOC-LAB-SIM && echo [SOC Lab 2] Simulated Process for Process Explorer (safe to close after screenshot)'
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($tpScript))
powershell.exe -NoProfile -EncodedCommand $encoded
Write-Output "[TP] Triggered Encoded PowerShell (T1059.001), file drop (EventID 11), Startup/Run persistence '$valName' (T1547.001), local HTTP beacon (EventID 3), and visible cmd.exe."

Start-Sleep -Seconds 2

Write-Output "=== [2/2] Running FALSE POSITIVE simulation (Approved Admin Maintenance Script) ==="
$fpScript = "G:\Code\SOC\lab\splunk\soc_admin_backup.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fpScript
Write-Output "[FP] Ran legitimate admin script '$fpScript' (no obfuscation, no persistence, no network call)."

Write-Output ""
Write-Output "Next: inspect Process Explorer (cmd.exe -> SOC-LAB-SIM), Autoruns (Logon tab -> SOCLabSim), and TCPView, then run:"
Write-Output "  python G:\Code\SOC\lab\splunk\ship_logs_to_splunk.py"
Write-Output "When done taking screenshots, clean up with:"
Write-Output "  powershell -ExecutionPolicy Bypass -File G:\Code\SOC\lab\splunk\simulate_soc_scenarios.ps1 -Action cleanup"
