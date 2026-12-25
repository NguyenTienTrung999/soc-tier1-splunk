# SOC Tier 1 Alert Triage & False Positive Tuning Report — `SPL-2026-002`

| Field | Value |
|---|---|
| **Report ID** | `SPL-2026-002` |
| **Date** | 2026-12-25 |
| **SIEM Platform** | Splunk Enterprise (Index: `soc_lab`, HEC Ingestion) |
| **Analyst** | SOC Tier 1 Analyst (`NguyenTienTrung`) |
| **Scope** | Windows 11 (`win11-endpoint`) & Ubuntu 22.04 (`linux-web-target`) |

---

## 1. Triage Summary Matrix

| Case | Source / Detection | Verdict | MITRE ATT&CK | Tier 1 Disposition |
|---|---|---|---|---|
| **Case A** | Sysmon EventID `1`, `11`, `13` (`powershell.exe -EncodedCommand` + `Startup\SOCLabSim.cmd` + HTTP beacon) | **True Positive (High)** | `T1059.001`, `T1547.001`, `T1071` | **Escalate to Tier 2** & execute endpoint containment/cleanup |
| **Case B** | Sysmon EventID `1` (`powershell.exe -File G:\Code\SOC\lab\splunk\soc_admin_backup.ps1`) | **False Positive (Benign)** | N/A | **Close alert** & add exclusion filter (`NOT CommandLine="*soc_admin_backup.ps1*"`) |
| **Case C** | Nginx (`nginx:access`) + OpenSSH (`linux_secure`) multi-service attack from `172.19.0.1` | **True Positive (High)** | `T1190`, `T1595.003`, `T1110.001` | **Escalate to Tier 2** for firewall/WAF IP block after confirming zero host compromise |

---

## 2. Detailed Investigation Findings

### Case A — Obfuscated PowerShell & Startup Persistence (**True Positive**)
- **Telemetry:** Sysmon `EventID 1` recorded `powershell.exe` (`PID 10992`, `IntegrityLevel: High`, `SHA256: 95CE2ACBC6CD9D7F4A22759D39A8D40FC2A53CEEECEF068EF856849F0D2076961`) launched with `-WindowStyle Hidden -EncodedCommand UwBlAHQ...`.
- **Follow-on Artifacts:**
  - `EventID 11` (Sysmon Rule `T1023`): `powershell.exe` (`PID 10308`) created `C:\Users\ADMIN\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\SOCLabSim.cmd`.
  - `EventID 13`: `sihost.exe` recorded `HKU\...\CurrentVersion\RunNotification\StartupTNotiSOCLabSim.cmd` (`DWORD 0x00000004`).
  - Correlated Nginx logs showed 2 HTTP `200` requests to `/login.php?lab=beacon_check` (`User-Agent: WindowsPowerShell/5.1`).
- **Containment & Eradication:** Removed `SOCLabSim.cmd` from Startup, removed `C:\Users\Public\soc_lab_drop.txt`, and verified clean host state.

### Case B — Approved Admin Disk Check Script (**False Positive — Tuned**)
- **Telemetry:** Sysmon `EventID 1` triggered broad PowerShell monitoring for `powershell.exe -NoProfile -ExecutionPolicy Bypass -File G:\Code\SOC\lab\splunk\soc_admin_backup.ps1`.
- **Verification:** Script path is in an authorized admin directory, uses plain-text commands (no Base64/obfuscation), creates no persistence keys/files, and initiates zero network traffic.
- **Alert Tuning:** Updated the scheduled Splunk alert (`SOC Lab - Suspicious Encoded PowerShell (T1059.001)`) to require `-EncodedCommand` and explicitly exclude `soc_admin_backup.ps1`, preventing recurring Tier 1 alert fatigue.

### Case C — Multi-Service Web & SSH Probing from `172.19.0.1` (**True Positive**)
- **Correlation:** `172.19.0.1` triggered SQL Injection (`1`× HTTP `200`), Sensitive File Scanning (`10`× `404`, `2`× `302`), Simulated Beacon (`2`× `200`), and SSH Brute-Force (`11` invalid-user attempts across `admin_fake` and `hacker`).
- **Threat Intelligence & Host Check:**
  - `ioc_enrich.py` classified `172.19.0.1` as **RFC1918 Private/Internal** (avoiding leakage of internal IPs to public TI APIs).
  - Linux CLI checks (`lastlog`, `iptables -L -n`, `ps aux`) confirmed **0 unauthorized interactive sessions** and **no rogue processes or listeners**.
