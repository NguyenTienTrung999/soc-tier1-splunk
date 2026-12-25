# SOC Tier 1 Home Lab — Splunk Enterprise SIEM, SPL Threat Hunting & Alert Tuning

Hands-on **SOC Analyst Tier 1** lab built on **Splunk Enterprise** (Docker) covering multi-source log onboarding via **HTTP Event Collector (HEC)**, **SPL threat hunting** (`spath`, `rex`, `eval`, `case`, `stats`, `where`), **True Positive vs. False Positive triage & rule tuning**, **scheduled alerting**, **SOC dashboarding**, **Linux CLI verification**, and **Python Threat Intelligence enrichment**.

> Companion Lab 01 (Wazuh SIEM + Custom XML/PCRE2 Rules + Python Healthcheck): [soc-tier1-wazuh](https://github.com/NguyenTienTrung999/soc-tier1-wazuh)

## Architecture

```mermaid
flowchart LR
  Win["Windows 11 Endpoint<br/>Sysmon (EventID 1,3,11,13)"] -->|wevtutil XML -> JSON| Shipper["ship_logs_to_splunk.py<br/>(HEC Shipper)"]
  Linux["Ubuntu 22.04 Target<br/>SSH auth.log + Nginx + DVWA"] -->|docker exec| Shipper
  Shipper -->|HTTPS POST :8088| Splunk["Splunk Enterprise<br/>Index: soc_lab"]
  Splunk --> SPL["SPL Threat Hunting<br/>& TP/FP Triage"]
  Splunk --> Alert["Scheduled Detection Alert<br/>(High - T1059.001)"]
  Splunk --> Dash["SOC Tier 1 Operations<br/>Dashboard (4 Panels)"]
  SPL -.->|IOC Triage| TI["ioc_enrich.py<br/>(RFC1918 Guard + TI APIs)"]
```

## Key Deliverables
- **Triage & Tuning Report (TP vs. FP):** [triage-report-TP-vs-FP.md](./triage-report-TP-vs-FP.md)
- **SPL Threat Hunting & Alert Cheatsheet:** [spl-queries.md](./spl-queries.md)
- **Splunk Enterprise Docker Setup:** [docker-compose.yml](./docker-compose.yml)
- **Automation & Lab Scripts:** [scripts/ship_logs_to_splunk.py](./scripts/ship_logs_to_splunk.py), [scripts/ioc_enrich.py](./scripts/ioc_enrich.py), [scripts/simulate_soc_scenarios.ps1](./scripts/simulate_soc_scenarios.ps1)

---

## 1. Data Onboarding (Custom Index & HTTP Event Collector)

Created a dedicated `soc_lab` index in Splunk Enterprise, enabled HEC token authentication (`splunk_hec_token`), and shipped **298 live events** across 3 sourcetypes (`sysmon:json`: 250, `linux_secure`: 30, `nginx:access`: 18).

![Splunk HEC Token Configured for soc_lab](./screenshots/01-splunk-hec-soc-lab.png)

![Multi-Source Ingestion Summary in Splunk](./screenshots/02-splunk-multi-source-stats.png)

---

## 2. Windows Endpoint Hunting — True Positive vs. False Positive Triage

Simulated two controlled PowerShell scenarios on Windows 11 and hunted them using **Sysmon Event IDs 1, 11, and 13** parsed via `| spath`:
- **True Positive (`T1059.001` & `T1547.001`):** Obfuscated `powershell.exe -EncodedCommand` executing a local C2-style beacon (`127.0.0.1:8080/login.php?lab=beacon_check`) and dropping Startup folder persistence (`Startup\SOCLabSim.cmd`), confirmed by both `EventID 11` (`powershell.exe`, Sysmon rule `T1023`) and `EventID 13` (`sihost.exe` -> `RunNotification\StartupTNotiSOCLabSim.cmd`).
- **False Positive (Benign Admin Activity):** Plain-text approved maintenance script (`soc_admin_backup.ps1`) with no obfuscation, no persistence, and no outbound connection — identified and excluded during alert tuning.

![Sysmon EventID 1 PowerShell JSON Forensics](./screenshots/05-splunk-sysmon-eventid1-json.png)

![Sysmon EventID 11 and 13 Persistence Detection](./screenshots/06-splunk-sysmon-persistence-table.png)

---

## 3. Web & Linux Intrusion Hunting (`rex`, `eval`, `stats`, `where`)

Extracted fields from unstructured Nginx and OpenSSH logs using `rex` and classified attacks by MITRE ATT&CK technique:
- **Nginx (`nginx:access`):** SQL Injection (`T1190`, HTTP `200`), Sensitive File Scanning (`T1595.003`, 10× HTTP `404` + 2× `302`), and Simulated C2 Beacon (`T1071`, 2× `200`) — all originating from `172.19.0.1`.
- **OpenSSH (`linux_secure`):** Correlated 11 failed login attempts targeting non-existent users (`admin_fake`, `hacker`) using threshold filtering (`where failed_attempts >= 5`).

![Nginx Web Attack Classification via SPL](./screenshots/08-splunk-web-attacks-stats.png)

![SSH Brute-Force Aggregation via SPL](./screenshots/10-splunk-ssh-bruteforce-stats.png)

---

## 4. Detection Engineering — Tuned Scheduled Alert & Triggered Alerts

Converted the tuned PowerShell SPL query (explicitly excluding `soc_admin_backup.ps1` to eliminate False Positive noise) into a **Scheduled Alert (`SOC Lab - Suspicious Encoded PowerShell (T1059.001)`)** with **High** severity and validated live firing under **Activity -> Triggered Alerts**.

![Save As Scheduled Alert Configuration](./screenshots/12-splunk-save-as-alert-config.png)

![High-Severity Triggered Alerts in Splunk](./screenshots/13-splunk-triggered-alerts.png)

---

## 5. SOC Tier 1 Operations Dashboard

Consolidated all four monitoring views (**Events by Log Source**, **Web Attacks & C2 Beacon**, **Windows PowerShell Triage TP vs. FP**, and **SSH Brute-Force Sources**) into a single live Splunk dashboard.

![SOC Tier 1 Operations Dashboard](./screenshots/14-splunk-soc-operations-dashboard.png)

---

## 6. Threat Intelligence Enrichment & Linux Host Verification

- **Python IOC Enrichment ([scripts/ioc_enrich.py](./scripts/ioc_enrich.py)):** Automatically guards RFC1918 private IPs (`172.19.0.1` skipped from external TI lookup to prevent internal metadata leakage) and enriches public IPs with GeoIP/ASN plus optional VirusTotal & AbuseIPDB API scores.
- **Linux Host Triage:** Verified `lastlog` (zero interactive logins), `iptables -L -n` (firewall chain audit), and `ps aux` (confirmed only authorized `sshd`, `nginx`, `rsyslogd`, `cron`, `wazuh-agentd` processes running).

![Python IOC Enrichment and Linux Host Verification](./screenshots/15-ioc-enrichment-and-linux-triage.png)
