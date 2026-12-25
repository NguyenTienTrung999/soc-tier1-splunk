# SOC Tier 1 SPL Threat Hunting & Alert Tuning Cheatsheet

All queries below were validated against Splunk Enterprise (`index=soc_lab`) ingesting `sysmon:json`, `nginx:access`, and `linux_secure`.

## 1. Multi-Source Log Health & Volume Check
```spl
index=soc_lab
| stats count by host, sourcetype
```

## 2. Windows PowerShell Triage — True Positive vs. False Positive (Sysmon Event ID 1)
Uses `| spath` to parse raw JSON fields when no Windows TA `props.conf` is installed, then tags obfuscated Base64 commands vs. approved admin scripts.
```spl
index=soc_lab sourcetype="sysmon:json"
| spath
| search EventID=1 Image="*powershell.exe*"
| eval verdict=case(
    match(CommandLine,"(?i)EncodedCommand"), "TRUE POSITIVE (T1059.001)",
    match(CommandLine,"(?i)soc_admin_backup"), "FALSE POSITIVE (Admin Script)",
    1=1, "OTHER"
  )
| where verdict!="OTHER"
| table _time, verdict, Computer, User, CommandLine
```

## 3. Windows Persistence Hunting — Startup Folder & Registry Run Keys (Sysmon ID 11 & 13)
```spl
index=soc_lab sourcetype="sysmon:json"
| spath
| search (EventID=11 OR EventID=13) (TargetFilename="*SOCLabSim*" OR TargetFilename="*soc_lab_drop*" OR TargetObject="*SOCLabSim*")
| table _time, EventID, Image, TargetFilename, TargetObject, Details
```

## 4. Web SQL Injection, Sensitive File Scanning & C2 Beacon Detection (Nginx)
```spl
index=soc_lab sourcetype="nginx:access"
| rex "^(?<src_ip>\S+) \S+ \S+ \[[^\]]+\] \"(?<method>\S+) (?<uri>\S+) [^\"]+\" (?<status>\d+)"
| eval attack_type=case(
    match(uri,"(?i)UNION|SELECT|%27"), "SQL Injection (T1190)",
    match(uri,"(?i)\.env|\.git|backup\.sql|wp-login|phpinfo"), "Sensitive File Scan (T1595.003)",
    match(uri,"beacon_check"), "Simulated C2 Beacon (T1071)",
    1=1, "Normal"
  )
| where attack_type!="Normal"
| stats count, values(uri) as targeted_uris by src_ip, attack_type, status
```

## 5. SSH Brute-Force Threshold Detection (Linux `auth.log`)
```spl
index=soc_lab sourcetype="linux_secure" "Invalid user"
| rex "Invalid user (?<user>\S+) from (?<src_ip>\S+)"
| stats count as failed_attempts, values(user) as targeted_users by src_ip
| where failed_attempts >= 5
```

## 6. Tuned Scheduled Detection Alert (False Positive Excluded)
Saved as **`SOC Lab - Suspicious Encoded PowerShell (T1059.001)`** (`Number of Results > 0`, Severity: **High**):
```spl
index=soc_lab sourcetype="sysmon:json"
| spath
| search EventID=1 Image="*powershell.exe*" CommandLine="*-EncodedCommand*" NOT CommandLine="*soc_admin_backup.ps1*"
| table _time, Computer, User, ParentImage, CommandLine
```
