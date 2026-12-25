"""Multi-source Splunk HEC log shipper for SOC Lab 2 (Linux Nginx/SSH + Windows Sysmon)."""

import json
import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

HEC_URL = os.getenv("SPLUNK_HEC_URL", "https://127.0.0.1:8088/services/collector/event")
HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")
INDEX = os.getenv("SPLUNK_INDEX", "soc_lab")
SYSMON_LIMIT = int(os.getenv("SYSMON_LIMIT", "250"))

# shortcut: skips TLS cert verification for localhost Docker Splunk HEC; verify certs in production
SSL_CTX = ssl._create_unverified_context()


def parse_sysmon_xml(xml_text):
    """Parse wevtutil Sysmon XML output into flat JSON-ready dicts."""
    events = []
    root = ET.fromstring(f"<Events>{xml_text}</Events>")
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for ev in root.findall("e:Event", ns):
        sys_node = ev.find("e:System", ns)
        data_node = ev.find("e:EventData", ns)
        if sys_node is None:
            continue
        record = {}
        eid = sys_node.find("e:EventID", ns)
        comp = sys_node.find("e:Computer", ns)
        tc = sys_node.find("e:TimeCreated", ns)
        if eid is not None and eid.text:
            record["EventID"] = int(eid.text)
        if comp is not None and comp.text:
            record["Computer"] = comp.text
        if tc is not None and "SystemTime" in tc.attrib:
            record["SystemTime"] = tc.attrib["SystemTime"]
        if data_node is not None:
            for item in data_node.findall("e:Data", ns):
                name = item.attrib.get("Name")
                if name and item.text:
                    record[name] = item.text
        if record:
            events.append(record)
    return events


def post_hec_batch(payloads):
    if not payloads:
        return 0
    body = "\n".join(json.dumps(p) for p in payloads).encode("utf-8")
    req = urllib.request.Request(HEC_URL, data=body, method="POST")
    req.add_header("Authorization", f"Splunk {HEC_TOKEN}")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=SSL_CTX, timeout=20) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        if res.get("code") != 0:
            raise RuntimeError(f"HEC error: {res}")
    return len(payloads)


def read_docker_log(container, path):
    out = subprocess.run(
        ["docker", "exec", container, "cat", path],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if out.returncode != 0:
        return []
    return [line for line in out.stdout.splitlines() if line.strip()]


def read_windows_sysmon(limit=SYSMON_LIMIT):
    query = "*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=13)]]"
    out = subprocess.run(
        ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", f"/q:{query}", f"/c:{limit}", "/rd:true", "/f:xml"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if out.returncode != 0 or not out.stdout.strip():
        return []
    return parse_sysmon_xml(out.stdout)


def self_check():
    sample = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>1</EventID><Computer>WIN11</Computer><TimeCreated SystemTime="2026-12-25T14:00:00Z"/></System>'
        '<EventData><Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data>'
        '<Data Name="CommandLine">powershell.exe -EncodedCommand ZQBjAGgAbwA=</Data></EventData></Event>'
    )
    parsed = parse_sysmon_xml(sample)
    assert len(parsed) == 1 and parsed[0]["EventID"] == 1
    assert "EncodedCommand" in parsed[0]["CommandLine"]
    print("Self-check passed.")


def main():
    if "--self-check" in sys.argv:
        self_check()
        return 0
    if not HEC_TOKEN:
        print("Error: set SPLUNK_HEC_TOKEN before running (e.g., $env:SPLUNK_HEC_TOKEN='your-token').", file=sys.stderr)
        return 2

    batches = []
    nginx_lines = read_docker_log("linux-web-target", "/var/log/nginx/access.log")
    for line in nginx_lines:
        batches.append({
            "index": INDEX, "host": "linux-web-target",
            "source": "/var/log/nginx/access.log", "sourcetype": "nginx:access", "event": line,
        })

    ssh_lines = read_docker_log("linux-web-target", "/var/log/auth.log")
    for line in ssh_lines:
        batches.append({
            "index": INDEX, "host": "linux-web-target",
            "source": "/var/log/auth.log", "sourcetype": "linux_secure", "event": line,
        })

    sysmon_events = read_windows_sysmon()
    for ev in sysmon_events:
        batches.append({
            "index": INDEX, "host": "win11-endpoint",
            "source": "WinEventLog:Microsoft-Windows-Sysmon/Operational",
            "sourcetype": "sysmon:json", "event": ev,
        })

    try:
        sent = 0
        for i in range(0, len(batches), 100):
            sent += post_hec_batch(batches[i:i + 100])
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"HEC HTTP {exc.code}: {detail}", file=sys.stderr)
        print(f"Hint: verify index '{INDEX}' exists and is allowed for the HEC token.", file=sys.stderr)
        return 1

    print(f"Shipped {sent} events to Splunk index='{INDEX}': "
          f"nginx={len(nginx_lines)}, ssh={len(ssh_lines)}, sysmon={len(sysmon_events)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
