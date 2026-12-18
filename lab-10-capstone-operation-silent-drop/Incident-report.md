# SOC Incident Investigation Report
# Lab 10: Operation Silent Drop (Multi-Platform Capstone Correlation)

## 1. Executive Summary
A simulated end-to-end multi-platform intrusion chain(*Operation Silent Drop*) was executed and investigated across a **Windows10 endpoint('DESKTOP-S9F921T')**, an **Ubuntu Linux VM ('vboxuser@Ubuntu')**
and **WazuhSIEM**. The investigation verified telemetry pipeline health('WazuhSvc','Sysmon64','wazuh-agent' and 'ossec.log'), correlated Windows Registry Run Key persistence('T1547.001') and Base64-encoded PowerShell
execution ('T1059.001') via Sysmon Event IDs 13 and 1, triaged a local loopback HTTP listener ('127.0.0.1:8089') on Ubuntu using 'ss', 'tcpdump', and 'journalctl', and verified complete post-investigation artifact cleanup.

## 2. Environment and Telemetry Sources
***Windows Endpoint:** 'DESKTOP-S9F921T'('DESKTOP-S9F921T\USER')- 'WazuhSvc' and 'Sysmon64' active
***Linux Endpoint:** 'Ubuntu'('vboxuser')-'wazuh-agent' active, '/var/ossec/logs/ossec.log' verified
***SIEM/Logging:** Wazuh Manager and Agent('1514/tcp', 'ossec.log', 'alerts.json')
***Endpoint Telemetry(Windows):** 'Microsoft-Windows-Sysmon/Operational'- Event ID 13 (Registry Value Set) and Event ID 1(Process Create)
***Network and Host Telemetry (Ubuntu):** 'ss-tulnp', 'tcpdump' on loopback interface('lo'), 'python3 -m http.server', 'curl', and 'journalctl'('_COMM=sudo')
***Analysis Tooling:** PowerShell('Get-Service', 'Get-WinEvent',[Convert]::ToBase64String', '[Text.Encoding]::Unicode.GetBytes') and Bash CLI


## 3. Investiagtion Timeline and Findings

1. **Phase 1: Telemetry Pipeline Health Verification:**
* Confirmed `WazuhSvc` and `Sysmon64` services were `Running` on `DESKTOP-S9F921T`.
* Confirmed `wazuh-agent` was `active (running)` on Ubuntu and verified healthy recent status entries in `/var/ossec/logs/ossec.log` with no connection errors.
2. **Phase 2: Windows Registry Persistence ('T1547.001' /Sysmon Event ID 13):**
* At `12/18/2026 7:39:59 PM` (`2026-12-18 14:09:59.691 UTC`), `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`PID 26512`, `ProcessGuid: {f442cc6a-36c7-6b25-3531-000000005c00}`) wrote `C:\Windows\System32\notepad.exe` to:
`HKU\S-1-5-21-1355228209-967431754-3119863403-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Lab10_SilentDrop`
* Sysmon matched and tagged the event with `RuleName: T1060,RunKey` (`EventType: SetValue`).  
3. **Phase 3: Obfuscated PowerShell Execution (`T1059.001` / Sysmon Event ID 1):**
* Less than a second later at `12/18/2026 7:40:00 PM` (`2026-12-18 14:10:00.002 UTC`), `powershell.exe` (`PID 15892`, `ProcessGuid: {f442cc6a-3eb8-6b25-9b32-000000005c00}`, `IntegrityLevel: High`, `LogonId: 0x1FFB47`) launched with `-NoProfile -EncodedCommand`.
* De-obfuscating the UTF-16LE Base64 string revealed:
`Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Out-Null`
* Distinct `ProcessGuid` values confirmed two sequential PowerShell invocations rather than a parent-child spawn between the persistence write and encoded execution.  
4. **Phase 4: Ubuntu Local Listener, Packet Capture & Journal Triage:**
* Started a controlled HTTP listener (`python3 -m http.server 8089 --bind 127.0.0.1`) and confirmed socket ownership via `ss -tulnp | grep 8089`.
* Captured loopback (`lo`) traffic on port `8089` into `/tmp/lab10_lo_8089.pcap` during a `curl` request (`HTTP Status: 200`) and reviewed the packets with `tcpdump -nn -r /tmp/lab10_lo_8089.pcap`.
* Correlated `sudo` execution timestamps in `journalctl` (`sudo journalctl _COMM=sudo -n 5 --no-pager`).
5. **Phase 5: SIEM Check & Artifact Cleanup:**
* Checked `/var/ossec/logs/alerts/alerts.json` for recent Lab 10 indicators across both hosts.
* Removed `Lab10_SilentDrop` from `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`, stopped the temporary Python listener on port `8089`, deleted `/tmp/lab10_lo_8089.pcap`, `/tmp/lab10_http.log`, and `/tmp/lab10_tcpdump.log`, and verified port `8089` was closed.


## 4. Indicators & Artifacts
* **Windows Persistence Key (Removed):** `HKU\S-1-5-21-1355228209-967431754-3119863403-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Lab10_SilentDrop` -> `C:\Windows\System32\notepad.exe`
* **Process Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
* **Sysmon EID 13 Process:** `PID 26512` (`ProcessGuid: {f442cc6a-36c7-6b25-3531-000000005c00}`)
* **Sysmon EID 1 Process:** `PID 15892` (`ProcessGuid: {f442cc6a-3eb8-6b25-9b32-000000005c00}`)
* **File Hashes (EID 1):** `MD5=2E5A8590CF6848968FC23DE3FA1E25F1`, `SHA256=9785001B0DCF755EDDB8AF294A373C0B87B24...`
* **Decoded Command:** `Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Out-Null`
* **Ubuntu Test Listener & Temp Files (Cleaned):** `127.0.0.1:8089` (`python3 -m http.server`), `/tmp/lab10_lo_8089.pcap`, `/tmp/lab10_http.log`, `/tmp/lab10_tcpdump.log`


## 5. Defensive Takeaways

* **Verify telemetry first:** Confirming `WazuhSvc`, `Sysmon64`, `wazuh-agent`, and `ossec.log` before hunting prevents blind spots caused by silent agent disconnects.
* **Use `ProcessGuid` over `PID`:** Windows recycles PIDs over time, so Sysmon's globally unique `ProcessGuid` provides reliable cross-event correlation.
* **Combine host, network, and SIEM views:** Pairing Windows Registry/process monitoring (Sysmon EID 13 & 1), Linux socket/packet/journal triage (`ss`, `tcpdump`, `journalctl`), and Wazuh log ingestion closes detection gaps across mixed-OS environments.
* **Clean up after validation:** Removing test persistence keys, closing temporary listeners, and deleting `/tmp/*.pcap` files preserves clean baselines for future investigations.
















