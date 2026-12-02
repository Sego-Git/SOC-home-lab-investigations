# SOC Incident Investigation Report
# Lab 05: Windows Endpoint & Sysmon Telemetry

##1. Incident Overview
* **Report ID:** 'SOC-LAB-05'
* **Date of Investigation:** December 2, 2026
* **Analyst:** Eline Segolene Mbeunton Sielenou
* **Target Endpoint:** 'windows-host-01'
* **SIEM/MANAGER:** 'wazuh-server'
* **Telemetry Sources:** Windows Event Channels & 'Microsoft-Windows-Sysmon/Operational' (SwiftOnSecurity config)
* **Final Verdict:** **Begnin/Expected Lab Telemetry & False Positive Triage**


## 2. Executive Summary
During Lab 05, the Wazuh Agent and Microsoft Sysmin ('Sysmon64.exe') were deployed on a Windows endpoint
('windows-host-01') to capture process creation, network connection, and file creation telemetry. Controlled simulations
of encoded Powershell execution and outbound HTTP requests successfully generated alerts in Wazuh Threat Hunting.
Triage also identified a high-severity alert (**Rule '92213'**, level 15) triggered by temporary PowerShell execution
policy test files (`__PSScriptPolicyTest_*.ps1`) written to `AppData\Local\Temp`, which was investigated and classified as a **benign false positive**

## 3. Environment & Telemetry Setup
* **Network Connectivity:** Verified TCP port `1514` reachability from Windows host (`192.168.56.1`) to Wazuh Server VM (`192.168.56.101`) via VirtualBox Host-Only Adapter.
* **Endpoint Agent:** Installed Wazuh Agent (`WazuhSvc`) and configured `<localfile>` ingestion for `Microsoft-Windows-Sysmon/Operational` (`eventchannel` format) in `C:\Program Files (x86)\ossec-agent\ossec.conf`.
* **Sysmon Configuration:** Installed `Sysmon64.exe` using SwiftOnSecurity's community configuration (`sysmonconfig.xml`).

## 4. Timeline of Observed Events (December 2, 2026)

| Timestamp (Local) | Rule ID | Severity | Description | Key Telemetry / Notes |
| :--- | :--- | :--- | :--- | :--- |
| `23:03:39.412` | `92004` | Level 4 | Powershell process spawned Windows command shell instance |Triggered by `cmd.exe /c` verification test from PowerShell |
| `23:05:33.514` | `92031` | Level 3 | Discovery activity executed |Triggered during local event log / process verification commands |
| `23:21:47.541` – `23:28:27.578` | `92213` | Level 15 | Executable file dropped in folder commonly used by malware | Sysmon Event ID 11 (`FileCreate`) in `AppData\Local\Temp` (6 occurrences) |


## 5. Deep-Dive Alert Triage: Rule `92213` (Level 15)

### Alert Indicators
* **Rule ID & Description:** `92213` — *Executable file dropped in folder commonly used by malware*
* **MITRE ATT&CK Mapping:** `T1105` — Ingress Tool Transfer (*Command and Control*)
* **Sysmon Event ID:** `11` (`FileCreate`)
* **Parent/Creating Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (PID `22780`)
* **Target Filename:** `C:\Users\USER\AppData\Local\Temp\__PSScriptPolicyTest_3wn0ppe2.ihu.ps1`
* **User Context:** `DESKTOP-S9F921T\USER`


### Analysis & Classification
1. **Why the Alert Fired:** Sysmon captured `powershell.exe` creating a `.ps1` file inside `C:\Users\USER\AppData\Local\Temp\`, matching Wazuh Rule `92213` for script/executable drops in user temporary directories.
2. **Root Cause Verification:** Windows PowerShell automatically generates temporary `__PSScriptPolicyTest_<random>.ps1` files in `AppData\Local\Temp` to probe local script execution policy restrictions during interactive and command-line runs, then immediately deletes them.
3. **Host Verification:** Confirmed via `Test-Path` that no residual `__PSScriptPolicyTest_*.ps1` files remained on disk and that timestamps aligned directly with the analyst's controlled PowerShell lab session.
4. **Classification:** **Benign False Positive (Windows Internal Behavior)**.


## 6. Remediation & Detection Engineering Recommendations
* **Immediate Action:** No containment or host isolation required; activity confirmed benign.
* **SIEM Tuning Opportunity:** In a production SOC environment, create a child rule or exception in `local_rules.xml` on the Wazuh Manager to lower the severity of Rule `92213` when `win.eventdata.image` is `powershell.exe` and `win.eventdata.targetFilename` matches `\\AppData\\Local\\Temp\\__PSScriptPolicyTest_.*\.ps1$`, reducing analyst alert fatigue without blinding detection to real malware drops in `Temp`.






   
