# SOC Incident Investigation Report
# Multi-Stage Dropper Simulation & Process Correlation

##1. Incident Overview
* **Report ID:** 'SOC-LAB-06'
* **Date of Investigation:** December 4, 2026
* **Analyst:** Eline Segolene Mbeunton Sielenou
* **Target Endpoint:**'windows-host-01'
* **SIEM/Manager:** 'Wazuh-server'
* **Telemetry Sources:** Wazuh Agent & 'Microsoft-Windows-Sysmon/Operational'(Event IDs '11', '1' and '3')
* **Final Verdict:** **Controlled Simulation (Benign Masquerade Test — Renamed `whoami.exe` + Outbound HTTP Check)**

## 2. Executive Summary
During Lab 06, a controlled three-stage attack chain (**Drop → Execute → Connect**) was simulated on `windows-host-01` 
and investigated across Sysmon telemetry and Wazuh high-severity alerts. 
An elevated PowerShell session (`PID 34112`) copied Windows' legitimate `whoami.exe` binary into `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe` 
(triggering Sysmon **Event ID 11** and Wazuh alert detection), executed the renamed binary (`PID 12252`, generating Sysmon **Event ID 1**), and performed 
an outbound HTTP check (`Invoke-WebRequest` to `example.com`, generating Sysmon **Event ID 3**). Forensic inspection confirmed the binary was no longer present
on disk during post-execution checks (`Test-Path` / `Get-Item` returned not found), but Sysmon telemetry preserved the full `SHA256` hash (`1D4902A04D99E8CCBFE7085E63155955FEE397449D386453F6C452AE407B8743`), 
`OriginalFileName` (`whoami.exe`), and `ParentProcessGuid` link back to the originating PowerShell process.



## 3. Attack Chain & Event Timeline (December 4, 2026)

| Time (UTC) | Time (Local IST) | Stage | Source / Event | Process / Artifact Details |
| :--- | :--- | :--- | :--- | :--- |
| `17:07:45.651` | `22:37:46.434` (Wazuh) | **Drop** | Wazuh Alert / Sysmon **EID 11** (`FileCreate`) | `powershell.exe` (`PID 34112`, `ProcessGuid: {f442cc6a-eee5-6b12-ab59-000000005700}`) created `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe` (`ruleName: EXE`) |
| `17:14:15.618` | `22:44:18` | **Execute** | Sysmon **EID 1** (`ProcessCreate`) | `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe` (`PID 12252`, `ProcessGuid: {f442cc6a-f4e7-6b12-ae5a-000000005700}`, High Integrity) spawned by `powershell.exe` (`PID 34112`) |
| Post-Execution | `~22:44` | **Connect** | Sysmon **EID 3** (`NetworkConnect`) | Outbound connection initiated from PowerShell session (`Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing`) |


## 4. Forensic Correlation & Masquerading Analysis

### Process Lineage Correlation (`ProcessGuid` & `ParentProcessGuid`)
* **Originating Parent Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  * **Process ID (`PID`):** `34112`
  * **Process GUID:** `{f442cc6a-eee5-6b12-ab59-000000005700}`
  * **User Context:** `DESKTOP-S9F921T\USER` (`IntegrityLevel: High`)
* **Spawned Child Process:** `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe`
  * **Process ID (`PID`):** `12252`
  * **Process GUID:** `{f442cc6a-f4e7-6b12-ae5a-000000005700}`
  * **Parent Process ID / GUID:** `34112` / `{f442cc6a-eee5-6b12-ab59-000000005700}`
* **Correlation Proof:** Matching `ParentProcessGuid` (`{f442cc6a-eee5-6b12-ab59-000000005700}`) in the Sysmon Event ID 1 record directly links the executed `lab06_payload.exe` instance to the same `powershell.exe` process that created the file in `AppData\Local\Temp` during Sysmon Event ID 11.

### Masquerading & Hash Verification (`T1036`)
* **Execution Path (`Image`):** `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe`
* **Embedded Metadata (`OriginalFileName`):** `whoami.exe` (`Description: whoami - displays logged on user information`, `Company: Microsoft Corporation`)
* **Preserved Hashes (from Sysmon EID 1):**
  * **SHA-256:** `1D4902A04D99E8CCBFE7085E63155955FEE397449D386453F6C452AE407B8743`
  * **MD5:** `A4A6924F3EAF97981323703D38FD99C4`
  * **IMPHASH:** `7FF0758B766F747CE57DFAC70743FB88`
* **Finding:** Even after `lab06_payload.exe` was no longer present on disk during `Get-Item` / `Test-Path` checks, Sysmon Event ID 1 preserved the exact file hashes and metadata—demonstrating a renamed `whoami.exe` masquerading inside a user `Temp` folder rather than an external malware payload.



## 5. Indicators of Compromise (IoCs) — Lab Simulation Artifacts

| Indicator Type | Value | Context |
| :--- | :--- | :--- |
| **File Path** | `C:\Users\USER\AppData\Local\Temp\lab06_payload.exe` | Dropped and executed test binary |
| **SHA-256 Hash** | `1D4902A04D99E8CCBFE7085E63155955FEE397449D386453F6C452AE407B8743` | Captured in Sysmon Event ID 1 |
| **MD5 Hash** | `A4A6924F3EAF97981323703D38FD99C4` | Captured in Sysmon Event ID 1 |
| **Process GUIDs** | `{f442cc6a-eee5-6b12-ab59-000000005700}` (parent), `{f442cc6a-f4e7-6b12-ae5a-000000005700}` (child) | End-to-end execution lineage |
| **Network Target** | `http://example.com` | Simulated outbound HTTP request |


## 6. Containment, Eradication & Lessons Learned
* **Endpoint State Check:** Verified `Test-Path "$env:LOCALAPPDATA\Temp\lab06_payload.exe"` returned `False`, confirming no residual test executable remained in the user's `Temp` directory.
* **Key SOC Takeaway:** Missing files on disk do not end an investigation—correlating `ProcessGuid` and `ParentProcessGuid` across Sysmon Event IDs `11`, `1`, and `3` inside Wazuh allows analysts to reconstruct file drops, process execution, hashes, and parent-child relationships even after a file is deleted or moved.



## 7. Evidence Artifacts
* PowerShell Sysmon Event ID 1 forensic output (`12/4/2026 10:44:18 PM`) showing `SHA256`, `OriginalFileName: whoami.exe`, and `ParentProcessGuid`.
* Wazuh alert table & expanded details (`Lab 06 Wazuh.PNG` and `Lab 06 Wazuh 2.PNG`) showing `eventID: 11`, `targetFilename: C:\Users\USER\AppData\Local\Temp\lab06_payload.exe`, and `processGuid: {f442cc6a-eee5-6b12-ab59-000000005700}`[cite: 8, 9].












