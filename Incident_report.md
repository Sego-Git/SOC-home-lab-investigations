# Lab 07: Wazuh False-Positive Tuning & Windows Registry Run Key Persistence (T1547.001)

## 1. Executive Summary
Report ID: 'SOC-LAB-07'
Date of Investigation: December 9, 2026
Analyst: Eline Segolene Mbeunton Sielenou
Target Endpoint:'windows-host-01'
SIEM/Manager: 'Wazuh-server'
This investigation covers two connected SOC workflows across a Wazuh SIEM server (`wazuh-server`, `192.168.56.101`) and a Windows 10 endpoint (`windows-host-01` / `DESKTOP-S9F921T`):
1. **SIEM Detection Engineering (False-Positive Tuning):** Added a targeted child rule in `/var/ossec/etc/rules/local_rules.xml` (`rule id="100101"`, `level="0"`) scoped to `__PSScriptPolicyTest_` under `win.eventdata.targetFilename` tied to rule `92213` to suppress recurring PowerShell script-policy test noise without disabling broader detection.
2. **Endpoint Persistence & Telemetry Investigation:** Simulated user-context Registry `Run` key persistence (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) using a benign `notepad.exe` entry (`Lab07_PersistenceTest`), verified Sysmon Event ID 13 (`Registry value set`) locally via `Get-WinEvent`, and diagnosed an agent reconnection/rule-alerting gap after manager restarts.

## 2. Lab Environment & Artifacts
* **SIEM / Manager:** Wazuh Server (`192.168.56.101`) on VirtualBox Host-Only (`192.168.56.x`)
* **Monitored Endpoint:** `windows-host-01` (`DESKTOP-S9F921T`, Agent ID `002`, User `DESKTOP-S9F921T\USER`)
* **Telemetry & Tooling:** Sysmon (`Microsoft-Windows-Sysmon/Operational`, Event ID `13`), Wazuh Agent (`WazuhSvc`, `ossec.conf`, `ossec.log`), Wazuh Manager (`local_rules.xml`, `alerts.json`), PowerShell (`New-ItemProperty`, `Get-WinEvent`, `Remove-ItemProperty`)
* **MITRE ATT&CK Mapping:** `T1547.001` — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (referenced as `T1060,RunKey` in the local Sysmon rule tag)

## 3. Part 1: Wazuh False-Positive Tuning (`local_rules.xml`)
* **Objective:** Reduce alert noise from `__PSScriptPolicyTest_` temporary files while keeping detection active for legitimate suspicious file activity.
* **Action Taken:** Edited `/var/ossec/etc/rules/local_rules.xml` in `nano` to define rule `100101` (`level="0"`) with `<if_sid>92213</if_sid>` and `<field name="win.eventdata.targetFilename">__PSScriptPolicyTest_</field>`, then restarted `wazuh-manager`.
* **Note on Configuration Hygiene:** In the `nano` working buffer (`Lab 07 Wazuh.PNG`), the group name had a typo (`custon_tuning`)—before committing final config snippets, verify spelling (`custom_tuning`), test with `/var/ossec/bin/wazuh-logtest`, and confirm `systemctl status wazuh-manager` is active.

## 4. Part 2: Windows Registry Persistence Simulation & Forensic Analysis
* **Simulation Step:** Created string value `Lab07_PersistenceTest` pointing to `C:\Windows\System32\notepad.exe` under `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`.
* **Local Sysmon Verification (`Event ID 13`):** Queried `Microsoft-Windows-Sysmon/Operational` (`Id=13`) using `Get-WinEvent`:
  * **RuleName:** `T1060,RunKey`
  * **EventType:** `SetValue`
  * **Process / User:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`ProcessId: 30176`, `ProcessGuid: {f442cc6a-345b-6b18-aa21-000000005800}`) run by `DESKTOP-S9F921T\USER`
  * **TargetObject:** `HKU\S-1-5-21-1355228209-967431754-3119863403-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Lab07_PersistenceTest`
  * **Details:** `C:\Windows\System32\notepad.exe`
  * **Observed Timestamps:** Recorded across local runs (`2026-12-08 18:10:04.174 UTC`, `2026-12-08 18:30:28.139 UTC`, and `2026-12-08 18:38:35.977 UTC`).

## 5. Triage & SIEM Ingestion Findings
* **Agent Reconnection Window:** Following the `wazuh-manager` restart, `ossec.log` on `windows-host-01` recorded brief connection refusals on `192.168.56.101:1514/tcp` (`00:00:59`–`00:02:01`) before re-establishing connectivity and unlocking at `00:02:08`.
* **Dashboard / `alerts.json` Observation:** Recent entries in `wazuh-alerts-4.x-2026.12.08` confirmed active indexing (such as Windows `Application` event `16384` / rule `60642` and `wazuh-server` `sudo` session rule `5501` / `T1078`), while `Lab07_PersistenceTest` did not surface as a high-level alert in `alerts.json`—highlighting the distinction between local Sysmon capture, transport health, and SIEM rule severity thresholds.

## 6. Containment & Remediation
* Remove the test entry from `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` (`Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Lab07_PersistenceTest"`).
* Optionally add a dedicated Wazuh detection rule for `Run` key modifications under Sysmon Event ID 13 if alert visibility is desired for persistence hunting.
