# SOC Incident Investigation Report — Lab 08: Encoded PowerShell & Network Correlation

## 1. Executive Summary
A simulated encoded PowerShell execution (`-EncodedCommand`) was investigated on `DESKTOP-S9F921T` (`10.6.189.195`) using **Windows Sysmon** (Event ID 1 and Event ID 3) and **Wireshark**. Base64 decoding revealed a command requesting `http://example.com`, and Sysmon / packet inspection confirmed network activity on the host.

## 2. Environment & Telemetry Sources
* **Host:** `DESKTOP-S9F921T` (`10.6.189.195`, Windows)
* **Endpoint Telemetry:** Windows Sysmon Operational Log (`Microsoft-Windows-Sysmon/Operational`) — Event ID 1 (Process Create) and Event ID 3 (Network Connection)
* **Network Telemetry:** Wireshark packet capture on Wi-Fi (`dns || http` display filter)
* **Analysis Tooling:** PowerShell (`Get-WinEvent`, `[Convert]::FromBase64String`, `[Text.Encoding]::Unicode.GetString`)

## 3. Investigation Timeline & Findings
1. **Encoded Process Execution (Sysmon Event ID 1):**
   * Observed `powershell.exe` launched with `-NoProfile -EncodedCommand` (`ProcessId: 14748`, `ProcessGuid: {f442cc6a-7b9c-6b1d-da18-000000005900}`, `User: DESKTOP-S9F921T\USER`, `IntegrityLevel: High`) with parent `powershell.exe` (`PID 27712`).
   * Earlier runs (`PID 23992` at `9:50:08 PM` local / `16:20:08.498 UTC`, and `PID 14008` at `9:45:48 PM` local) executed the same encoded payload pattern.
2. **Base64 De-Obfuscation:**
   * Decoding the UTF-16LE Base64 string (`SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0ACAALQBVAHIAaQAgACIAaAB0AHQAcAA6AC8ALwBlAHgAYQBtAHAAbABlAC4AYwBvAG0AIgAgAC0AVQBzAGUAQgBhAHMAaQBjAFAAYQByAHMAaQBuAGcAIAB8ACAATwB1AHQALQBOAHUAbABsAA==`) yielded:
     `Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Out-Null`
3. **Network & Packet Analysis (Sysmon Event ID 3 & Wireshark):**
   * Correlated `powershell.exe` (`PID 23992`, `{f442cc6a-7438-6b1d-6318-000000005900}`) initiating outbound TCP connections on port `80` (`http`) from `10.6.189.195` to `104.20.23.154`.
   * Inspected HTTP and DNS traffic in Wireshark (`dns || http`), including HTTP requests/responses and DNS/ICMP traffic on `10.6.189.195`.

## 4. Indicators & Artifacts
* **Process Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
* **Observed SHA-256 (Event ID 1):** `9785001B0DCF755EDDB8AF294A373C0B87B2498660F724E76C4D53F9C217C7A3`
* **Observed Remote IP (Sysmon EID 3 correlation):** `104.20.23.154` (TCP/80)
* **Decoded Command:** `Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Out-Null`

## 5. Defensive Takeaways
* Flagging `-EncodedCommand` paired with outbound network connections (`Sysmon EID 1` + `EID 3`) helps catch script-based staging or web callbacks early.
* Correlating process IDs/GUIDs in endpoint logs with packet captures (`Wireshark`) validates whether a process actually generated network traffic.
