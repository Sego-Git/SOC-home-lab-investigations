# SOC Incident Investigation Report 
# Lab 09: Linux Socket, Packet & Journal Triage

## 1. Executive Summary
A controlled local service investigation was conducted on an Ubuntu VM (`vboxuser@Ubuntu`) using **`ss`**, **`python3`**, **`tcpdump`**, and **`journalctl`** to practice Linux host socket inspection, loopback packet capture, and system log review.

## 2. Environment & Telemetry Sources
* **Host:** `Ubuntu` (user `vboxuser`, `uid=1000`)
* **Socket & Process Inspection:** `ss -tulnp`, `ss -tupn`
* **Controlled Local Test:** Python built-in HTTP server (`python3 -m http.server` on `127.0.0.1`, ports `8088` and `8089`) + `curl`
* **Packet Capture:** `tcpdump` on loopback interface (`lo`)
* **Host Log Inspection:** `journalctl` (`systemd` journal)

## 3. Investigation Timeline & Findings
1. **Baseline Socket & Journal Check:**
   * Established listening socket baseline with `ss -tulnp` and verified recent system activity via `sudo journalctl -n 15 --no-pager` (confirming `sudo` session logging under `pam_unix(sudo:session)`).
2. **Controlled Listener & Port Conflict Handling:**
   * Tested local HTTP requests (`curl`) against `127.0.0.1:8088` (`HTTP/1.0 200 OK`), hit `Address already in use` when binding a second listener to `8088`, and moved the foreground test cleanly to `127.0.0.1:8089`.
   * Verified active socket ownership with `ss -tulnp | grep 8089` showing `python3`.
3. **Loopback Packet Capture & Cleanup:**
   * Captured traffic on `lo` for port `8089` using `tcpdump -i lo port 8089 -w /tmp/lab09_lo_8089.pcap`, reviewed captured packets with `tcpdump -nn -r /tmp/lab09_lo_8089.pcap`, checked `journalctl` context, and removed `/tmp/lab09_lo_8089.pcap`.

## 4. Indicators & Artifacts
* **Test Target:** `127.0.0.1` on TCP ports `8088` and `8089`
* **Process:** `python3 -m http.server`
* **Temporary Capture Path (Cleaned):** `/tmp/lab09_lo_8089.pcap`

## 5. Defensive Takeaways
* Combining `ss` (which process owns a port) with `tcpdump` (what packets were actually sent/received) bridges host state and wire-level evidence on Linux.
* Checking `journalctl` alongside network tools provides chronological context for privilege escalation (`sudo`) and service behavior.
