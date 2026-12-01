# SOC-home-lab-investigations

This repository documents hands-on Security Operation Center (SOC) detection and triage labs built with **Wazuh SIEM**, **Ubuntu Linux** and upcoming **Windows/Sysmon**, **network
packet analysis**, and **phishing triage** exercises.

Each investigation follows a structures Tier-1 SOC incident report format covering alert triage, MITRE ATT&CK mapping,
timeline reconstruction, log evidence, and containment/remediation.

##Lab Environment

-**SIEM Server:** Wazuh Manager & Dashboard
-**Linux Endpoint:** Ubuntu Linux('ubuntu-lab-01') with Wazuh Agent
-**Focus Areas:** Log Analysis('/var'log'auth.log', 'syslog'), File Integrity Monitoring (FIM), Brute-Force Detection, Privilege Escalation ('sudo'/'su')
Persistence('cron' & account creation), Endpoint Telemetry, and Alert Triage

## Report Structure

Every investigation report in this repository includes:
1. ***Alert & Case Summary** (Host, SIEM, MITRE ATT&CK ID, wazuh Rule IDs, Triage Verdict)
2. *Plain-Language Overview**(What occurred and why it matters in a SOC)
3. **Timeline of Events** (Chronological sequence from detection to cleanup)
4. **Key Evidence & indicators** (Users, commands, raw log entries, SIEM fields)
5. **Containment, Cleanup & Lessons Learned** (Remediation steps and analyst takeaways)

