# Incident Investigation Report: Lab 04 — Persistence via Local Account Creation & Scheduled `cron` Jobs

## 1. Alert & Case Summary
- **Host / Endpoint:** `ubuntu-lab-01`
- **SIEM Platform:** Wazuh
- **MITRE ATT&CK Mapping:** Persistence — Create Account: Local Account (`T1136.001`), Scheduled Task/Job: Cron (`T1053.003`)
- **Wazuh Rule IDs & Levels:** Rule '5902' (*New user added to the system*), Rule '550' (*Integrity checksum changed*)
- **Severity / Triage Verdict:** True Positive (Simulated Lab Activity)

## 2. Plain-Language Overview

Once an attacker gains access to a Linux host, they often establish **persistence**, a way to keep access
even after a logout or reboot. In this investigation, two common persistence behaviors were simulated and tested on
'ubuntu-lab-01': creating a new local user account ('persistuser') and modifying scheduled task configuration
('cron'/'/etc/crontab'), while checking how Ubuntu logs and Wazuh File Integrity Monitoring ('syscheck') capture the activity.

## 3. Timeline of Events
- **[21:35 UTC, DEC 1, 2026 from Step 1]:** Created temporary local user account `persistuser` with '/bin/bash' shell and verified new-user
- logging and Wazuh detection.
- **[21:36 UTC, DEC 1, 2026  from step 2]:** Created '/etc/cron.d/soc-persist-test' to log a harmless test message via 'cron' and checked '/var/log/syslog'
- **[22:01 - 22:40 UTC, DEC 1 2026]:** Investigated why '/etc/crontab' changes did not immediately surface in Wazuh FIM/Threat Hunting; confirmed 'syscheck' real-time
- monitoring was active on '/etc/ssh' and '/soc-lab-fim' while standard '/etc' scan ran on a 43,200-second cycle, and accounted for the UTC vs. IST (+5:30) timestamp offset.
- **[22:45 UTC, DEC 1 2026]:** Added 'etc/crontab' to real-time 'syscheck' monitoring in '/var/ossec/etc/ossec.conf', restarted 'wazuh-agent', modified 'etc/crontab', and verified
- **Rule '550'** in Wazuh
- **[23:01 UTC, DEC 1 2026]:** Restored 'etc/crontab', removed 'etc/cron.d/soc-persist-test', and deleted 'persistuser'('userdel-r persistuser')

## 4. Key Evidence & Indicators
- **Test Account Created:** `persistuser`
- **Key Files & Paths Investigated:** '/var/log/auth.log', '/var/log/syslog', '/var/ossec/logs/ossec.log','/var/ossec/etc/ossec.conf', '/etc/cron.d/soc-persist-test','/etc/crontab
- **Commands Executed:**
- 'sudo useradd -m -s /bin/bash persistuser && sudo tail -n 5 /var/log/auth.log'
- 'echo "* * * * * root logger 'SOC_LAB4_CRON_PERSISTENCE_TEST'" | sudo tee /etc/cron.d/soc-persist-test
- 'sudo grep -E "syscheck|crontab|Connected to the server" /var/ossec/logs/ossec.log | tail -n 15'
- 'sudo cp /var/ossec/etc/ossec.conf/var/ossec/etc/ossec.conf.bak && sudo sed -i'/<syscheck>/a\<directories realtime="yes" report_changes="yes">/etc/crontab</directories>' /var/ossec/etc/ossec.conf && sudo systemctl restart wazuh-agent'
- **Wazuh Alert Telemetry Notes:**  Verified new-user creation alert and Rule '550' integrity checksum change for '/etc/crontab' on 'ubuntu-lab-01' (with time range adjusted for UTC vs IST clock difference)


## 5. Containment, Cleanup & Lessons Learned
- **Cleanup Actions Taken:**
- Removed test user account and home directory ('sudo userdel-r persistuser').
- Removed '/etc/cron.d/soc-persist-test' and restored '/etc/crontab' from backup.
- *(Note: If you want '/etc/crontab' to stay monitored in real time, keep the '<directories realtime="yes" report_changes="yes">/etc/crontab</directories>' entry in '/var/ossec/etc/ossec.conf'; otherwise restore 'ossec.conf.nak'.)*
- **Key Takeaway:**
- Checking 'ossec.log' and 'ossec.conf' quickly explains why a file change does or does not alert right away, specifically whether a path is monitored in real time ('realtime="yes") vs. periodic scan intervals and checking timezone offsets ('UTC' vs. 'IST') prevents missing recent alerts due to a narrow dashboard time window.
