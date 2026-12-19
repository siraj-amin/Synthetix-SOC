# Datasets

Put the Phase 2 attack logs here (copied from `D:\Lab\attack-logs` on the lab laptop):

| File | Scenario | MITRE | Wazuh rule(s) observed |
|---|---|---|---|
| S0_recon_nmap_access.log | nmap -sV recon | T1046 / T1595 | 31101 (L5), 31151 (L10) |
| S1_ssh_bruteforce_auth.log | hydra SSH brute force (success) | T1110 → T1078 | 40112 (L12), 2502 (L10), 5760, 5557 (L5) |
| S2_nikto_scan_access.log | Nikto web scan | T1595.002 | 31101 (L5), 31151 (L10) |
| S3_sqli_manual_access.log | Manual SQL injection (DVWA, low) | T1190 | 31106 (L6) "web attack returned code 200" |
| S3b_sqlmap_access.log | sqlmap automated SQLi | T1190 | (replay to record) |
| S4_post_compromise_auth.log | sudo attempt + backdoor sudo account | T1548 / T1136.001 + T1098 | 5901, 5902 (L8), 2947 (L5) |
| S5_baseline_hash.txt / S5_after_tamper_hash.txt | Web page defacement | T1565.001 | 550 (L7), FIM realtime with diff |

All logs come from our own isolated lab (attacker 192.168.56.1 → victim 192.168.56.10).
