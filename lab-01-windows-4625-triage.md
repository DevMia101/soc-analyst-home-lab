# Lab 01: Native Windows Brute-Force Triage (Event ID 4625)

## Summary
Simulated a controlled interactive brute-force attempt (3 failed logons followed by 1 successful logon) on a standalone Windows workstation (`DESKTOP-4SN2Q80`) and triaged the resulting Security Event Logs via PowerShell without relying on a GUI.

## MITRE ATT&CK Mapping
- **T1110** – Brute Force
- **T1078** – Valid Accounts

## Key Findings & Evidence
- **Audit Policy Verified:** `Logon` set to `Success and Failure`.
- **Lockout Baseline:** 10 failed attempts within a 10-minute rolling window (`net accounts`).
- **Observed Timeline (2026-12-17):**
  - `12:57:38` – Event ID `4625` (Failed Logon, Account: `User`, LogonType: `2`)
  - `12:57:57` – Event ID `4625` (Failed Logon, Account: `User`, LogonType: `2`)
  - `12:58:07` – Event ID `4625` (Failed Logon, Account: `User`, LogonType: `2`)
  - `12:58:24` – Event ID `4624` (Successful Logon, Account: `User`, LogonType: `2`)
- **Enrichment (Most Recent `4625`):**
  - `Sub Status`: `0xC000006A` (User exists, bad password provided)
  - `Source Network Address`: `127.0.0.1` (Localhost)
  - `Caller Process`: `C:\Windows\System32\svchost.exe`

## Analyst Assessment & Next Steps
Confirmed as **authorized lab simulation (Benign True Positive)**. In a production environment, 3+ `4625` events (`0xC000006A`) followed by a `4624` from a non-local IP (especially `LogonType 3` or `10`) would warrant immediate Tier 2 escalation, password reset, and firewall/IP blocking.
