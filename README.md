# Credential Theft Detection — Successful Login Anomaly Rule (Wazuh)

## Overview
Most real-world breaches don't start with a loud attack, they start with **one set of
stolen credentials used successfully**. This project simulates that exact scenario:
an attacker logs in with valid credentials from an unrecognized machine, and builds a
Wazuh detection rule that catches it, based on *context*, not failure patterns.

**Key finding:** Wazuh's default rule for successful SSH logins (rule 5715) treats
every successful login identically, logging it at the lowest severity (level 3)
regardless of source. A login from a never-seen-before IP generates **zero elevated
signal** by default. A custom rule was written and verified to close this gap.

## Lab Environment
- **"Employee" / baseline machine:** 192.168.10.10 (Kali's primary IP)
- **"Attacker" machine:** 192.168.10.50 (a second IP added to Kali's same interface,
  simulating a different, unrecognized source)
- **Target:** vtcsec (Ubuntu VM), monitored via Wazuh agent
- **Tools:** Wazuh 4.14.7, OpenSSH, OpenSearch/Wazuh Dashboard

## The Attack & Detection Walkthrough

### 1. Baseline: a normal login
```bash
ssh -b 192.168.10.10 marlinspike@192.168.10.15
```
Produced only routine, low-severity alerts:
```
Rule: 5715 (level 3) -> 'sshd: authentication success.'
Rule: 5501 (level 3) -> 'PAM: Login session opened.'
```

### 2. The default detection gap
Wazuh's own ruleset confirmed the root cause:
```xml
<rule id="5715" level="3">
  <if_sid>5700</if_sid>
  <match>^Accepted|authenticated.$</match>
  <description>sshd: authentication success.</description>
  <mitre><id>T1078</id><id>T1021</id></mitre>
</rule>
```
Every successful login, regardless of source, is logged at the same low severity.
There is no default mechanism distinguishing a known-good login from a suspicious one.

![Rule 5715 in the default ruleset](screenshots/rule-5715-default.png)

### 3. Simulating stolen credential use
The same valid credentials were used to log in from a second, unrecognized IP:
```bash
ssh -b 192.168.10.50 marlinspike@192.168.10.15
```
By default, this produced **the exact same alerts** as the baseline login, no
distinction was made.

### 4. Closing the gap: custom anomaly rule
A custom rule was added to `/var/ossec/etc/rules/local_rules.xml`:
```xml
<rule id="100010" level="12">
  <if_sid>5715</if_sid>
  <srcip negate="yes">192.168.10.10</srcip>
  <description>Successful SSH login from an unrecognized source IP (possible stolen credential use).</description>
  <mitre>
    <id>T1078</id>
  </mitre>
  <group>authentication_success,unusual_login,</group>
</rule>
```
**Logic:** if a successful SSH login (rule 5715) occurs from any IP **other than**
the known-good address, raise a high-severity (level 12) alert, mapped to
**MITRE T1078 (Valid Accounts)**.

### 5. Verification
Both logins were repeated after adding the rule:

- **Baseline login (.10):** no change, only routine level-3 alerts
- **"Attacker" login (.50):** triggered the new rule immediately

```
Rule: 100010 (level 12) -> 'Successful SSH login from an unrecognized source IP (possible stolen credential use).'
Src IP: 192.168.10.50
Src Port: 39781
User: marlinspike
```

![Custom rule 100010 firing - part 1](screenshots/rule-100010-alert-1.png)
![Custom rule 100010 firing - part 2](screenshots/rule-100010-alert-2.png)

This confirms the custom rule successfully distinguishes a legitimate login from an
anomalous one using the exact same valid credentials, demonstrating detection based
on behavioral context rather than failure signatures.

## Why This Matters
Signature-based detection (matching a known-bad pattern) cannot catch an attacker
using **valid, stolen credentials**, since nothing about the login itself looks wrong.
This project shows how adding contextual checks (source IP, in this case) closes that
blind spot, a technique real SOCs extend further with user/device baselining,
geolocation, and time-of-day analysis.

## Lessons Learned
- Successful authentication events are logged by Wazuh at the same severity regardless
  of context, meaning a stolen-credential login looks identical to a normal one by default.
- A simple source-IP allowlist rule is enough to catch this gap in a small lab, though a
  production environment would need a maintained list of known-good IPs (via Wazuh's
  `<list>` feature) rather than a single hardcoded address.
- Simulating "two machines" on one host (via a second IP on the same interface) is a
  practical way to test source-based detection logic without needing extra VMs.

## Possible Extensions
- Detect post-compromise behavior (privilege escalation, sensitive file access) via
  File Integrity Monitoring
- Automated containment (Active Response) to block the source IP or disable the
  account when this rule fires
- Replace the single hardcoded IP with a proper allowlist file for multiple known-good
  sources

## Author
**Raytechcyber** — Cybersecurity portfolio project
