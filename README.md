# 🛡️ Automated Network Configuration Auditor
**Automated network security compliance auditing and configuration drift tracking using Python, Netmiko, and YAML.**

[⬅️ Back to Main Portfolio](https://github.com)

---

## 🎯 Problem & Objective
Manual configuration reviews across enterprise switches, routers, and firewalls are slow, inconsistent, and prone to human error. A single forgotten `telnet` line or unencrypted password creates a critical security gap.

This tool automates the auditing workflow by:
1. Pulling running configurations via SSH (or parsing local/offline backups for testing).
2. Validating device settings against a centralized **YAML Security Baseline**.
3. Generating a timestamped **Markdown Compliance Report** highlighting passed and failed security controls.
4. Tracking configuration changes over time via Git commits.

---

## 🏗️ Architecture & Workflow
```text
[Network Devices / Sample Configs] 
        │  (SSH via Netmiko OR Local File Mode)
        ▼
[auditor.py Engine] ◄──── [configs/baseline.yaml] (Security Policy Rules)
        │
        ├──► [reports/audit_YYYY-MM-DD.md] (Compliance Report)
        └──► [Git Version Control] (Configuration Drift Tracking)
```

---

## 🚀 Quick Start (Run Locally or in Lab)

### 1. Clone & Install Dependencies
```bash
git clone https://github.com
cd network-automation-auditor
pip install -r requirements.txt
```

### 2. Run an Audit Against the Sample Config
```bash
python3 auditor.py --file configs/sample_switch.cfg
```

---

## 📋 Security Controls Audited (`configs/baseline.yaml`)
* **SSH Version 2 Enforced:** Ensures `ip ssh version 2` is active.
* **Telnet Disabled:** Flags any VTY line permitting insecure `transport input telnet`.
* **Password Encryption:** Verifies `service password-encryption` is enabled.
* **Default SNMP Strings Blocked:** Checks that `snmp-server community public` is absent.
* **Centralized Logging & NTP:** Validates syslog and time synchronization for accurate incident forensics.

---

## 🛠️ Roadmap & Next Steps
* [x] Phase 1: Offline configuration parser & YAML baseline engine
* [ ] Phase 2: Live SSH device inventory support via Netmiko (`inventory.yaml`)
* [ ] Phase 3: Automated Git auto-commit on configuration drift detection
* [ ] Phase 4: Webhook alerting (Slack/Email) on critical compliance failures
