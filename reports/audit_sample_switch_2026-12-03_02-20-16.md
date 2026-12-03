# Security Compliance Audit Report: `sample_switch`
**Policy:** Enterprise Network Hardening Baseline v1.0  
**Timestamp:** 2026-12-03 02:20:16  
**Score:** 2/5 Checks Passed

| Rule ID | Control Name | Severity | Status | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| SEC-01 | Enforce SSHv2 | HIGH | ✅ PASS | Compliant |
| SEC-02 | Disable Insecure Telnet on VTY | CRITICAL | ❌ FAIL | Configure 'transport input ssh' under 'line vty 0 15'. |
| SEC-03 | Enable Password Encryption | MEDIUM | ✅ PASS | Compliant |
| SEC-04 | Block Default SNMP Community String | CRITICAL | ❌ FAIL | Remove default 'public' community string and migrate to SNMPv3. |
| SEC-05 | Configure NTP Time Synchronization | LOW | ❌ FAIL | Configure an internal or trusted NTP server for accurate log timestamps. |
