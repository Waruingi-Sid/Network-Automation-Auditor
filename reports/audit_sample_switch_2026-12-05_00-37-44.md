# Security Compliance Audit Report: `sample_switch`
**Policy:** Enterprise Network Hardening Baseline v1.0  
**Timestamp:** 2026-12-05 00:37:44  
**Score:** 3/5 Checks Passed  
**Drift Status:** ⚠️ DRIFT DETECTED

| Rule ID | Control Name | Severity | Status | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| SEC-01 | Enforce SSHv2 | HIGH | ✅ PASS | Compliant |
| SEC-02 | Disable Insecure Telnet on VTY | CRITICAL | ❌ FAIL | Configure 'transport input ssh' under 'line vty 0 15'. |
| SEC-03 | Enable Password Encryption | MEDIUM | ✅ PASS | Compliant |
| SEC-04 | Block Default SNMP Community String | CRITICAL | ❌ FAIL | Remove default 'public' community string and migrate to SNMPv3. |
| SEC-05 | Configure NTP Time Synchronization | LOW | ✅ PASS | Compliant |

## 🔍 Configuration Drift Diff
```diff
--- sample_switch (previous)
+++ sample_switch (current)
@@ -13,3 +13,4 @@
  transport input telnet ssh
 !
 end
+ntp server 192.168.1.50
```
