import argparse
import os
from datetime import datetime
import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException


def load_yaml(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def fetch_live_config(device):
    password = os.getenv(device.get("password_env", ""), "")
    secret = os.getenv(device.get("secret_env", ""), password)

    conn_params = {
        "device_type": device["device_type"],
        "host": device["host"],
        "username": device["username"],
        "password": password,
        "secret": secret,
        "timeout": 10,
    }

    print(f"[*] Connecting to {device['name']} ({device['host']}) via SSH...")
    with ConnectHandler(**conn_params) as net_connect:
        if secret and device["device_type"].startswith("cisco"):
            net_connect.enable()
        output = net_connect.send_command(device.get("command", "show running-config"))

    os.makedirs("backups", exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    backup_path = os.path.join("backups", f"{device['name']}_{timestamp}.cfg")
    with open(backup_path, "w", encoding="utf-8") as f:
        f.write(output)
    print(f"[+] Config backed up to: {backup_path}")

    return output


def audit_config(config_text, baseline):
    results = []
    for rule in baseline.get("rules", []):
        pattern = rule["pattern"]
        rule_type = rule["type"]

        if rule_type == "must_contain":
            passed = pattern in config_text
        elif rule_type == "must_not_contain":
            passed = pattern not in config_text
        else:
            passed = False

        results.append({
            "id": rule["id"],
            "name": rule["name"],
            "severity": rule["severity"],
            "status": "PASS" if passed else "FAIL",
            "remediation": rule["remediation"] if not passed else "Compliant"
        })
    return results


def generate_report(target_name, policy_name, results, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    report_path = os.path.join(output_dir, f"audit_{target_name}_{timestamp}.md")

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    total_count = len(results)

    lines = [
        f"# Security Compliance Audit Report: `{target_name}`",
        f"**Policy:** {policy_name}  ",
        f"**Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Score:** {passed_count}/{total_count} Checks Passed\n",
        "| Rule ID | Control Name | Severity | Status | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- |"
    ]

    for r in results:
        badge = "✅ PASS" if r["status"] == "PASS" else "❌ FAIL"
        lines.append(
            f"| {r['id']} | {r['name']} | {r['severity']} | {badge} | {r['remediation']} |"
        )

    report_content = "\n".join(lines) + "\n"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return report_path, report_content


def main():
    parser = argparse.ArgumentParser(description="Automated Network Configuration Auditor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", help="Path to a single offline device configuration file")
    group.add_argument("--inventory", help="Path to YAML inventory file for live SSH audits")
    parser.add_argument("--baseline", default="configs/baseline.yaml", help="Path to YAML baseline")
    args = parser.parse_args()

    baseline = load_yaml(args.baseline)

    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            config_text = f.read()
        target_name = os.path.splitext(os.path.basename(args.file))[0]
        results = audit_config(config_text, baseline)
        report_path, report_content = generate_report(target_name, baseline["policy_name"], results)
        print(report_content)
        print(f"[+] Report saved to: {report_path}")

    elif args.inventory:
        inventory = load_yaml(args.inventory)
        for device in inventory.get("devices", []):
            try:
                config_text = fetch_live_config(device)
                results = audit_config(config_text, baseline)
                report_path, report_content = generate_report(device["name"], baseline["policy_name"], results)
                print(report_content)
                print(f"[+] Report saved to: {report_path}\n")
            except NetmikoAuthenticationException:
                print(f"[!] Authentication failed for {device['name']} ({device['host']}). Check environment credentials.\n")
            except NetmikoTimeoutException:
                print(f"[!] Connection timed out for {device['name']} ({device['host']}). Verify reachability and SSH port.\n")
            except Exception as e:
                print(f"[!] Error auditing {device['name']}: {e}\n")


if __name__ == "__main__":
    main()
