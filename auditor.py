import argparse
import difflib
import os
import subprocess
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


def detect_drift(target_name, current_config, auto_commit=False):
    os.makedirs("snapshots", exist_ok=True)
    snapshot_path = os.path.join("snapshots", f"{target_name}_latest.cfg")

    if not os.path.exists(snapshot_path):
        with open(snapshot_path, "w", encoding="utf-8") as f:
            f.write(current_config)
        print(f"[*] Baseline snapshot initialized: {snapshot_path}")
        if auto_commit:
            git_commit_snapshot(snapshot_path, f"chore(drift): initialize baseline snapshot for {target_name}")
        return False, ""

    with open(snapshot_path, "r", encoding="utf-8") as f:
        previous_config = f.read()

    if previous_config == current_config:
        print(f"[+] No configuration drift detected for {target_name}.")
        return False, ""

    diff_lines = list(difflib.unified_diff(
        previous_config.splitlines(keepends=True),
        current_config.splitlines(keepends=True),
        fromfile=f"{target_name} (previous)",
        tofile=f"{target_name} (current)"
    ))
    diff_text = "".join(diff_lines)
    print(f"\n[!] CONFIGURATION DRIFT DETECTED ON {target_name}:")
    print(diff_text)

    with open(snapshot_path, "w", encoding="utf-8") as f:
        f.write(current_config)

    if auto_commit:
        git_commit_snapshot(snapshot_path, f"alert(drift): config change detected on {target_name}")

    return True, diff_text


def git_commit_snapshot(filepath, commit_msg):
    try:
        subprocess.run(["git", "add", "-f", filepath], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["git", "commit", "-m", commit_msg], check=True, stdout=subprocess.DEVNULL)
        print(f"[+] Git auto-committed snapshot: '{commit_msg}'")
    except subprocess.CalledProcessError as e:
        print(f"[!] Git auto-commit skipped or failed: {e}")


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


def generate_report(target_name, policy_name, results, drift_detected=False, diff_text="", output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    report_path = os.path.join(output_dir, f"audit_{target_name}_{timestamp}.md")

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    total_count = len(results)
    drift_status = "⚠️ DRIFT DETECTED" if drift_detected else "✅ No Drift"

    lines = [
        f"# Security Compliance Audit Report: `{target_name}`",
        f"**Policy:** {policy_name}  ",
        f"**Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Score:** {passed_count}/{total_count} Checks Passed  ",
        f"**Drift Status:** {drift_status}\n",
        "| Rule ID | Control Name | Severity | Status | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- |"
    ]

    for r in results:
        badge = "✅ PASS" if r["status"] == "PASS" else "❌ FAIL"
        lines.append(
            f"| {r['id']} | {r['name']} | {r['severity']} | {badge} | {r['remediation']} |"
        )

    if drift_detected and diff_text:
        lines.extend([
            "\n## 🔍 Configuration Drift Diff",
            "```diff",
            diff_text.strip(),
            "```"
        ])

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
    parser.add_argument("--track-drift", action="store_true", help="Track config changes against baseline snapshots")
    parser.add_argument("--auto-commit", action="store_true", help="Automatically commit snapshot changes to Git")
    args = parser.parse_args()

    baseline = load_yaml(args.baseline)

    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            config_text = f.read()
        target_name = os.path.splitext(os.path.basename(args.file))[0]
        drift_detected, diff_text = (False, "")
        if args.track_drift:
            drift_detected, diff_text = detect_drift(target_name, config_text, args.auto_commit)
        results = audit_config(config_text, baseline)
        report_path, report_content = generate_report(
            target_name, baseline["policy_name"], results, drift_detected, diff_text
        )
        print(report_content)
        print(f"[+] Report saved to: {report_path}")

    elif args.inventory:
        inventory = load_yaml(args.inventory)
        for device in inventory.get("devices", []):
            try:
                config_text = fetch_live_config(device)
                drift_detected, diff_text = (False, "")
                if args.track_drift:
                    drift_detected, diff_text = detect_drift(device["name"], config_text, args.auto_commit)
                results = audit_config(config_text, baseline)
                report_path, report_content = generate_report(
                    device["name"], baseline["policy_name"], results, drift_detected, diff_text
                )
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
