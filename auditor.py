import argparse
import os
from datetime import datetime
import yaml


def load_yaml(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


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
    parser.add_argument("--file", required=True, help="Path to device configuration file")
    parser.add_argument("--baseline", default="configs/baseline.yaml", help="Path to YAML baseline")
    args = parser.parse_args()

    with open(args.file, "r", encoding="utf-8") as f:
        config_text = f.read()

    baseline = load_yaml(args.baseline)
    target_name = os.path.splitext(os.path.basename(args.file))[0]

    results = audit_config(config_text, baseline)
    report_path, report_content = generate_report(target_name, baseline["policy_name"], results)

    print(report_content)
    print(f"[+] Report saved to: {report_path}")


if __name__ == "__main__":
    main()
