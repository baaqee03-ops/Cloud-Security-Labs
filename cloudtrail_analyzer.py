
import json

MONITORED_EVENTS = {
    "AttachUserPolicy": "IAM permission change",
    "CreateAccessKey": "Access key creation",
    "PutUserPolicy": "IAM policy change",
    "ConsoleLogin": "Console authentication",
    "StopLogging": "CloudTrail logging change"
}

def analyze_events(filename):
    findings = []

    with open(filename, encoding="utf-8") as file:
        data = json.load(file)

    for event in data.get("Records", []):
        event_name = event.get("eventName", "")

        if event_name in MONITORED_EVENTS:
            findings.append({
                "time": event.get("eventTime"),
                "event": event_name,
                "source_ip": event.get("sourceIPAddress"),
                "description": MONITORED_EVENTS[event_name]
            })

    return findings

if __name__ == "__main__":
    findings = analyze_events("sample_cloudtrail.json")

    print("--- Cloud Security Monitoring Report ---")

    for finding in findings:
        print(
            f"REVIEW: {finding['event']} | "
            f"{finding['source_ip']} | "
            f"{finding['description']}"
        )

    print(f"\nTotal findings: {len(findings)}")
