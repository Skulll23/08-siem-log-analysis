import hashlib
from collections import defaultdict
from datetime import timedelta
from pathlib import Path
import yaml


def load_rules(directory):
    out = []
    for path in sorted(Path(directory).glob("*.yml")):
        x = yaml.safe_load(path.read_text())
        x["path"] = str(path)
        out.append(x)
    return out


def matches(rule, event):
    for field, expected in rule.get("match", {}).items():
        field, _, op = field.partition("|")
        actual = event.get(field)
        values = expected if isinstance(expected, list) else [expected]
        if op == "contains" and not any(str(x).lower() in str(actual or "").lower() for x in values):
            return False
        if op in {"", "equals"} and str(actual).lower() != str(expected).lower():
            return False
        if op == "in" and str(actual).lower() not in {str(x).lower() for x in values}:
            return False
    return True


def evaluate(events, rules):
    alerts = []
    for rule in rules:
        selected = [e for e in events if matches(rule, e)]
        group_by = rule.get("threshold", {}).get("group_by")
        if group_by:
            groups = defaultdict(list)
            for e in selected:
                groups[str(e.get(group_by, "unknown"))].append(e)
        else:
            groups = {"all": selected}
        for group, rows in groups.items():
            threshold = rule.get("threshold", {})
            minimum = int(threshold.get("count", 1))
            window = int(threshold.get("within_minutes", 0))
            if len(rows) < minimum:
                continue
            rows = sorted(rows, key=lambda x: x["timestamp"])
            if window and rows[-1]["timestamp"] - rows[0]["timestamp"] > timedelta(minutes=window):
                continue
            host = rows[-1].get("host", "unknown")
            fingerprint = hashlib.sha256(f"{rule['id']}|{host}|{group}".encode()).hexdigest()
            alerts.append(
                {
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "host": host,
                    "group_value": group,
                    "event_count": len(rows),
                    "event_ids": [e["id"] for e in rows],
                    "evidence": rule["description"],
                    "fingerprint": fingerprint,
                }
            )
    return alerts
