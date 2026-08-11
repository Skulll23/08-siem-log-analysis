from datetime import datetime, timezone
from pathlib import Path
import pytest
from log_forge_siem.parsers import normalize, parse_content, parse_syslog
from log_forge_siem.rules import evaluate, load_rules

ROOT = Path(__file__).parents[1]


def test_all_formats_and_normalization():
    assert len(parse_content((ROOT / "demo/windows.jsonl").read_bytes(), "jsonl")) == 3
    assert len(parse_content((ROOT / "demo/firewall.csv").read_bytes(), "csv")) == 2
    x = parse_syslog(
        "Aug 12 02:03:00 host sshd[1]: Failed password for alice from 192.0.2.1 port 2 ssh2", 2026
    )
    n = normalize(x, "linux", True)
    assert (
        n["category"] == "authentication"
        and n["action"] == "failure"
        and n["src_ip"] == "192.0.2.1"
        and n["classification"] == "DEMO DATA"
    )


def test_malformed_syslog_rejected():
    with pytest.raises(ValueError):
        parse_syslog("not syslog")


def test_threshold_and_process_rules():
    rules = load_rules(ROOT / "config/rules")
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(5):
        events.append(
            {
                "id": i + 1,
                "timestamp": base,
                "host": "h",
                "category": "authentication",
                "action": "failure",
                "src_ip": "192.0.2.1",
            }
        )
    events.append(
        {
            "id": 6,
            "timestamp": base,
            "host": "h",
            "process": "powershell.exe",
            "command_line": "powershell -enc SAFE",
        }
    )
    alerts = evaluate(events, rules)
    assert {x["rule_id"] for x in alerts} >= {"LF-AUTH-001", "LF-PROC-001"}
    assert next(x for x in alerts if x["rule_id"] == "LF-AUTH-001")["event_count"] == 5
