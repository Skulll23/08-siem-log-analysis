import csv
import io
import json
import re
from datetime import datetime, timezone

SYSLOG = re.compile(
    r"^(?:<(?P<pri>\d+)>)?(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<program>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
MONTH = {
    m: i + 1
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    )
}


def timestamp(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def pick(data, *keys, default=None):
    for key in keys:
        value = data
        for part in key.split("."):
            if not isinstance(value, dict) or part not in value:
                value = None
                break
            value = value[part]
        if value not in (None, ""):
            return value
    return default


def normalize(data, source="json", simulated=False):
    if not isinstance(data, dict):
        raise ValueError("record must be an object")
    code = str(pick(data, "event.code", "EventID", "event_id", default=""))
    message = str(pick(data, "message", "msg", "full_log", default=""))
    category = str(pick(data, "event.category", "category", default="unknown"))
    action = str(pick(data, "event.action", "action", default="observed"))
    if code in {"4624", "4625", "4648"}:
        category = "authentication"
        action = "failure" if code == "4625" else "success"
    if code in {"1", "4688"}:
        category = "process"
    if source == "firewall" and category == "unknown":
        category = "network"
    return {
        "timestamp": timestamp(pick(data, "@timestamp", "timestamp", "time")),
        "received_at": datetime.now(timezone.utc),
        "source": source,
        "host": str(pick(data, "host.name", "hostname", "host", "computer", default="unknown-host")),
        "category": category,
        "action": action,
        "severity": str(pick(data, "event.severity", "severity", default="informational")),
        "event_code": code or None,
        "user": pick(data, "user.name", "user", "username"),
        "process": pick(data, "process.name", "process", "Image"),
        "command_line": pick(data, "process.command_line", "command_line", "CommandLine"),
        "src_ip": pick(data, "source.ip", "src_ip", "source_ip"),
        "dst_ip": pick(data, "destination.ip", "dst_ip", "destination_ip"),
        "dst_port": int(pick(data, "destination.port", "dst_port", "destination_port", default=0) or 0)
        or None,
        "message": message,
        "classification": "DEMO DATA" if simulated else "REAL DATA",
        "raw": data,
    }


def parse_syslog(line, year=None):
    m = SYSLOG.match(line.strip())
    if not m:
        raise ValueError("invalid RFC3164-style syslog line")
    x = m.groupdict()
    dt = datetime(
        year or datetime.now().year,
        MONTH[x["month"]],
        int(x["day"]),
        *map(int, x["time"].split(":")),
        tzinfo=timezone.utc,
    )
    msg = x["message"]
    return {
        "timestamp": dt.isoformat(),
        "hostname": x["host"],
        "program": x["program"],
        "message": msg,
        "category": "authentication" if "failed password" in msg.lower() else "system",
        "action": "failure" if "failed" in msg.lower() else "observed",
        "user": (re.search(r"for (?:invalid user )?(\S+)", msg, re.I) or [None, None])[1],
        "src_ip": (re.search(r"from ([0-9a-f:.]+)", msg, re.I) or [None, None])[1],
    }


def parse_content(content: bytes, format: str):
    text = content.decode("utf-8-sig")
    if format == "jsonl":
        return [json.loads(x) for x in text.splitlines() if x.strip()]
    if format == "json":
        value = json.loads(text)
        return value if isinstance(value, list) else [value]
    if format == "csv":
        return list(csv.DictReader(io.StringIO(text)))
    if format == "syslog":
        return [parse_syslog(x) for x in text.splitlines() if x.strip()]
    raise ValueError("format must be json, jsonl, csv, or syslog")
