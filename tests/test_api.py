import os
from pathlib import Path

os.environ["LOG_FORGE_DATABASE_URL"] = "sqlite:///./data/test.db"
Path("data/test.db").unlink(missing_ok=True)
from fastapi.testclient import TestClient  # noqa:E402
from log_forge_siem.main import app  # noqa:E402

ROOT = Path(__file__).parents[1]


def post(c, path, format, source):
    with path.open("rb") as f:
        return c.post(
            f"/api/import?format={format}&source={source}&simulated=true", files={"file": (path.name, f)}
        )


def test_mixed_ingestion_detection_search_suppression_deduplication():
    with TestClient(app) as c:
        assert post(c, ROOT / "demo/windows.jsonl", "jsonl", "windows").status_code == 201
        assert post(c, ROOT / "demo/linux.syslog", "syslog", "linux").status_code == 201
        assert post(c, ROOT / "demo/firewall.csv", "csv", "firewall").status_code == 201
        m = c.get("/api/metrics").json()
        assert m["events"] == 10 and m["alerts"] == 4 and m["hosts"] == 3
        assert c.get("/api/events?q=PowerShell").json()[0]["source"] == "windows"
        alert = c.get("/api/alerts").json()[0]
        updated = c.patch(
            f"/api/alerts/{alert['id']}", json={"status": "suppressed", "suppress_minutes": 60}
        ).json()
        assert updated["status"] == "suppressed" and updated["suppressed_until"]
        before = {x["rule_id"]: x["event_count"] for x in c.get("/api/alerts").json()}
        post(c, ROOT / "demo/linux.syslog", "syslog", "linux")
        after = {x["rule_id"]: x["event_count"] for x in c.get("/api/alerts").json()}
        assert after["LF-AUTH-001"] == before["LF-AUTH-001"] + 5


def test_bad_format_rejected():
    with TestClient(app) as c:
        assert c.post("/api/import?format=xml", files={"file": ("x", b"x")}).status_code == 422
