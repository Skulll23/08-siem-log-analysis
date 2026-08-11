#!/usr/bin/env python3
import argparse
import json
import urllib.request
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--url", default="http://127.0.0.1:8007")
a = p.parse_args()
root = Path(__file__).parents[1] / "demo"
for filename, format, source in [
    ("windows.jsonl", "jsonl", "windows"),
    ("linux.syslog", "syslog", "linux"),
    ("firewall.csv", "csv", "firewall"),
]:
    path = root / filename
    boundary = "----LogForgeDemo"
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
        + path.read_bytes()
        + f"\r\n--{boundary}--\r\n".encode()
    )
    req = urllib.request.Request(
        f"{a.url}/api/import?format={format}&source={source}&simulated=true",
        body,
        {"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    x = json.load(urllib.request.urlopen(req))
    print(filename, x["events"], len(x["alerts"]))
