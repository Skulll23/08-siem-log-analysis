# Log Forge SIEM

## 1. Project overview
Log Forge is an independent SIEM-style security analytics application. Its functioning pipeline is **Windows/Linux/syslog/firewall JSON/CSV → parse → normalize → search/aggregate → rule/threshold correlation → deduplicate/suppress → alert investigation**.

## 2. Problem statement
Security logs vary by format and naming. Analysts need a reliable normalized timeline and explainable alert logic without coupling to another SOC application.

## 3. Features
JSON/JSONL/CSV/RFC3164-style syslog import; timestamp/host/user/process/network normalization; raw evidence; search/host/category filters; category/host/severity aggregation; YAML equality/contains/in rules; time/count/group thresholds; deterministic fingerprints; deduplication/event IDs; status/suppression; event/alert/host/rule/timeline views; labeled demos.

## 4–5. Architecture and diagram
```mermaid
flowchart LR
 L["Windows / Linux / Syslog / Firewall / JSON / CSV"] --> P["Format parsers"] --> N["Normalized event schema"] --> DB[("Private SQLite")]
 N --> R["YAML + threshold rules"] --> C["Correlation / fingerprint dedup"] --> DB
 DB --> S["Search / aggregation / host timeline"] --> U["SIEM dashboard"]
```
This repository reimplements all parsers, rules and persistence independently; it does not import or call Project 01.

## 6. Technology stack
Python 3.12, FastAPI, SQLAlchemy/SQLite, PyYAML, browser-native UI, pytest/Ruff, Docker/CI.

## 7–9. Installation/configuration/quick start
`python3.12 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt && pip install --no-deps -e . && ./scripts/start.sh`. Copy `.env.example` for database/key/rules/import size. Open port 8007 or `/docs`.

## 10. Demo mode
`python scripts/load_demo.py` imports ten DEMO DATA records: PowerShell, signed binary, successful logon, five SSH failures, and two firewall connections. No process/network action is executed.

## 11. Usage
POST `/api/import?format=json|jsonl|csv|syslog&source=...`; search `/api/events?q=` and host/category; review `/api/alerts`; PATCH status/suppression; view `/api/metrics` and rule inventory.

## 12. Screenshots
Capture operations cards, alert queue, normalized mixed-source timeline, search result, suppression state and rule metrics.

## 13. Security methodology
Bounded inputs, strict format selection, original raw evidence, escaped UI, local declarative rules, query limit, API key, non-root/capability-free read-only container. See threat model.

## 14. ATT&CK/mappings
Current rules express suspicious authentication, command interpreter/proxy execution and remote services context. They intentionally avoid ATT&CK IDs until a richer rule metadata schema is implemented; alerts are observations, not compromise verdicts.

## 15. Testing
`ruff check src tests scripts && pytest` covers all formats, malformed syslog/format, normalization, threshold and process rules, mixed ingestion, search, aggregation, suppression and deduplication.

## 16. Structure
`src/log_forge_siem` independent parsers/rules/API/UI; `config/rules`; `demo`; `tests`; `docs`; private database/container/CI.

## 17. Limitations
No streaming socket/listener, query language parser, schema migrations, full-text index, live WebSocket, long-window job scheduler, multi-tenant RBAC, retention engine or production-scale datastore is claimed. Threshold evaluation occurs within each import batch.

## 18. Ethical use
Ingest only logs you may process. Remove secrets/PII where required. Tune rules against local baselines and verify before containment.

## 19. Future improvements
Syslog TCP/TLS and agent collectors, ECS/OCSF mappings, temporal state across imports, query DSL, PostgreSQL/OpenSearch options, WebSockets, RBAC/audit, retention and rule regression packs.

