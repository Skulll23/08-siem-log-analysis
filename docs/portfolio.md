# Portfolio narrative

I independently built four format adapters, normalized security schema, declarative and threshold rule engine, fingerprints/evidence correlation, suppression/lifecycle, search/aggregation, API/UI, mixed synthetic corpus and tests. The hard tradeoff is correlation scope: this release guarantees within-batch time windows and persists deduplicated alerts, but does not falsely claim cross-batch window state. Interview topics: timestamp ambiguity, syslog trust, schema evolution, rule tuning, alert fatigue, event identity, search indexing and scaling to queues/OpenSearch.

