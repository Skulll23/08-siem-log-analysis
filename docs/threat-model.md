# Threat model

Assets are potentially sensitive raw logs, rules and alert dispositions. Threats: parser denial of service, malicious CSV/syslog content, stored XSS, log injection/forgery, sensitive-data leakage, alert flooding and rule tampering. Controls: bounded upload, explicit formats, parser failure handling, UI escaping, raw/normalized separation, deduplication/suppression, read-only rule mount, API-key option and non-root container. Residual risks: no producer authentication/signatures, coarse auth, SQLite confidentiality, batch-only correlation and no rate limiter.

