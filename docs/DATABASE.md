# Database

PostgreSQL 17. Apply schema changes with `alembic upgrade head`. The initial migration contains frozen PostgreSQL DDL. SQLAlchemy request dependencies commit after the handler returns and roll back on exceptions. Login failures explicitly commit the attempt counter and audit record.

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : owns
    USERS ||--o{ LOG_IMPORTS : uploads
    LOG_SOURCES ||--o{ LOG_IMPORTS : receives
    LOG_IMPORTS ||--o{ SECURITY_EVENTS : contains
    LOG_SOURCES ||--o{ SECURITY_EVENTS : emits
    DETECTION_RULES ||--o{ RULE_EXECUTIONS : runs
    DETECTION_RULES ||--o{ ALERTS : raises
    ALERTS ||--o{ ALERT_EVENTS : links
    SECURITY_EVENTS ||--o{ ALERT_EVENTS : supports
    ALERTS ||--o{ INCIDENT_ALERTS : supports
    INCIDENTS ||--o{ INCIDENT_ALERTS : links
    INCIDENTS o|--o{ INVESTIGATION_HISTORY : tracks
    ALERTS o|--o{ INVESTIGATION_HISTORY : tracks
    USERS ||--o{ INVESTIGATION_HISTORY : records
    USERS o|--o{ AUDIT_LOGS : acts
```

Session secrets are stored as digests, with an expiry and separate CSRF value. Login limits are stored by hashed client address. Fingerprints enforce unique events and alerts. Association tables use composite primary keys. Investigation history checks that each row belongs to exactly one alert or incident. Time columns use timezone-aware timestamps. Indexes support common lookups by source, status, rule, time and foreign key.

Reports query PostgreSQL on demand. Audit rows record analysis requests by record ID. Reports are generated on demand, while incident AI analysis history persists in owner-scoped conversations.

Migration 0002 adds an incident hypotheses field, owner-scoped `ai_conversations` and structured `ai_messages`, plus composite indexes for detection pages, source timelines, incident and alert ordering, and investigation history. The conversation key is unique per incident and owner. Its messages cascade if the conversation is removed. API access checks the signed-in user before querying messages.
