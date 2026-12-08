# Architecture

```mermaid
flowchart LR
    Analyst[Browser] --> Web[React and Recharts]
    Web --> API[Same-origin FastAPI]
    API --> Security[Sessions and role checks]
    API --> Logs[Ingestion]
    API --> Rules[Detection and investigations]
    API --> Reports[Dashboard and reports]
    API --> AI[AI provider]
    Security --> PG[(PostgreSQL)]
    Logs --> PG
    Rules --> PG
    Reports --> PG
    AI --> PG
```

One application process owns HTTP routing and request-scoped database transactions. A separate PostgreSQL service owns storage. Production-style local operation serves the compiled frontend from FastAPI. The optional Vite development server proxies the same API routes.

```mermaid
flowchart TD
    Upload[Local file] --> Limit[Byte and record limits]
    Limit --> Parse[Parse selected format]
    Parse --> Valid{Valid normalized row}
    Valid -->|No| Reject[Count malformed]
    Valid -->|Yes| Minimal[Keep approved fields]
    Minimal --> Insert[Transactional insert and deduplication]
    Reject --> Summary[Import summary]
    Insert --> Summary
    Summary --> Run[Administrator runs enabled rules]
```

## Metrics

| Metric | Calculation |
| --- | --- |
| Total security events | Count of stored normalized events |
| Events in last 24h | Event timestamps between UTC now minus 24 hours and now |
| Open alerts | New + Acknowledged + Investigating alerts |
| Critical alerts | Open alerts with Critical severity |
| Active incidents | Incidents before Resolved or Closed |
| Resolved incidents | Incidents in Resolved or Closed |
| Failed authentications | Stored events with kind auth_failure |
| Monitored log sources | Registered sources |
| Mean acknowledgment | Mean alert acknowledged timestamp minus creation, in seconds, for acknowledged records |
| Mean resolution | Mean incident resolved timestamp minus creation, in seconds, for resolved records |

Chart counts come from grouped SQL queries. The event trend groups recent data into UTC days. Empty aggregates render an empty state. A missing duration renders an em dash.
