# Detection engine

```mermaid
flowchart LR
    Run[Administrator or scheduler requests run] --> Lock[Acquire transaction advisory lock]
    Lock --> Scan[Read bounded keyset pages for each rule]
    Scan --> Evaluate[Evaluate ordered event windows]
    Evaluate --> Link[Deduplicate and link evidence]
    Link --> History[Commit alerts and execution history]
```

The declarative schema allows an enumerated mode, known event kind, and grouping by source, IP or account. IP and account groups are source-scoped. Thresholds range from 1 to 50. Windows range from 1 to 1,440 minutes. At the exact window boundary evidence is included. Missing group values skip that event. A matching group has a one-window cooldown for windowed modes. Detection evidence indicates activity to investigate and requires corroboration.

| Default rule | Mode and threshold |
| --- | --- |
| Repeated authentication failures | Five failures by source IP |
| Success after repeated failures | Four preceding failures followed by a later success for the same account |
| Outside scheduled login hours | Login outside 08:00 to 18:00 UTC |
| Failures across multiple accounts | Four distinct failed accounts per source IP |
| Privilege activity | One normalized privilege event |
| Burst of access denials | Five access-denied events |
| Application error burst | Five application errors |
| HTTP error burst | Five HTTP errors |
| Increase in event frequency | At least eight events and at least twice the immediately preceding window count |

Default windows are 15 minutes. Persistence links evidence IDs through a join table. The unique fingerprint hashes the rule ID and ordered evidence IDs. An unchanged scan is idempotent. Late arrivals, a changed scan boundary, and rule edits can change the evidence set and generate a new alert.

## Scheduled execution and resource bounds

Start the optional worker with `docker compose --profile scheduler up -d --build`. It waits for the application health check, runs once on startup, and waits the configured interval after each attempt. The default interval is 300 seconds. `DETECTION_LOOKBACK_HOURS` configures the worker's scan horizon from 1 to 168 hours. Manual runs use seven days.

Rules query their relevant event kinds in timestamp and ID order, in pages of 512. Correlation state spans pages. A rule reads up to two windows before the scan horizon for context and only publishes matches ending inside the horizon. Manual and periodic runs share a PostgreSQL transaction advisory lock. A busy manual request returns HTTP 409. A busy worker skips that interval. Unique fingerprints enforce evidence-level deduplication at insert time.

A run allows up to 100 enabled rules, 250,000 rule–event evaluations and a 30-second processing budget. PostgreSQL also bounds individual statements and lock waits. Budget failures roll back the entire run. The scanned metric counts evaluations, so one event can contribute to multiple rules. This rolling horizon intentionally excludes older event timestamps. Late-arriving events are considered on the next run when their timestamps remain inside the horizon. Out-of-order imports, changed rules or boundary changes may produce a different evidence set.
