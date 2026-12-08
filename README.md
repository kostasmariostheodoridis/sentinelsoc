# SentinelSOC

[![SentinelSOC CI](https://github.com/kostasmariostheodoridis/sentinelsoc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kostasmariostheodoridis/sentinelsoc/actions/workflows/ci.yml)

**Intelligent Security Monitoring & Incident Response Platform**

Version 1.0.0 · Konstantinos Theodoridis · `kostasmariostheodoridis`

SentinelSOC is a defensive cybersecurity portfolio MVP for a controlled local environment. The detection engine runs independently of AI. The AI assistant uses simulated responses by default, and live OpenAI integration remains unverified. The synthetic demo shows how a security analyst turns noisy telemetry into evidence, triage decisions, and an incident record.

## What you can do

- Sign in as an administrator or security analyst.
- Upload local CSV, JSON Lines, SSH/Linux authentication, and web access logs.
- Explore normalized events and PostgreSQL-backed dashboard metrics.
- Configure declarative rules and correlate stored events into deduplicated alerts.
- Assign alerts and incidents, record notes, and move cases through review and resolution.
- Analyze a selected record with a clearly labeled mock AI provider and keep private incident analysis history.
- Export date-range summaries to CSV and print incident reports with evidence, hypotheses and timeline.
- Review rule executions, import outcomes, and administrative activity.

## Quick start

Requirements are Docker with Compose and Python 3 for the local setup script. The application uses PostgreSQL 17, Python 3.12, FastAPI, Pydantic 2, SQLAlchemy 2, Alembic and the official OpenAI SDK. Its web client uses Node.js 24, React, strict TypeScript, Vite, Tailwind, Lucide and Recharts. The lockfiles record resolved versions.

```sh
python3 scripts/setup.py
docker compose up --build -d --wait
docker compose exec app .venv/bin/python -m app.bootstrap --demo
```

Open [SentinelSOC on localhost](http://localhost:18473). Sign in as `admin` with `ADMIN_PASSWORD` from the generated ignored `.env`. Synthetic analyst accounts `analyst1` through `analyst3` use the generated `DEMO_ANALYST_PASSWORD`. Demo initialization can be rerun and skips demo data already present. The database persists in the dedicated Compose volume.

```sh
docker compose stop
```

## Screenshots

The captures use the isolated synthetic demo at desktop (1440×900) and mobile (390×844) widths.

![SentinelSOC security overview](docs/screenshots/security-overview.png)

![SentinelSOC incident report](docs/screenshots/incident-report.png)

[Full screenshot gallery](docs/screenshots/README.md)

## Architecture and workflows

A single FastAPI application serves the compiled React interface and versioned deployment artifact. PostgreSQL owns state and Alembic owns schema changes. The normalization pipeline discards raw messages and arbitrary metadata, validates the allowlisted fields, and safely persists each valid batch. Run enabled rules from **Detection Rules** after an import, or enable the optional scheduler profile. Alerts are indicators for review. Analysts use the linked events and case history to assess the evidence.

| Topic | Guide |
| --- | --- |
| Modules, data flow and dashboard formulas | [Architecture](docs/ARCHITECTURE.md) |
| Tables and relationships | [Database](docs/DATABASE.md) |
| Rule modes, windows and idempotency | [Detection engine](docs/DETECTION_ENGINE.md) |
| Alert and incident lifecycles | [Incident response](docs/INCIDENT_RESPONSE.md) |
| Modes, configuration and data sent to AI | [AI integration](docs/AI_INTEGRATION.md) |
| Threats and mitigations | [Threat model](docs/THREAT_MODEL.md) |
| Authorization and log handling | [Security](docs/SECURITY.md) |
| Python, PostgreSQL and browser tests | [Testing](docs/TESTING.md) |
| Ports, variables and local operation | [Deployment](docs/DEPLOYMENT.md) |
| Attribution | [Third-party notices](docs/THIRD_PARTY_NOTICES.md) |

## Limits and future work

This single-workspace MVP is intended for synthetic and authorized local demonstrations. The MVP carries no enterprise SIEM certification. Shared incident visibility, bounded rolling detection windows, simplified log format coverage, aggregate CSV reports and focused per-record AI analysis define the current scope. Tenant isolation, retention, full source integrations, advanced case exports and free-form analyst questions and enterprise identity integration are potential future work. Live OpenAI API execution has yet to be verified. No OpenAI key is required for the mock workflow.
