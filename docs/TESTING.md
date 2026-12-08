# Testing

Install Python 3.12, Node.js 24 and uv. Run `uv sync --locked` from the project root and `npm ci` in web.

```sh
uv run ruff check app scripts tests migrations
uv run mypy app
uv run python -m pytest -q
uv run pip-audit --local
cd web
npm run lint
npm run typecheck
npm run build
npm audit
```

Set `TEST_DATABASE_URL` to an isolated PostgreSQL database whose name ends in `_test` for the integration tests. The test process applies migrations, adds synthetic accounts and leaves test rows in that database. The regular application database is separate. Integration tests exercise login, rate limiting, logout and revocation enforcement, protected routes, valid and oversized/imported files, deduplication, repeat detection, incident transitions, rollbacks, mock AI, and missing OpenAI configuration. SDK HTTP tests run against an in-process mock.

Browser scenarios write synthetic rows. Run them on a dedicated demo instance with all five sources and mock AI enabled. Load the test instance's ignored local credentials into your shell, install Chromium with `npx playwright install chromium`, then run `npm test` from web. Set `BROWSER_BASE_URL` for a test instance on another local port or `BROWSER_CHANNEL=chrome` for an installed Chrome. Playwright covers dashboard, upload, filtering, rule creation, alert evidence, incident creation and transitions, AI response, reports, and analyst permissions on mobile.

The GitHub workflow includes backend lint, type checking, PostgreSQL tests, Python and JavaScript dependency audits, frontend lint and type checking, and a production build. It requires a repository to run.

The Starlette integration client uses the development-only httpx2 dependency. Mock OpenAI SDK calls continue to use httpx MockTransport. Synthetic detection fixtures cover positive and equivalent negative cases for all nine default rules. PostgreSQL tests exercise advisory-lock contention, repeated execution, CSRF, conversation isolation and downloaded CSV safety.

For WebKit run `npx playwright install webkit` and `BROWSER_ENGINE=webkit npm test -- workflows.spec.ts`. Screenshot capture is separate. Its opt-in test requires a dedicated synthetic application at `http://localhost:18476` and writes to `docs/screenshots/`.

The overview and report routes load separate JavaScript chunks. Event detection fetches indexed keyset pages. UI tables still use bounded offset pagination with stable ID tie-breakers. Large offsets and substring search have higher cost than indexed chronological listings. Local synthetic timings do not establish throughput in a production workload.

## Local performance check

An isolated PostgreSQL 17 fixture with 27,600 synthetic events exercised 10 enabled rules across 27,730 evaluations per run. The first run took 0.729 seconds and created the benchmark rule's 28 alerts. Two repeat runs took 0.383 and 0.340 seconds and created no additional alerts. A source-filtered 512-row keyset query used `ix_events_source_time_id` and reported 0.380 ms PostgreSQL execution time in `EXPLAIN ANALYZE`. These measurements are from one local machine and include its warm-cache effects.
