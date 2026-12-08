# Security

Administrator-only routes cover accounts, global session revocation, audit data, rule administration and log ingestion. Analysts can read events and manage investigations, use the assistant and generate reports. Authentication uses Argon2id and independently revocable eight-hour sessions. A five-minute database-backed limit applies to failed login attempts by client address. The API validates the exact configured Origin and session CSRF token for authenticated mutations.

Log uploads accept UTF-8 data (up to 2 MB, 5,000 records, 8,192 characters per record). JSON input is one object per line. CSV accepts the same normalized fields with a header. ISO timestamp input requires an explicit timezone; legacy syslog authentication timestamps are interpreted in UTC and use an inferred year. SSH accepts matched password or public-key messages. Common web access logs keep IP and status category and drop request paths. Normalized JSON/CSV event kinds are listed in app/ingestion.py.

Raw payloads, log messages and arbitrary metadata are discarded. Authentication users and hostnames still require authorized handling. Notes and names are analyst-provided fields and should avoid sensitive content. Audit traces are app-level records within the database. Database administrators retain access to their contents.

## Phase 2 review

Request validation returns a generic error without reflecting submitted values. Incident AI history is owner-scoped and stores validated responses; the underlying investigations remain visible to authorized members of the same workspace. Operator notes and reports require review before sharing. Generated local credentials, database dumps and backup archives belong under ignored local paths. Restrict backup permissions and retain the checksum file separately if it is needed for restore verification.

The work included defensive code review and dependency and candidate-file secret scans. A shared production installation would require log retention and deletion, organization-level access controls, external security review, concurrency/load validation and controls for total AI usage. Dependency audit coverage is limited to ecosystem advisory databases and installed dependencies.
