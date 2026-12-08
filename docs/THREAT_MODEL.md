# Threat model

The intended deployment is a single local workspace containing synthetic or authorized telemetry. Assets are account credentials, sessions, normalized telemetry, investigations, and an optional AI API key. Trust boundaries are the browser, API, database, Docker host and opt-in AI provider.

| Threat | Control and residual risk |
| --- | --- |
| Session theft or CSRF | HttpOnly Strict cookies, exact Origin and separate CSRF checks on mutations, database revocation, short session lifetime. TLS and Secure cookies are needed outside loopback. |
| Broken access control | API checks admin operations server-side. Analysts share a workspace and can see its cases. |
| Injection and path traversal | SQLAlchemy binds query values, declarative detection rules are validated, and browser upload bytes are parsed in memory. |
| Script injection | React renders untrusted data as text. The served build includes CSP and frame denial. |
| Exhaustion | Body, file, record, page, evidence, output, scan and login-attempt limits. A multi-user deployment needs broader concurrency and sustained-input controls. |
| Secret or identity exposure | Only allowlisted normalized fields persist. Logs may still include sensitive information in identifier-shaped values. Use authorized datasets. |
| Prompt injection | Only system-owned enums and a local record ID go to the provider. Structured AI responses stay in a text-only review interface. |
| CSV formula injection | Export text is escaped for formula-leading values and CSV quoting is handled by the standard library. |
| Dependency compromise | Lockfiles, CI audits and an immutable checkout action pin. Image and runtime supply chains warrant independent review. |
