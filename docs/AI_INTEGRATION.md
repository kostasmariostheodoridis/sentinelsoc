# AI integration

```mermaid
flowchart LR
    User[Selected event, alert or incident ID] --> API[Authenticated analysis endpoint]
    API --> Evidence[Allowed system-owned fields only]
    Evidence --> Mode{Configured provider}
    Mode --> Mock[Deterministic mock]
    Mode --> OpenAI[Official Responses API SDK]
    Mock --> Schema[Structured analysis]
    OpenAI --> Schema
    Schema --> Analyst[Analyst review]
```

`AI_PROVIDER=mock` is the default. The interface labels these analyses **Simulated AI response.** Output includes confirmed record facts, hypotheses, defensive steps, and missing evidence. With `AI_PROVIDER=openai`, set both `OPENAI_API_KEY` and `OPENAI_MODEL`. An incomplete configuration returns HTTP 503. Requests use bounded retries, a timeout and structured outputs. External requests are opt-in. The assistant passes the record type, local database ID, severity and system-owned state. Raw logs, notes, addresses and identities stay outside the prompt. The API requests `store=false`. Outputs are rendered as text and require analyst review.

OpenAI SDK tests use mocked HTTP. Live OpenAI API execution has yet to be verified. Per-record analysis supports saved incident history.

## Saved incident conversations

Authorized workspace members can request an incident summary, evidence review or defensive next steps. Each response is stored with its validated structured fields and focus. Reopen an incident's analysis through **Load conversation** on the AI Security Assistant screen. History is private to the author even when another signed-in analyst can open the same incident. The UI shows the last 25 turns, and each user–incident conversation is capped at 200. Alert and event analyses remain transient.

Incident requests may include counts of linked records. Provider inputs exclude user notes, descriptions, addresses, identities, typed free-form prompts and previously generated text. The saved history is a record of past analyses. Model calls use the selected incident's current record state and focus.
