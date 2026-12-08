# Incident response

Alerts start New. An analyst can acknowledge them or classify them as False Positive. Acknowledged alerts can move into investigation, resolution or false-positive classification. Investigating alerts can be resolved or classified false positive.

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> Triage
    Triage --> Investigating
    Investigating --> ContainmentPlanning
    Investigating --> RemediationPlanning
    Investigating --> Resolved
    ContainmentPlanning --> RemediationPlanning
    ContainmentPlanning --> Resolved
    RemediationPlanning --> Resolved
    Resolved --> Closed
    Closed --> [*]
```

Containment Planning and Remediation Planning store human-reviewed action proposals. The application records assignments, notes, status changes, timestamps, linked alerts and related events. A resolution summary is required to resolve an incident. The detail screen displays up to 100 history rows and 100 evidence events.

## Printable incident report

Open an incident and select **View incident report**. The report uses the case description as the executive summary and displays severity, status, timestamps, recorded evidence, related alerts and events, timeline, analyst notes, defensive recommendations and resolution. A distinct analyst-controlled hypotheses field separates tentative explanations from records attached as evidence. **Print incident report** opens the local print dialog. Review the report before sharing. Source identifiers can be sensitive in real workspaces. The display caps from the investigation view also apply to the print view.
