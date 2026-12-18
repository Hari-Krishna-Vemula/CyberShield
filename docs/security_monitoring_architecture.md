# Security Monitoring Architecture

## Purpose

CyberShield currently analyzes persisted IDS, DLP, alerts, and correlation records. Phase 3 adds a controlled path for future live telemetry without claiming OS- or network-level enforcement.

## Data flow

```text
Authorized sensor or collector
  -> authenticated ingestion API
  -> input validation and rate limiting
  -> intrusion_logs / data_leak_incidents
  -> security alerts and correlation run
  -> React monitoring and analytics dashboards
```

## Ingestion contract

Collectors should send only normalized metadata: source IP, protocol, attack classification, severity, and event timestamp. Payloads must be schema-validated, size-limited, authenticated, and audit logged before persistence.

## Operational safeguards

- Use a dedicated service identity once authentication is introduced in Phase 4.
- Accept only private collector network ranges at deployment.
- Rate limit ingestion routes and reject malformed payloads.
- Preserve raw packet capture outside the application database; store retention-controlled references only.
- Treat external threat-intelligence results as advisory enrichment, never as blocking decisions.

## Real-time delivery

The frontend should initially poll the existing analytics endpoints. A future WebSocket or Server-Sent Events layer may broadcast sanitized incident summaries after the authentication and audit controls are complete.
