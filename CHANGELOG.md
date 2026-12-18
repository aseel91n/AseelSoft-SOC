# Changelog

## 4.0 — Local demo edition

### Added

- Synthetic traffic across the homepage, Bloom and Portfolio with four traffic classes.
- Visitor analytics with device and browser hints, estimated sessions and entry views.
- Seven investigation categories with grouped evidence, status updates and an audit trail.
- Filters for Saudi-local time, site, traffic class, device, source, severity, activity and HTTP response.
- Privacy controls and masked JSON page exports.

### Demo packaging

- Added a loopback-only launcher and an in-memory database that resets at startup.
- Replaced operational sign-in with explicit Viewer and Admin demo roles.
- Omitted remote transport, archive retrieval, deployment settings, private storage and operational reports.
- Added offline tests for access controls, aggregate counts, privacy, filters and case updates.

### Limitations

Human and crawler classifications are heuristic. Session estimates can merge or split visitors. A security indicator does not establish a breach. See the [measurement notes](README.md#interpreting-the-results).
