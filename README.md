<p align="center">
  <img src="docs/brand/aseelsoft.svg" width="320" alt="AseelSoft Security Center">
</p>

<h1 align="center">AseelSoft SOC v4.0</h1>

<p align="center">
  <img src="docs/brand/version.svg" alt="Version 4.0">
  <img src="docs/brand/python.svg" alt="Python">
  <img src="docs/brand/flask.svg" alt="Flask">
  <img src="docs/brand/sqlite.svg" alt="SQLite">
  <img src="docs/brand/javascript.svg" alt="JavaScript">
  <img src="docs/brand/offline.svg" alt="Offline Demo">
</p>

<p align="center">
  <a href="#dashboard-preview">Dashboard Preview</a> ·
  <a href="#key-features">Key Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#verification">Verification</a>
</p>

AseelSoft SOC turns HTTP access records into a traffic overview, estimated visitor sessions and grouped investigations. Explore how the dashboard interprets a browser visit, a crawler request or a burst of failed sign-ins using 86 synthetic requests across three example sites.

The demo runs on loopback. It generates its own data in memory and includes no remote collector. Once dependencies are installed, the application works offline.

## Dashboard Preview

All three views use the built-in synthetic dataset with privacy mode enabled. Select a screenshot to inspect it at full size.

### Security Overview

The 24-hour timeline shows where requests cluster. The summary separates 86 requests from 33 entry views and highlights 15 flagged requests.

[![Security Overview showing volume, HTTP errors and a traffic spike in the last interval](docs/screenshots/security-overview.png)](docs/screenshots/security-overview.png)

### Visitor Analytics

Filtering Bloom to likely human traffic returns 24 requests, 16 entry views and eight estimated sessions. Each row explains the classification and its confidence.

[![Visitor Analytics with the Bloom and Likely Human Visitors filters applied](docs/screenshots/visitor-analytics.png)](docs/screenshots/visitor-analytics.png)

### Traffic Intelligence

Across all three sites, the dashboard groups requests into four classes. The 27 requests attributed to suspicious automation are a session-level estimate. The Overview flag count measures individual requests that matched detection rules.

[![Traffic Intelligence showing 56 likely human requests, one named crawler request, 27 suspicious automated requests and two unknown requests](docs/screenshots/traffic-intelligence.png)](docs/screenshots/traffic-intelligence.png)

## Key Features

| Feature | What you can do |
| --- | --- |
| Traffic analysis | Compare request patterns, status codes and client hints across three sites. |
| Visitor sessions | Filter by time, device and traffic class, then inspect the reasoning behind a label. |
| Incident review | Follow related activity across seven investigation categories and record a change of status. |
| Privacy controls | Compare Viewer and Admin permissions and export a masked JSON page. |
| Offline exploration | Run the entire workflow locally and restart to reset the in-memory dataset. |

## Quick start

Use Python 3.12 or later with SQLite 3.55.0 or later. The demo was tested on Windows x64 with Python 3.14 and SQLite 3.55.0. Node.js is optional for JavaScript syntax checks.

Run these commands from the repository root.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe backend/sqlite_runtime.py
```

If the check reports an older engine on Windows x64, run these two setup commands in the virtual environment. Skip them if the check passed.

~~~powershell
Invoke-WebRequest -UseBasicParsing -Uri https://www.sqlite.org/2026/sqlite-dll-win-x64-3550000.zip -OutFile .venv\sqlite.zip
.\.venv\Scripts\python.exe backend/sqlite_runtime.py .venv\sqlite.zip
~~~

Start the demo after a successful check.

~~~powershell
.\.venv\Scripts\python.exe demo.py
~~~

**macOS or Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python backend/sqlite_runtime.py
.venv/bin/python demo.py
```

On macOS, Linux and other architectures, use a Python distribution linked against a supported SQLite engine. If the check fails, update that distribution or its linked SQLite library and recreate the environment. Upgrading pip packages alone does not update Python's SQLite runtime.

Open [the local dashboard](http://127.0.0.1:5055/) in a modern browser. Choose **Explore as Viewer** or **Investigate as Admin**. Both are demonstration roles. Anyone with local access can choose either role without credentials.

Stop the process with Ctrl+C. Restarting rebuilds the sample, clears case edits and invalidates sessions. Browser refresh preferences and downloaded reports remain on your device.

## A five-minute walkthrough

1. **Overview** shows requests, entry views, status codes and a 24-interval timeline. The sample spans about 22 hours relative to startup.
2. **Traffic Intelligence** explains each classification. The initial sample contains 56 likely-human requests, 27 suspicious automated requests, one named crawler request and two unknown requests.
3. **Visitor Analytics** includes a **Bloom · Likely human** shortcut. Select Mobile and HTTP 200, then apply the filters. Expect 12 requests, eight entry views and four estimated sessions.
4. **Investigations** groups related evidence by source, site and category. Clear the filters to see all seven cases. As Admin, change a case to Investigating and check Audit Logs.
5. **Privacy On** hides addresses in the interface. Only Admin can reveal the documentation addresses. Export a masked JSON page to inspect the data outside the browser.

## Architecture

At startup, the demo creates access records and availability samples in memory. The API reads the stored events to calculate summaries and session estimates when a user selects a view.

```mermaid
flowchart TD
    A["demo.py · Synthetic data"] -->|HTTP records| B["Parse and validate"]
    B --> C["Detect patterns and group alerts"]
    C --> D[("SQLite in memory")]
    A -->|Availability samples| D
    D --> E["Traffic summaries"]
    D --> F["Sessions and investigations"]
    E --> G["Flask JSON API"]
    F --> G
    G -->|Case updates and audit events| D
    G <-->|Loopback only| H["HTML · CSS · JavaScript"]
    H --> I["Masked JSON export"]
    classDef source fill:#221b38,stroke:#a78bfa,color:#f4f1ff
    classDef local fill:#0f302e,stroke:#34d399,color:#ecfdf5
    class A,D,G source
    class H,I local
```

| Component | Responsibility |
| --- | --- |
| `demo.py` | Creates the dataset, keeps the database alive and binds to loopback on port 5055 |
| `backend/database.py` | Defines tables, indexes and process-local SQLite connections |
| `backend/log_parser.py`, `monitor.py`, `detector.py` | Parse access lines, validate scope, aggregate events and identify suspicious patterns |
| `backend/intelligence.py` | Derives client attributes, estimates sessions, classifies traffic and groups evidence |
| `backend/snapshot.py` | Provides compatibility with the sanitized snapshot schema |
| `backend/app.py` | Handles demo roles, CSRF checks, filters, audit events and case updates |
| `frontend/` | Renders charts, tables, controls and JSON exports without a build step |
| `tests/test_demo.py` | Exercises the API against a fresh in-memory dataset with outbound connections blocked |

## Interpreting the results

- **Requests** count HTTP records, including assets and errors. **Entry views** count successful GET requests to a site entry path or its index page, including HTTP 304. A request cannot confirm that someone viewed a rendered page.
- **Sessions** group records by site, source and client characteristics. An idle gap longer than 30 minutes starts another session. Shared networks may merge visitors. Device or network changes may split a visit.
- **Traffic labels** combine client hints with paths, status codes, timing and behavior. A named crawler can be impersonated. Confidence levels are qualitative and have no measured accuracy guarantee.
- **Investigations** group related activity within five-minute gaps. The sample covers repository, environment file, API credential and WordPress scanning, directory probing, automated reconnaissance and brute-force indicators. A match alone cannot establish compromise.
- **Time and filters** use Saudi time (UTC+3). Classification uses surrounding activity before time and status filters narrow the displayed evidence.
- **Exports** include the current page, up to 100 rows, with the total and offset. The masked export omits source addresses. It retains timestamps and client attributes. Selected filter settings are not embedded.

## Security and scope

Keep the server on loopback. This educational build uses a development server and a role picker. It has no production identity verification, remote ingestion, real availability checks or durable storage. The sample uses RFC 5737 documentation addresses and a reserved example hostname. The browser loads assets locally.

Avoid entering personal information or secrets in analyst notes. Availability samples age as the demo runs, and rolling windows eventually move past the fixture. Restart to obtain a fresh timeline.

### SQLite runtime protection

The demo checks the engine loaded by Python before opening its in-memory database. The SQLite command-line version can differ. Each connection enables defensive mode, disables trusted schema and loadable extensions where available, and blocks attached databases. The app does not accept uploaded databases or arbitrary SQL.

The optional Windows x64 installer verifies the [official SQLite archive](https://www.sqlite.org/download.html) using a pinned SHA3-256 digest and checks the extracted DLL with SHA-256. The demo verifies the DLL again before loading it in its own process. Nothing is installed into system Python. No database binary is tracked in Git. The runtime check rejects outdated engines even if another module loaded SQLite first.

The minimum is a tested baseline, not a guarantee against future vulnerabilities. Review the [SQLite security notices](https://www.sqlite.org/cves.html) separately from Python package audits.

## Verification

Run the following commands with the virtual environment active, or use its Python executable directly.

```sh
python -m unittest discover -s tests -v
python -m pip check
node --check frontend/chart.js
node --check frontend/intelligence.js
node --check frontend/script.js
```

See [CHANGELOG.md](CHANGELOG.md) for the scope of this release and [VERSION](VERSION) for the application version.
