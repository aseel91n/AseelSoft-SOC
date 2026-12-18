# AseelSoft SOC v4.0

**Local security analytics demo** · Python · Flask · SQLite · Vanilla JavaScript

AseelSoft SOC turns HTTP access records into a traffic overview, estimated visitor sessions and grouped investigations. Explore how the dashboard interprets a browser visit, a crawler request or a burst of failed sign-ins using 86 synthetic requests across three example sites.

The demo runs on loopback. It generates its own data in memory and includes no remote collector. Once dependencies are installed, the application works offline.

## Quick start

Use Python 3.11 or later with SQLite 3.35 or later. The demo was tested on Windows with Python 3.14. Node.js is optional for JavaScript syntax checks.

Run these commands from the repository root.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe demo.py
```

**macOS or Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python demo.py
```

Open [the local dashboard](http://127.0.0.1:5055/) in a modern browser. Choose **Explore as Viewer** or **Investigate as Admin**. Both are demonstration roles. Anyone with local access can choose either role without credentials.

Stop the process with Ctrl+C. Restarting rebuilds the sample, clears case edits and invalidates sessions. Browser refresh preferences and downloaded reports remain on your device.

## A five-minute walkthrough

1. **Overview** shows requests, entry views, status codes and a 24-interval timeline. The sample spans about 22 hours relative to startup.
2. **Traffic Intelligence** explains each classification. The initial sample contains 56 likely-human requests, 27 suspicious automated requests, one named crawler request and two unknown requests.
3. **Visitor Analytics** includes a **Bloom · Likely human** shortcut. Select Mobile and HTTP 200, then apply the filters. Expect 12 requests, eight entry views and four estimated sessions.
4. **Investigations** groups related evidence by source, site and category. Clear the filters to see all seven cases. As Admin, change a case to Investigating and check Audit Logs.
5. **Privacy On** hides addresses in the interface. Only Admin can reveal the documentation addresses. Export a masked JSON page to inspect the data outside the browser.

## How it works

```text
demo.py   synthetic HTTP records and availability samples
   |
   v
log_parser.py  ->  monitor.py + detector.py  ->  SQLite in memory
                          |                              |
                          +------ intelligence.py <------+
                                         |
                                  Flask JSON API
                                         |
                             HTML / CSS / JavaScript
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
