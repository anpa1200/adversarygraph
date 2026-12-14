# AdversaryGraph modular local deployment

Choose the tools before starting a **new, local deployment**. The generated
stack uses a separate Compose project, database volume, and loopback port. It
does not alter your existing installation or copy its data or credentials.

## Choose your modules

From the repository root, install PyYAML in a Python 3 environment and run:

```sh
python -m pip install PyYAML
python scripts/configure-modules.py
```

Type the numbers for the modules you want. Enter with no selection produces a
core-only configuration. For scripted setup:

```sh
python scripts/configure-modules.py --modules threat_radar,ioc_investigation,emb3d
```

Use `--list` for the accepted module keys. The manifest is
`compose.modular.generated.json`. Use `--port` to change the default of 3010;
the generator never starts containers, and will not overwrite an existing
manifest unless you provide `--force`.

| Module | Included in this deployment |
| --- | --- |
| Threat Radar | Analyst-led signal and case triage; automated monitors and active scanning are not included. |
| IOC Investigation | Passive research on public indicators. The module can send submitted indicators to public data providers. AI summaries are off. |
| Malware Analysis | Static submission, inspection, and reports, with an isolated internal MalwareGraph service. Runtime execution and AI workflows are not included. |
| VirusTotal Lookup | Analyst-initiated lookups only. Requires an approved API key. Do not submit sensitive identifiers to public services. |
| Asset Surface | Inventory import and deterministic assessment. No active scan or cloud AI enrichment. |
| EMB3D | Assess imported or supplied device properties against the embedded-device threat model. |

## Review and start

Create a separate, private `.env.modular` in the repository root. Set
`DB_PASS`, `REDIS_PASSWORD`, and `AUTH_BOOTSTRAP_ADMIN_PASSWORD` to distinct strong passwords.
Set `VIRUSTOTAL_API_KEY` only when you selected that module and its use is
approved. Keep the file outside source control. The default administrator is
`admin`. Rotate or remove the bootstrap password after account creation in
line with your deployment policy.

```sh
docker compose --env-file .env.modular -f compose.modular.generated.json config --services
docker compose --env-file .env.modular -f compose.modular.generated.json up -d --build
```

Open `http://127.0.0.1:3010` (or the selected port). This is a **local pilot**,
not a production hardening profile. API and database ports are not published.
Keep the existing `docker-compose.yml` workflow for existing deployments.
When changing selections on an existing **modular** deployment, review the new
service list and remove stale containers only after confirming that you are
operating on the modular project and have preserved any data you need.

Deployment selection and user access are independent. The server mounts
permitted API routes only, and installed modules still use normal authentication
and group permissions. Invalid selections fail closed. This version omits
unselected dedicated services; shared application images and database migrations
remain shared. It does not split the monolith into separate installable packages.

## Enable or disable modules in the running app

With authentication enabled, open **Admin Panel → Deployment modules** using
an account with Manage Auth access. Enable or disable an installed module.
The setting applies workspace-wide; it does not grant a new permission to
any user. It persists in PostgreSQL and the change is recorded in the audit log.
Disabling removes the entry from navigation and blocks new API requests for
that module. It does not delete saved work, stop services, or cancel jobs that
are already running. Refresh another user's open browser to see navigation
changes; API enforcement does not depend on a browser refresh.

The same control works with the existing bundled deployment. A module left
out of a modular deployment cannot be enabled from the UI: add it to the
manifest and redeploy first. The admin page does not get Docker access.

## Personal module visibility

Open **My modules** in the sidebar to show or hide shortcuts for available
modules in the sidebar and Discover. Each signed-in account has its own
preferences in that browser; with sign-in off, the preferences belong to
that browser. Use **Reset my view** to restore the defaults.

This is not an access setting. A user cannot show an uninstalled, disabled,
or unauthorized module. Hiding an available module does not disable it or
block authorized direct links.
