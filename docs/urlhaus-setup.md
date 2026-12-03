# URLhaus plaintext feed recovery

The configured legacy URL `https://urlhaus.abuse.ch/downloads/text/` returned
HTTP 410 Gone during an unauthenticated diagnostic on 2026-10-25. The source
identifier can remain `custom-misp-export`; it is labeled URLhaus Malware URL
Feed and uses `custom-txt`. No source schema or public API change is required.

## Runtime secret reference

Official contract: <https://urlhaus.abuse.ch/api/>. Dataset downloads now use an
account Auth-Key in a personal export URL. The public documentation shows the
`https://urlhaus-api.abuse.ch/v2/files/exports/<Auth-Key>/<dataset>` layout; the
specific plaintext export URL is visible after account login. Copy that exact
URL from the account's **Plain-Text URL List** instructions. Do not guess the
filename, use a CSV dump, or place the authenticated URL in the IOC source URL,
`.env`, command arguments, issue text, or chat.

After approval to reconnect the account:

1. Provision the personal plaintext export URL as a secret through the local
   secret manager. The file must contain only that URL plus an optional final
   newline. This implementation supports HTTPS on `urlhaus-api.abuse.ch`, the
   documented v2 export layout, and a `.txt` plaintext export. It refuses
   redirects, other hosts, embedded userinfo, query strings and other formats.
   If the authenticated portal supplies a different contract, review it before
   changing the validator; it has not been authenticated or live-tested here.
2. Mount the secret read-only into API and worker containers, for example at
   `/run/secrets/urlhaus_export_url`. Ensure UID 999 can read it without making
   the host copy public. The secret file must be a regular file, not a symlink.
   The beat service also receives the reference setting for consistent config.
3. Set the non-secret variable
   `URLHAUS_EXPORT_URL_FILE=/run/secrets/urlhaus_export_url` in the local
   environment and provide the mounts through an approved Compose overlay.
   This change does not itself create a secret or mount a host path.
4. After deployment approval, rebuild the shared backend image and recreate
   API, worker and beat using the same approved overlay. Do not run migrations
   or recreate PostgreSQL for this change.
5. Retry only `custom-misp-export` with AI enrichment disabled. The retry sends
   the account credential only to the fixed official host and downloads the
   feed; it uploads no stored indicators. A successful import updates the local
   indicator store and source status. Do not trigger a full multi-source sync.

Missing credentials fail locally before any request. HTTP 401/403, retired
endpoints (410), unexpected status/content type, malformed/empty plaintext and
bounded network failures produce safe actionable messages. Neither upstream
response bodies nor authenticated URLs appear in those errors. Indicator
provenance uses the public URLhaus API documentation URL, never the secret URL.
Response size remains capped at 50 MiB with a 90-second timeout.

No credentials were provisioned or read, no authenticated request or source sync
was performed, and this integration change was not deployed during preparation.

## Deployment command shape after approval

Use an operator-approved overlay that mounts the same secret read-only into
API and worker, sets `URLHAUS_EXPORT_URL_FILE` to the container path, and
explicitly sets `AUTO_IOC_FULL_SYNC_ON_STARTUP=false` in API for a controlled
single-source recovery. The code default enables full startup sync; do not
restart API with a newly configured credential and accidentally trigger all
feeds. Coordinate this temporary setting with the operator rather than
silently changing scheduled behavior.

With that overlay in place, the command shape is:

```sh
docker compose -f docker-compose.yml -f /path/to/approved-urlhaus-overlay.yml build api
docker compose -f docker-compose.yml -f /path/to/approved-urlhaus-overlay.yml up -d --no-deps --no-build api worker beat
```

These commands are instructions only and were not executed for this change.
Then use the existing IOC source retry control for `custom-misp-export` alone,
with AI enrichment disabled. Successful authenticated export delivery and the
portal's exact plaintext filename remain live-verification steps after approval.
