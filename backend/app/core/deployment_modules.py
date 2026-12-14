"""Explicit, opt-in module policy for the source-built modular deployment."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    label: str
    services: tuple[str, ...] = ()


MODULES = {
    "threat_radar": Module("Threat Radar (analyst-led triage)"),
    "ioc_investigation": Module("IOC Investigation (passive lookups)"),
    "malware_analysis": Module(
        "Malware Analysis (static triage)",
        ("malwaregraph-storage-permissions", "malwaregraph"),
    ),
    "virustotal": Module("VirusTotal Lookup (no submissions)"),
    "asset_surface": Module("Asset Surface (imported inventory)"),
    "emb3d": Module("EMB3D (embedded-device threat modeling)"),
}
CORE_MODULES = frozenset(("discover", "admin", "help"))
CORE_SERVICES = (
    "postgres", "redis", "attck-data-permissions", "logs-permissions",
    "migrate", "api", "frontend",
)

# Exact route templates and methods. Never make an entire mixed-purpose router
# reachable just because one of its capabilities was selected.
CORE_ROUTES = {
    ("GET", "/api/health"), ("GET", "/api/ready"), ("GET", "/api/system/startup"),
}
ROUTES = {
    "threat_radar": """
        GET /threat-radar/spaces
        POST /threat-radar/spaces
        GET /threat-radar/spaces/metrics
        GET /threat-radar/spaces/{space_id}
        GET /threat-radar/spaces/{space_id}/assets
        POST /threat-radar/spaces/{space_id}/assets
        PUT /threat-radar/spaces/{space_id}/assets/{asset_id}
        GET /threat-radar/spaces/{space_id}/alerts
        POST /threat-radar/spaces/{space_id}/alerts/{alert_id}/status
        GET /threat-radar/sources
        GET /threat-radar/signals
        POST /threat-radar/signals
        GET /threat-radar/signals/{signal_id}
        POST /threat-radar/signals/{signal_id}/triage
        GET /threat-radar/cases
        GET /threat-radar/cases/{case_id}
        GET /threat-radar/cases/{case_id}/graph
        POST /threat-radar/cases/{case_id}/score
        POST /threat-radar/evidence
        GET /threat-radar/product-exposure
        GET /threat-radar/watchlists/{watchlist}
        GET /threat-radar/queues/{queue}
        GET /retrohunt/signals
        GET /retrohunt/stats
        GET /cve/library
    """,
    "ioc_investigation": """
        POST /ioc/investigate
        GET /ioc/investigations
        GET /ioc/investigations/{session_id}
        DELETE /ioc/investigations/{session_id}
    """,
    "virustotal": "POST /ioc/virustotal/lookup",
    "asset_surface": """
        GET /asset-surface/csv-schema
        POST /asset-surface/analyze
        GET /asset-surface/cases
        GET /asset-surface/cases/{case_id}
        DELETE /asset-surface/cases/{case_id}
        GET /asset-surface/assets
        GET /asset-surface/intel-matches
    """,
    "emb3d": """
        GET /emb3d/catalog
        GET /emb3d/assets/report
        POST /emb3d/assets/assess
        POST /emb3d/preview
    """,
    "malware_analysis": """
        GET /malwaregraph/health
        GET /malwaregraph/analyses
        POST /malwaregraph/analyses
        GET /malwaregraph/analyses/{job_id}
        GET /malwaregraph/analyses/{job_id}/report
        GET /malwaregraph/analyses/{job_id}/strings
        GET /malwaregraph/analyses/{job_id}/files/preview
    """,
}


def parse_selection(value: str | None) -> frozenset[str] | None:
    """Unset preserves existing installs; core or an explicit list opts in."""
    if value is None:
        return None
    if value.strip() == "core":
        return frozenset()
    items = {name.strip().lower().replace("-", "_") for name in value.split(",")}
    invalid = items - MODULES.keys()
    if invalid:
        raise ValueError(f"Unknown deployment module(s): {', '.join(sorted(i or '(empty)' for i in invalid))}")
    return frozenset(items)


def visible_modules(selection: frozenset[str] | None) -> frozenset[str] | None:
    return None if selection is None else selection | CORE_MODULES


def selected_services(selection: frozenset[str]) -> tuple[str, ...]:
    optional = tuple(service for key, module in MODULES.items() if key in selection for service in module.services)
    return CORE_SERVICES + optional


def allowed_route(method: str, path: str, selection: frozenset[str]) -> bool:
    if (method, path) in CORE_ROUTES or path.startswith("/api/auth/"):
        return True
    if selection and method == "GET" and path.startswith("/api/attack/"):
        return True  # shared read-only ATT&CK reference data
    for name in selection:
        for entry in ROUTES[name].splitlines():
            if entry.strip():
                verb, relative = entry.split()
                if (method, path) == (verb, f"/api{relative}"):
                    return True
    return False


def module_for_route(path: str) -> str | None:
    """Find the owner of a capability, including paths on shared routers."""
    for prefix, module in (
        ("/api/threat-radar/", "threat_radar"),
        ("/api/malwaregraph/", "malware_analysis"),
        ("/api/asset-surface/", "asset_surface"),
        ("/api/emb3d/", "emb3d"),
    ):
        if path.startswith(prefix):
            return module
    if path == "/api/ioc/virustotal/lookup":
        return "virustotal"
    if path == "/api/ioc/investigate" or path == "/api/ioc/investigations" or path.startswith("/api/ioc/investigations/"):
        return "ioc_investigation"
    return None
