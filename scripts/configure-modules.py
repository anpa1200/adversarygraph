#!/usr/bin/env python3
"""Choose deployment modules and generate an isolated Compose manifest."""
import argparse
import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.deployment_modules import MODULES, parse_selection, selected_services  # noqa: E402


def make_compose(base, selection, port):
    keep = set(selected_services(selection))
    volumes = {"pg_socket", "attck_data", "adversarygraph_logs"}
    malware = "malware_analysis" in selection
    if malware:
        volumes.add("malwaregraph_storage")
    services = {}
    env_keys = {
        "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASS", "REDIS_URL",
        "ATTCK_DOMAINS", "ATTCK_DATA_DIR", "LOG_LEVEL", "LOG_DIR", "LOG_MAX_BYTES",
        "LOG_BACKUP_COUNT", "AUTH_SESSION_MINUTES", "AUTH_PASSWORD_MIN_LENGTH",
        "AUTH_PASSWORD_REQUIRE_UPPER", "AUTH_PASSWORD_REQUIRE_LOWER",
        "AUTH_PASSWORD_REQUIRE_NUMBER", "AUTH_PASSWORD_REQUIRE_SPECIAL",
        "AUTH_MFA_ENABLED", "AUTH_BOOTSTRAP_ADMIN_USERNAME",
    }

    for name, service in base["services"].items():
        if name not in keep:
            continue
        spec = copy.deepcopy(service)
        if "depends_on" in spec:
            deps = spec["depends_on"]
            spec["depends_on"] = (
                {key: value for key, value in deps.items() if key in keep}
                if isinstance(deps, dict) else [key for key in deps if key in keep]
            )
        if name == "postgres":
            spec.pop("ports", None)
            spec["volumes"][0] = "modular_db:/var/lib/postgresql/data"
        elif name == "logs-permissions":
            spec["command"] = "sh -c 'mkdir -p /app/logs && chown -R 999:999 /app/logs && chmod -R u+rwX,g+rwX,o-rwx /app/logs'"
        elif name == "frontend":
            spec["ports"] = [f"127.0.0.1:{port}:8080"]
            spec["environment"]["RATE_LIMIT_PROXY_SECRET"] = ""
        elif name == "api":
            spec.pop("extra_hosts", None)
            old_env = spec["environment"]
            spec["environment"] = {key: value for key, value in old_env.items() if key in env_keys}
            spec["environment"].update({
                "DEPLOYMENT_MODULES": ",".join(sorted(selection)) or "core",
                "AUTH_ENABLED": "true",
                "AUTH_SSO_MODE": "none",
                "SECURE_COOKIES": "false",  # HTTP on loopback only
                "AUTH_BOOTSTRAP_ADMIN_PASSWORD": "${AUTH_BOOTSTRAP_ADMIN_PASSWORD:?Set a strong bootstrap password in .env.modular}",
                "AUTO_IOC_FULL_SYNC_ON_STARTUP": "false",
                "ASSET_SCANNER_ENABLED": "false",
                "PCAP_ANALYZER_ENABLED": "false",
                "RAG_ENABLED": "false",
                "RAG_EMBEDDING_ENABLED": "false",
                "THREAT_HUNTING_AI_ENABLED": "false",
                "THREAT_HUNTING_AI_CLOUD_ENABLED": "false",
                "CORS_ALLOWED_ORIGINS": f"http://127.0.0.1:{port},http://localhost:{port}",
            })
            if "virustotal" in selection:
                spec["environment"]["VIRUSTOTAL_API_KEY"] = old_env["VIRUSTOTAL_API_KEY"]
            if malware:
                for key in ("MALWAREGRAPH_URL", "MALWAREGRAPH_API_KEY", "MALWAREGRAPH_STORAGE_DIR",
                            "MALWAREGRAPH_REQUEST_TIMEOUT_SECONDS", "MALWAREGRAPH_UPLOAD_TIMEOUT_SECONDS",
                            "MALWAREGRAPH_LONG_TIMEOUT_SECONDS", "MALWAREGRAPH_MAX_UPLOAD_BYTES"):
                    spec["environment"][key] = old_env[key]
            spec["networks"] = ["default"] + (["malwaregraph_internal"] if malware else [])
            spec["volumes"] = [
                entry for entry in spec["volumes"]
                if (entry.split(":", 1)[0] if isinstance(entry, str) else entry["source"]) in volumes
            ]
        elif name == "malwaregraph":
            spec["environment"] = {
                key: value for key, value in spec["environment"].items()
                if key in {"HOME", "MALWAREGRAPH_STORAGE_DIR", "MALWAREGRAPH_API_KEY",
                           "MALWAREGRAPH_RETENTION_DAYS", "MALWAREGRAPH_LOG_LEVEL",
                           "MALWAREGRAPH_MAX_LOG_BYTES", "MALWAREGRAPH_LOG_BACKUP_COUNT"}
            }
            spec["environment"]["MALWAREGRAPH_ENABLE_DYNAMIC_DEBUG"] = "false"
        services[name] = spec

    if keep != services.keys():
        raise ValueError(f"Base Compose is missing services: {', '.join(sorted(keep - services.keys()))}")
    manifest = {
        "name": "adversarygraph-modular",
        "services": services,
        "volumes": {key: base["volumes"][key] or {} for key in sorted(volumes)} | {"modular_db": {}},
    }
    if malware:
        manifest["networks"] = {"malwaregraph_internal": {"internal": True}}
    return manifest


def interactive_selection():
    print("Select modules to include (comma-separated numbers, or Enter for core only):")
    keys = list(MODULES)
    for i, (key, module) in enumerate(MODULES.items(), start=1):
        print(f"  {i}. {module.label}")
    answer = input("Modules: ").strip()
    if not answer:
        return "core"
    numbers = [int(value.strip()) for value in answer.split(",")]
    if any(number < 1 or number > len(keys) for number in numbers):
        raise ValueError("Choose a displayed module number.")
    return ",".join(keys[number - 1] for number in numbers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List selectable keys.")
    parser.add_argument("--modules", help="Comma-separated module keys, or core.")
    parser.add_argument("--port", type=int, default=3010, help="Loopback frontend port (default 3010).")
    parser.add_argument("--output", type=Path, default=ROOT / "compose.modular.generated.json")
    parser.add_argument("--force", action="store_true", help="Replace a previous generated manifest.")
    args = parser.parse_args()
    if args.list:
        for key, module in MODULES.items():
            print(f"{key}: {module.label}")
        return
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    mode = "w" if args.force else "x"
    try:
        import yaml
        selection = parse_selection(args.modules if args.modules is not None else interactive_selection())
        assert selection is not None
        base = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        data = make_compose(base, selection, args.port)
        with args.output.open(mode, encoding="utf-8") as out:
            json.dump(data, out, indent=2)
            out.write("\n")
    except ImportError:
        parser.error("PyYAML is required: install it in your Python environment.")
    except (EOFError, OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Saved {args.output} ({', '.join(sorted(selection)) or 'core only'}).")
    print("No services started. See docs/modular-deployment.md.")


if __name__ == "__main__":
    main()
