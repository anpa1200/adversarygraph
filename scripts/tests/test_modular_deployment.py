from itertools import combinations
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/configure-modules.py"
spec = importlib.util.spec_from_file_location("configure_modules", SCRIPT)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

from app.core.deployment_modules import (  # noqa: E402
    CORE_MODULES, CORE_SERVICES, MODULES, allowed_route, parse_selection, visible_modules,
)


class ModularDeploymentTests(unittest.TestCase):
    def test_selection_distinguishes_legacy_and_core(self):
        self.assertIsNone(parse_selection(None))
        self.assertIsNone(visible_modules(None))
        self.assertEqual(visible_modules(parse_selection("core")), CORE_MODULES)
        self.assertEqual(parse_selection(" virusTotal, IOC-Investigation,virustotal "),
                         {"virustotal", "ioc_investigation"})
        for invalid in ("", "core,emb3d", "emb3d,", "unsupported"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_selection(invalid)

    def test_all_profiles_have_consistent_and_isolated_services(self):
        base = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
        for count in range(len(MODULES) + 1):
            for choice in combinations(MODULES, count):
                with self.subTest(choice=choice):
                    config = generator.make_compose(base, frozenset(choice), 3010)
                    self.assertEqual(config["name"], "adversarygraph-modular")
                    services = config["services"]
                    expected = set(CORE_SERVICES)
                    if "malware_analysis" in choice:
                        expected |= {"malwaregraph", "malwaregraph-storage-permissions"}
                        self.assertEqual(config["networks"], {"malwaregraph_internal": {"internal": True}})
                    else:
                        self.assertNotIn("networks", config)
                        self.assertNotIn("malwaregraph_storage", config["volumes"])
                    self.assertEqual(set(services), expected)
                    self.assertEqual([key for key, v in services.items() if v.get("ports")], ["frontend"])
                    self.assertEqual(services["frontend"]["ports"], ["127.0.0.1:3010:8080"])
                    self.assertIn("modular_db:/var/lib/postgresql/data", services["postgres"]["volumes"])
                    env = services["api"]["environment"]
                    self.assertEqual(env["AUTH_ENABLED"], "true")
                    self.assertEqual(env["AUTO_IOC_FULL_SYNC_ON_STARTUP"], "false")
                    self.assertEqual(env["ASSET_SCANNER_ENABLED"], "false")
                    self.assertEqual("VIRUSTOTAL_API_KEY" in env, "virustotal" in choice)
                    self.assertNotIn("OPENAI_API_KEY", env)
                    self.assertEqual(parse_selection(env["DEPLOYMENT_MODULES"]), set(choice))
                    for service in services.values():
                        self.assertLessEqual(set(service.get("depends_on", [])), set(services))

    def test_shared_router_does_not_expose_unselected_operations(self):
        vt = frozenset({"virustotal"})
        ioc = frozenset({"ioc_investigation"})
        all_modules = frozenset(MODULES)
        self.assertTrue(allowed_route("POST", "/api/ioc/virustotal/lookup", vt))
        self.assertFalse(allowed_route("POST", "/api/ioc/virustotal/lookup", ioc))
        self.assertTrue(allowed_route("POST", "/api/ioc/investigate", ioc))
        self.assertFalse(allowed_route("POST", "/api/ioc/investigate", vt))
        self.assertFalse(allowed_route("POST", "/api/malwaregraph/analyses/{job_id}/runtime-debug-sessions", all_modules))
        self.assertFalse(allowed_route("POST", "/api/threat-radar/spaces/{space_id}/monitors/{monitor_id}/run", all_modules))
        self.assertTrue(allowed_route("POST", "/api/emb3d/preview", frozenset({"emb3d"})))
        self.assertFalse(allowed_route("GET", "/api/threat-radar/signals", frozenset()))

    def test_cli_interactive_config_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "compose.json"
            command = [sys.executable, str(SCRIPT), "--output", str(path), "--port", "3021"]
            first = subprocess.run(command, input="1,6\n", capture_output=True, text=True, check=True)
            self.assertIn("No services started.", first.stdout)
            self.assertEqual(json.loads(path.read_text())["services"]["api"]["environment"]["DEPLOYMENT_MODULES"],
                             "emb3d,threat_radar")
            before = path.read_bytes()
            second = subprocess.run(command + ["--modules", "core"], capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(path.read_bytes(), before)
            subprocess.run(command + ["--modules", "core", "--force"], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(path.read_text())["services"]["api"]["environment"]["DEPLOYMENT_MODULES"], "core")


if __name__ == "__main__":
    unittest.main()
