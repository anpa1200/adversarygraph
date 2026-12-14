import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from fastapi.testclient import TestClient


def test_module_switch_enforces_api_and_keeps_auth_boundary(app, monkeypatch):
    from app.api.routes import emb3d
    from app.core.config import settings
    from app.core.database import get_session, startup_managed_tables
    from app.services.auth import TeamUser, current_user

    assert "deployment_module_states" in {table.name for table in startup_managed_tables()}
    monkeypatch.setattr(settings, "auth_enabled", True)
    monkeypatch.setattr(settings, "deployment_modules", "emb3d")
    monkeypatch.setattr(emb3d, "_knowledge_base", lambda: SimpleNamespace(properties={}))
    monkeypatch.setattr(emb3d, "catalog_summary", lambda kb: {"fixture": "local"})

    class State:
        disabled = set()
        audit = []
        commits = 0

        async def execute(self, statement):
            if statement.is_insert:
                params = statement.compile().params
                if params["enabled"]:
                    self.disabled.discard(params["key"])
                else:
                    self.disabled.add(params["key"])
            return SimpleNamespace(scalars=lambda: iter(self.disabled))

        async def scalar(self, statement):
            return next((value for value in statement.compile().params.values()
                         if value in self.disabled), None)

        def add(self, event):
            self.audit.append(event)

        async def commit(self):
            self.commits += 1

    state = State()
    role = "admin"

    async def session():
        yield state

    async def user():
        return TeamUser(name="operator", roles=[role], modules=["emb3d"], permissions=["run_analysis"])

    previous = dict(app.dependency_overrides)
    app.dependency_overrides.update({current_user: user, get_session: session})
    try:
        client = TestClient(app)  # no lifespan: no network or database needed
        operator_url = "/api/auth/deployment/modules"
        endpoint = "/api/emb3d/catalog"
        listing = {module["key"]: module for module in client.get(operator_url).json()}
        assert listing["emb3d"]["enabled"] is True
        assert listing["virustotal"]["installed"] is False
        assert client.patch(f"{operator_url}/virustotal", json={"enabled": True}).status_code == 409
        assert client.patch(f"{operator_url}/admin", json={"enabled": False}).status_code == 404
        assert client.get(endpoint).status_code == 200
        assert client.patch(f"{operator_url}/emb3d", json={"enabled": False}).status_code == 200
        assert client.get(endpoint).status_code == 404
        assert client.get("/api/auth/me").json()["disabled_deployment_modules"] == ["emb3d"]
        role = "analyst"
        assert client.patch(f"{operator_url}/emb3d", json={"enabled": True}).status_code == 403
        role = "admin"
        assert client.patch(f"{operator_url}/emb3d", json={"enabled": True}).status_code == 200
        assert client.get(endpoint).status_code == 200
        assert state.commits == 2
        assert [event.details["enabled"] for event in state.audit] == [False, True]
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)


def test_explicit_selection_limits_shared_routes_and_preserves_legacy():
    backend = Path(__file__).resolve().parents[2]
    script = """
from fastapi.testclient import TestClient
from app.core.deployment_modules import ROUTES
from main import app
import os
paths = app.openapi()['paths']
assert '/api/auth/deployment/modules' in paths
assert '/api/ioc/virustotal/lookup' in paths
if os.getenv("DEPLOYMENT_MODULES"):
    assert '/api/ioc/investigate' not in paths
    assert not any(path.startswith(('/api/malwaregraph/', '/api/asset-surface/')) for path in paths)
    assert TestClient(app).post('/api/ioc/investigate',json={}).status_code == 404
else:
    assert '/api/ioc/investigate' in paths
    for entries in ROUTES.values():
        for route in entries.strip().splitlines():
            method, path = route.split()
            assert method.lower() in paths['/api' + path], route
"""
    env = dict(os.environ, AUTH_ENABLED="true")
    env.pop("DEPLOYMENT_MODULES", None)
    subprocess.run([sys.executable, "-c", script], cwd=backend, env=env, check=True)
    subprocess.run([sys.executable, "-c", script], cwd=backend,
                   env=dict(env, DEPLOYMENT_MODULES="virustotal"), check=True)
