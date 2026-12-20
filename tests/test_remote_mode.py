"""Remote/team deployment mode: opt-in binding, mandatory auth and proxy trust."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:  # pragma: no cover - optional web stack
    from fastapi.testclient import TestClient

    from dashboard.backend.config import Settings, reset_settings
    from dashboard.backend.main import create_app

    WEB_STACK = True
except Exception:  # noqa: BLE001
    WEB_STACK = False


@unittest.skipUnless(WEB_STACK, "FastAPI/httpx are not installed")
class RemoteModeTests(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "vcqa.sqlite3"
        os.environ.pop("VCQA_BASIC_AUTH", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        reset_settings()
        self._tmp.cleanup()

    def _remote(self, **overrides) -> Settings:
        values = {"host": "0.0.0.0", "db_path": self.db, "allow_remote": True}
        values.update(overrides)
        return Settings(**values)

    def test_non_loopback_requires_opt_in(self):
        with self.assertRaises(ValueError) as ctx:
            create_app(Settings(host="0.0.0.0", db_path=self.db))
        self.assertIn("VCQA_ALLOW_REMOTE", str(ctx.exception))

    def test_remote_open_mode_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            create_app(self._remote())
        self.assertIn("authentication", str(ctx.exception).lower())

    def test_exposed_loopback_also_requires_auth(self):
        with self.assertRaises(ValueError) as ctx:
            create_app(Settings(host="127.0.0.1", db_path=self.db, allow_remote=True))
        self.assertIn("authentication", str(ctx.exception).lower())

    def test_remote_requires_https_cors_origin(self):
        with self.assertRaises(ValueError):
            create_app(self._remote(cors_origins=["http://app.example.com"]))

    def test_remote_https_cors_origin_accepted_with_auth(self):
        os.environ["VCQA_BASIC_AUTH"] = "operator:secret-pass"
        app = create_app(self._remote(cors_origins=["https://app.example.com"]))
        with TestClient(app) as client:
            self.assertEqual(client.get("/api/repositories").status_code, 401)
            self.assertEqual(client.get("/api/health").status_code, 401)
            ok = client.get("/api/repositories", auth=("operator", "secret-pass"))
            self.assertEqual(ok.status_code, 200)

    def test_remote_with_owner_account_allows_login(self):
        local = create_app(Settings(host="127.0.0.1", db_path=self.db))
        with TestClient(local) as client:
            setup = client.post("/api/auth/setup", json={"username": "owner", "password": "ownerpass123"})
            self.assertEqual(setup.status_code, 200, setup.text)

        remote = create_app(self._remote())
        with TestClient(remote) as client:
            self.assertEqual(client.get("/api/repositories").status_code, 401)
            login = client.post("/api/auth/login", json={"username": "owner", "password": "ownerpass123"})
            self.assertEqual(login.status_code, 200, login.text)
            self.assertTrue(login.json()["authenticated"])
            self.assertEqual(client.get("/api/repositories").status_code, 200)

    def test_remote_fails_closed_if_auth_disappears(self):
        os.environ["VCQA_BASIC_AUTH"] = "operator:secret-pass"
        app = create_app(self._remote())
        with TestClient(app) as client:
            os.environ.pop("VCQA_BASIC_AUTH", None)
            response = client.get("/api/repositories")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["code"], "setup_required")

    def test_forwarded_host_is_not_trusted_by_default(self):
        os.environ["VCQA_BASIC_AUTH"] = "operator:secret-pass"
        app = create_app(self._remote())
        with TestClient(app) as client:
            response = client.post(
                "/api/repositories",
                json={"source": "x", "source_type": "local"},
                headers={"Origin": "https://evil.example", "X-Forwarded-Host": "evil.example"},
                auth=("operator", "secret-pass"),
            )
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json()["code"], "csrf_rejected")

    def test_trusted_proxy_accepts_forwarded_host(self):
        os.environ["VCQA_BASIC_AUTH"] = "operator:secret-pass"
        app = create_app(self._remote(trust_proxy=True))
        with TestClient(app) as client:
            response = client.post(
                "/api/repositories",
                json={"source": "x", "source_type": "local"},
                headers={"Origin": "https://evil.example", "X-Forwarded-Host": "evil.example"},
                auth=("operator", "secret-pass"),
            )
            self.assertNotEqual(response.status_code, 403)

    def test_remote_auth_status_requires_login(self):
        os.environ["VCQA_BASIC_AUTH"] = "operator:secret-pass"
        app = create_app(self._remote())
        with TestClient(app) as client:
            status = client.get("/api/auth/status").json()
            self.assertTrue(status["remote"])
            self.assertTrue(status["auth_required"])
            self.assertFalse(status["authenticated"])


if __name__ == "__main__":
    unittest.main()
