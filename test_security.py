import os
import secrets
import subprocess
import sys
import unittest
from unittest.mock import patch

import app


class SecurityConfigurationTests(unittest.TestCase):
    def test_registration_is_closed_without_a_code(self):
        with patch.object(app, "REGISTRATION_PASSWORD", ""):
            account_id, error = app.register_participant(None, {"registration_password": ""})
        self.assertIsNone(account_id)
        self.assertTrue(error)

    def test_render_refuses_to_start_without_session_secret(self):
        env = os.environ.copy()
        env["RENDER"] = "true"
        env.pop("PIGSKIN_JUNKIES_SECRET", None)
        result = subprocess.run([sys.executable, "-c", "import app"], env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PIGSKIN_JUNKIES_SECRET must be configured", result.stderr)

    def test_render_uses_secure_cookies_by_default(self):
        env = os.environ.copy()
        env["RENDER"] = "true"
        env["PIGSKIN_JUNKIES_SECRET"] = secrets.token_urlsafe(32)
        env.pop("PIGSKIN_JUNKIES_COOKIE_SECURE", None)
        result = subprocess.run([sys.executable, "-c", "import app; print(app.COOKIE_SECURE)"], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "True")


if __name__ == "__main__":
    unittest.main()
