import importlib.util
import pathlib
import sys
import tempfile
import unittest


MODULE_PATH = pathlib.Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("demo_server", MODULE_PATH)

if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Could not load demo resource module")

demo_server = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = demo_server
SPEC.loader.exec_module(demo_server)


class DemoApplicationStateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.state = demo_server.DemoApplicationState(
            {
                "test-app": ("demo-test", "test-password"),
                "admin-panel": ("demo-admin", "admin-password"),
            },
            300,
        )

    def tearDown(self) -> None:
        self.state.close()

    def test_authentication_creates_resource_bound_session(self) -> None:
        token = self.state.authenticate("test-app", "demo-test", "test-password")

        self.assertIsNotNone(token)
        self.assertIsNotNone(self.state.get_session(token, "test-app"))
        self.assertIsNone(self.state.get_session(token, "admin-panel"))

    def test_invalid_password_does_not_create_session(self) -> None:
        token = self.state.authenticate("test-app", "demo-test", "wrong")

        self.assertIsNone(token)
        self.assertEqual(self.state.sessions, {})

    def test_action_and_logout_change_only_the_server_session(self) -> None:
        token = self.state.authenticate("test-app", "demo-test", "test-password")
        session = self.state.register_action(token, "test-app")

        self.assertEqual(session.action_count, 1)
        self.state.logout(token, "test-app")
        self.assertIsNone(self.state.get_session(token, "test-app"))

    def test_page_contains_no_credentials(self) -> None:
        page = demo_server.resource_page("test-app").decode("utf-8")

        self.assertIn("Доступ предоставлен", page)
        self.assertNotIn("test-password", page)
        self.assertNotIn("admin-password", page)

    def test_password_rotation_invalidates_old_password_and_sessions(self) -> None:
        token = self.state.authenticate("test-app", "demo-test", "test-password")
        rotated = self.state.rotate_password(
            "test-app",
            "demo-test",
            "test-password",
            "replacement-password-123!",
        )

        self.assertTrue(rotated)
        self.assertIsNone(self.state.get_session(token, "test-app"))
        self.assertIsNone(
            self.state.authenticate("test-app", "demo-test", "test-password")
        )
        self.assertIsNotNone(
            self.state.authenticate(
                "test-app",
                "demo-test",
                "replacement-password-123!",
            )
        )

    def test_dependency_adapter_updates_and_verifies_the_consumer(self) -> None:
        self.assertTrue(
            self.state.verify_dependency_password(
                "test-app-consumer", "demo-test", "test-password"
            )
        )
        self.assertTrue(
            self.state.rotate_dependency_password(
                "test-app-consumer",
                "demo-test",
                "test-password",
                "replacement-password-123!",
            )
        )
        self.assertFalse(
            self.state.verify_dependency_password(
                "test-app-consumer", "demo-test", "test-password"
            )
        )
        self.assertTrue(
            self.state.verify_dependency_password(
                "test-app-consumer", "demo-test", "replacement-password-123!"
            )
        )

    def test_rotated_password_survives_restart_without_plaintext_storage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_file = pathlib.Path(directory) / "credentials.json"
            state = demo_server.DemoApplicationState(
                {"test-app": ("demo-test", "test-password")},
                300,
                state_file,
            )
            self.assertTrue(
                state.rotate_password(
                    "test-app",
                    "demo-test",
                    "test-password",
                    "replacement-password-123!",
                )
            )
            state.close()

            serialized = state_file.read_text(encoding="utf-8")
            self.assertNotIn("test-password", serialized)
            self.assertNotIn("replacement-password-123!", serialized)
            self.assertIn('"dependencies"', serialized)

            restored = demo_server.DemoApplicationState.load(state_file, 300)
            try:
                self.assertIsNotNone(
                    restored.authenticate(
                        "test-app",
                        "demo-test",
                        "replacement-password-123!",
                    )
                )
            finally:
                restored.close()


if __name__ == "__main__":
    unittest.main()
