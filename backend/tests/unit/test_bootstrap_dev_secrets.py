"""Cross-platform, dependency-free tests for the development secret bootstrap."""

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import bootstrap_dev_secrets
from scripts.bootstrap_dev_secrets import bootstrap


class DevelopmentSecretsTests(unittest.TestCase):
    names = {
        "postgres_password",
        "migrator_database_url",
        "runtime_database_url",
        "webhook_secret",
        "session_signing_secret",
    }

    def assert_created_files(self, directory: Path) -> None:
        self.assertEqual({item.name for item in directory.iterdir()}, self.names)
        if os.name == "nt":
            # Windows exposes the file read-only attribute, not POSIX ACLs.
            self.assertTrue(
                all(not item.stat().st_mode & stat.S_IWRITE for item in directory.iterdir())
            )
        else:
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertTrue(
                all(stat.S_IMODE(item.stat().st_mode) == 0o444 for item in directory.iterdir())
            )
        for item in directory.iterdir():
            content = item.read_bytes()
            valid = len(content.rstrip(b"\n")) >= 32 and content.endswith(b"\n")
            valid = valid and b"\r" not in content
            self.assertTrue(valid)  # Do not print generated secrets on failure.

    def test_development_only_private_and_nonoverwriting(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "throwaway"
            with self.assertRaises(ValueError):
                bootstrap(directory, "production")
            self.assertFalse(directory.exists())
            bootstrap(directory, "development")
            self.assert_created_files(directory)
            before = {item.name: item.read_bytes() for item in directory.iterdir()}
            with self.assertRaises(ValueError):
                bootstrap(directory, "development")
            unchanged = all(
                (directory / name).read_bytes() == value for name, value in before.items()
            )
            self.assertTrue(unchanged)  # Do not print generated secrets on failure.
            self.assertTrue(os.access(directory, os.W_OK))

    def test_bootstrap_works_when_fchmod_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "throwaway"
            with mock.patch.object(os, "fchmod", None, create=True):
                bootstrap(directory, "development")
            self.assert_created_files(directory)

    def test_windows_path_creates_writable_then_sets_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "throwaway"
            windows_os = mock.Mock(wraps=os)
            windows_os.name = "nt"
            for name in ("O_WRONLY", "O_CREAT", "O_EXCL", "O_BINARY"):
                setattr(windows_os, name, getattr(os, name, 0))
            windows_os.fchmod = mock.Mock(side_effect=AssertionError("Windows must not use fchmod"))
            with mock.patch.object(bootstrap_dev_secrets, "os", windows_os):
                bootstrap(directory, "development")
            self.assert_created_files(directory)
            self.assertEqual(windows_os.chmod.call_count, len(self.names))
            self.assertTrue(all(call.args[2] == 0o600 for call in windows_os.open.call_args_list))
            windows_os.fchmod.assert_not_called()

    def test_any_existing_file_prevents_partial_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "throwaway"
            directory.mkdir()
            existing = directory / "webhook_secret"
            existing.write_text("existing development fixture", encoding="utf-8")
            with self.assertRaises(ValueError):
                bootstrap(directory, "development")
            self.assertEqual(existing.read_text(encoding="utf-8"), "existing development fixture")
            self.assertEqual({item.name for item in directory.iterdir()}, {existing.name})

    def test_cli_does_not_print_secrets_and_reports_windows_acl_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "throwaway"
            command = [
                sys.executable,
                "scripts/bootstrap_dev_secrets.py",
                "--directory",
                str(directory),
            ]
            environment = dict(os.environ, ENV="development")
            result = subprocess.run(command, capture_output=True, text=True, env=environment)  # noqa: S603
            self.assertEqual(result.returncode, 0)
            self.assert_created_files(directory)
            output = result.stdout + result.stderr
            disclosed = any(
                item.read_text(encoding="utf-8").strip() in output for item in directory.iterdir()
            )
            self.assertFalse(disclosed)  # Do not print the output or secrets on failure.
            if os.name == "nt":
                self.assertIn("ACL", result.stderr)


if __name__ == "__main__":
    unittest.main()
