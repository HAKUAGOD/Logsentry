import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts/update-node.py"
spec = importlib.util.spec_from_file_location("updater", script)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class UpdateTest(unittest.TestCase):
    def test_api_timeout_uses_main_archive_revision(self):
        for sha in ("a" * 40, "", "z" * 40):
            blob = io.BytesIO()
            with tarfile.open(fileobj=blob, mode="w:gz", pax_headers={"comment": sha}) as archive:
                archive.addfile(tarfile.TarInfo("Logsentry-main/"))
            with patch.object(updater, "download", side_effect=[TimeoutError(), blob.getvalue()]) as fetch:
                if sha == "a" * 40:
                    self.assertEqual(updater.latest(), sha)
                else:
                    with self.assertRaises(ValueError):
                        updater.latest()
                self.assertEqual(fetch.call_args.args[0],
                                 "https://codeload.github.com/HAKUAGOD/Logsentry/tar.gz/refs/heads/main")

    def test_wrong_branch_is_rejected(self):
        with patch.object(updater, "download", return_value=b'{"ref":"refs/tags/main"}'):
            with self.assertRaises(ValueError):
                updater.latest()

    def test_changed_revision_stops_before_download(self):
        with patch.object(updater, "latest", return_value="a" * 40), patch.object(updater, "download") as fetch:
            with self.assertRaises(ValueError):
                updater.build("b" * 40)
            fetch.assert_not_called()

    def test_restart_failure_restores_all_programs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory in ("bin", "admin", "out", "src/scripts"):
                (root / directory).mkdir(parents=True)
            targets = []
            for name in (*updater.PROGRAMS, "logsentryctl", "update-node.py", "telegram-admin.sh", "uninstall.sh"):
                target = root / ("bin" if name in updater.PROGRAMS or name == "logsentryctl" else "admin") / name
                target.write_text("old")
                targets.append(target)
                (root / ("out" if name in updater.PROGRAMS else "src/scripts") / name).write_text("new")
            def restart(args, **kwargs):
                if args[0] == "systemctl" and targets[0].read_text() == "new":
                    self.assertTrue(all(t.read_text() == "new" for t in targets))
                    raise RuntimeError("failed restart")
            with patch.object(updater, "BIN", root / "bin"), patch.object(updater, "ADMIN", root / "admin"), \
                 patch.object(updater, "active", side_effect=lambda unit: unit == "logsentry-control-agent"), \
                 patch.object(updater.subprocess, "run", side_effect=restart):
                with self.assertRaisesRegex(RuntimeError, "failed restart"):
                    updater.install(root)
            self.assertTrue(all(t.read_text() == "old" for t in targets))


if __name__ == "__main__":
    unittest.main()
