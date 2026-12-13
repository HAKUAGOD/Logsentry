import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts/update-node.py"
spec = importlib.util.spec_from_file_location("updater", script)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class UpdateTest(unittest.TestCase):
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
