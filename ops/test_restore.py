import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing

from restore import TABLES, restore


class BackupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.path = self.directory / "input.json"
        self.tables = {name: [] for name in TABLES}
        self.tables["events"].append(dict(id="e", timestamp="2026-10-28T13:00:00Z",
            received_at="2026-10-28T13:01:00Z", source="custom", host="lab", user="test",
            action="log", outcome="unknown", src_ip="", dst_ip="", process="", command="",
            message="synthetic", raw="{}", sample=1, risk=0, severity="info",
            techniques="[]", evidence="[]", idempotency=None))
        self.body = {"format":"opensoc-backup-v1","created_at":"2026-10-28T13:01:00Z","tables": self.tables}

    def check(self, output=None):
        self.path.write_text(json.dumps(self.body), encoding="utf-8")
        return restore(self.path, output)

    def test_restore_and_prevent_overwrite(self):
        output = self.directory / "local.sqlite"
        self.assertEqual(self.check()["counts"]["events"], 1)
        self.assertFalse(output.exists())
        self.assertTrue(self.check(output)["restored"])
        with closing(sqlite3.connect(output)) as db:
            self.assertEqual(db.execute("SELECT owner FROM events").fetchone(), ("offline-restore",))
            self.assertEqual(db.execute("SELECT count(*) FROM api_tokens").fetchone(), (0,))
        with self.assertRaises(FileExistsError):
            self.check(output)

    def test_unexpected_credentials_and_partial_backup_rejected(self):
        self.tables["api_tokens"] = []
        with self.assertRaises(ValueError): self.check()
        del self.tables["api_tokens"]
        self.body["truncated"] = True
        with self.assertRaises(ValueError): self.check()

    def test_unknown_fields_and_invalid_json_rejected(self):
        self.tables["events"][0]["owner"] = "outside"
        with self.assertRaises(ValueError): self.check()
        del self.tables["events"][0]["owner"]
        self.tables["events"][0]["raw"] = "bad"
        with self.assertRaises(ValueError): self.check()

    def test_orphan_alert_rejected(self):
        self.tables["alerts"].append(dict(id="a",event_id="missing",created_at="2026-10-28T13:00:00Z",
            title="test",severity="low",risk=40,status="open",evidence="[]",techniques="[]",summary="test"))
        with self.assertRaises(ValueError): self.check()


if __name__ == "__main__":
    unittest.main()
