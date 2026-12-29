"""Replay native database failures through the upload path without model assistance."""
from contextlib import closing
import json
import sqlite3
import unittest

from run23 import investigate_package
from studio import prepare_upload


def classify(code, **extra):
    row = dict(id="write", component="scan-import", run_id="batch-two",
               timestamp="2026-12-22T07:15:00Z", observed_at="2026-12-22T07:15:01Z",
               attempt_id="try-one", operation_id="commit-row", status="FAILED",
               message="Database rejected the write.", error_code=code, **extra)
    bundle, _, _ = prepare_upload(json.dumps(row).encode(), "json")
    return investigate_package(bundle, lean="off")


class ConstraintTests(unittest.TestCase):
    def test_extended_codes_from_sqlite_match_existing_failure_classes(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                PRAGMA foreign_keys = ON;
                CREATE TABLE batches (id INTEGER PRIMARY KEY);
                CREATE TABLE items (id INTEGER PRIMARY KEY,
                                    reference TEXT NOT NULL UNIQUE,
                                    batch INTEGER REFERENCES batches(id));
                INSERT INTO batches VALUES (1);
                INSERT INTO items VALUES (1, 'existing', 1);
            """)
            for row, expected in (
                    ((2, "another", 2), "foreign_key_violation"),
                    ((2, None, 1), "null_constraint_violation"),
                    ((2, "existing", 1), "duplicate_keys"),
                    ((1, "another", 1), "duplicate_keys")):
                with self.subTest(row=row):
                    with self.assertRaises(sqlite3.IntegrityError) as failure:
                        db.execute("INSERT INTO items VALUES (?, ?, ?)", row)
                    result = classify(failure.exception.sqlite_errorname)
                    self.assertEqual(result["family"], "quality")
                    self.assertEqual(result["workflow23"]["diagnosis"], expected)
                    self.assertEqual(result["remediation"]["status"], "investigate")
                    self.assertFalse(result["remediation"]["executable"])

    def test_unspecified_or_conflicting_constraints_leave_the_mechanism_open(self):
        for result in (classify("SQLITE_CONSTRAINT"), classify("SQLITE_CONSTRAINT_UNKNOWN"),
                       classify("SQLITE_CONSTRAINT_FOREIGNKEY", sqlstate="23505")):
            self.assertEqual(result["verdict"], "incident")
            self.assertIsNone(result["workflow23"]["diagnosis"])
            self.assertFalse(result["remediation"]["executable"])
