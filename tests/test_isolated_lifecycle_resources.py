"""Synthetic private resource journals; observations alone never delete files."""

import copy
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from test_isolated_lifecycle_v2 import fixture_declaration, start_fixture
from isolated_runs import lifecycle_contract as c
from isolated_runs.lifecycle_resources import (
    _ResourceJournal,
    file_facts,
    require_same_file,
)
from isolated_runs.lifecycle_store import Slots


class ResourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.fd)
        self.declared = fixture_declaration()
        self.resource = {
            "schema": "idarsi.lifecycle-kvm-resource/v2",
            "kind": "overlay",
            "purpose": "guest:node",
            "identity": str(uuid.uuid4()),
            "properties": {"path": "/synthetic/owned.qcow2"},
        }
        self.declared["resource_intents"] = [
            {
                "kind": "overlay",
                "identity": self.resource["identity"],
                "binding_digest": c.digest(self.resource),
            }
        ]
        authority = self.root / "fixture-authority"
        authority.mkdir(mode=0o700)
        slots = Slots(authority)
        slots.initialize()
        start_fixture(slots, self.declared)
        self.operation = {
            "target": self.resource["identity"],
            "declaration_digest": c.digest(self.declared),
            "actor_epoch": self.declared["actor_epoch"],
        }
        self.journal = _ResourceJournal(self.fd, self.declared, self.resource)

    def test_creation_observations_are_append_only_and_exactly_bound(self):
        first = self.journal.append(
            self.operation, "intent", {"path": "/synthetic/owned.qcow2"}
        )
        second = self.journal.append(
            self.operation, "inode_journalled", {"device": 1, "inode": 2}
        )
        self.assertEqual(second["predecessor_digest"], c.digest(first))
        self.assertEqual(self.journal.read(), [first, second])
        changed = copy.deepcopy(self.resource)
        changed["properties"]["path"] = "/synthetic/foreign.qcow2"
        with self.assertRaises(c.LifecycleError):
            _ResourceJournal(self.fd, self.declared, changed)

    def test_final_absence_cannot_be_reopened_as_new_ownership(self):
        self.journal.append(self.operation, "absent", {})
        with self.assertRaises(c.LifecycleError):
            self.journal.append(self.operation, "published", {})

    def test_cache_entry_has_no_deletion_or_absence_state(self):
        resource = dict(self.resource, kind="cache_entry")
        self.declared["resource_intents"] = [
            {
                "kind": "cache_entry",
                "identity": resource["identity"],
                "binding_digest": c.digest(resource),
            }
        ]
        journal = _ResourceJournal(self.fd, self.declared, resource)
        operation = dict(self.operation, declaration_digest=c.digest(self.declared))
        with self.assertRaises(c.LifecycleError):
            journal.append(operation, "absent", {})

    def test_pending_or_unrecognized_journal_members_fail_closed(self):
        self.journal.append(self.operation, "intent", {})
        path = self.root / self.resource["identity"] / ".pending-00000002.json"
        path.write_text("{}")
        path.chmod(0o600)
        with self.assertRaises(c.LifecycleError):
            self.journal.read()

    def test_missing_metadata_is_not_a_resource_absence_observation(self):
        self.assertEqual(self.journal.read(), [])
        self.assertTrue(self.root.is_dir())

    def test_original_inode_and_single_link_are_required_not_adopted(self):
        path = self.root / "file"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600)
        try:
            facts = file_facts(fd)
            require_same_file(fd, facts, publisher_uid=os.getuid())
            wrong = dict(facts, inode=facts["inode"] + 1)
            with self.assertRaises(c.LifecycleError):
                require_same_file(fd, wrong, publisher_uid=os.getuid())
            os.link(path, self.root / "alias")
            with self.assertRaises(c.LifecycleError):
                file_facts(fd)
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
