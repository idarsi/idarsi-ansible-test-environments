"""Real private POSIX ACL regressions; no ACL tools, packages or host changes."""

import errno
import os
import stat
import struct
import unittest
from unittest.mock import patch

import test_isolated_lifecycle_authorization_floor as fixtures
from isolated_runs import lifecycle_authorization_floor as floor
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_store as store


class FloorAclTests(unittest.TestCase):
    def setUp(self):
        self.base = fixtures.FloorTests()
        self.addCleanup(self.base.doCleanups)
        self.base.setUp()

    def acl(self, path, *, default=False):
        """Linux POSIX ACL v2: named user, zero mask, unchanged 0700/0600."""
        mode = stat.S_IMODE(path.stat().st_mode)
        owner_permissions = (mode >> 6) & 7
        undefined = 0xFFFFFFFF
        named = 60001 if os.getuid() != 60001 else 60002
        entries = [
            (1, owner_permissions, undefined),
            (2, 4, named),
            (4, 0, undefined),
            (16, 0, undefined),
            (32, 0, undefined),
        ]
        raw = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in entries
        )
        name = "system.posix_acl_default" if default else "system.posix_acl_access"
        try:
            os.setxattr(path, name, raw, follow_symlinks=False)
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
                self.skipTest(
                    "Private fixture filesystem lacks POSIX ACL xattrs: "
                    + str(exc.errno)
                )
            raise
        self.assertIn(name, os.listxattr(path, follow_symlinks=False))
        self.assertEqual(os.getxattr(path, name, follow_symlinks=False), raw)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        return name

    def path(self, fx):
        return self.base.slot(fx) / floor.DIRECTORY

    def no_authority(self, fx, workload):
        self.assertEqual(workload, [])
        self.assertFalse((self.base.slot(fx) / "allocation.json").exists())
        receipts = self.base.slot(fx) / "receipts"
        if receipts.exists():
            self.assertEqual(list(receipts.iterdir()), [])

    def test_inherited_parent_default_acl_refuses_initialization_before_permit_or_allocation(
        self,
    ):
        fx = self.base.draft()
        self.acl(fx.root, default=True)
        workload = []
        with patch.object(floor, "publish", wraps=floor.publish) as publish:
            with self.assertRaises(c.LifecycleError):
                fx.slots.prep_start(fx.request, fx.selection)
                workload.append(True)
            publish.assert_not_called()
        self.no_authority(fx, workload)
        self.assertFalse(self.base.slot(fx).exists())
        stage = fx.root / (".preparation-" + fx.declared["nonce"]) / floor.DIRECTORY
        self.assertIn("system.posix_acl_default", os.listxattr(stage))
        self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
        self.assertFalse(self.base.revoke(fx)["consumable"])

    def test_initial_permit_acl_added_at_publication_is_rejected_before_anchor_capture(
        self,
    ):
        for directory in (False, True):
            with self.subTest(directory=directory):
                fx = self.base.draft()
                original = floor.publish
                seen, workload = [], []

                def publish(fd, name, value):
                    original(fd, name, value)
                    if name == "permit.json":
                        path = (
                            fx.root
                            / (".preparation-" + fx.declared["nonce"])
                            / floor.DIRECTORY
                        )
                        self.acl(path if directory else path / name, default=directory)
                        seen.append(True)

                with (
                    patch.object(floor, "publish", side_effect=publish),
                    self.assertRaises(c.LifecycleError),
                ):
                    fx.slots.prep_start(fx.request, fx.selection)
                    workload.append(True)
                self.assertEqual(seen, [True])
                self.no_authority(fx, workload)
                self.assertFalse(self.base.slot(fx).exists())

    def test_directory_acl_added_during_unused_read_is_rechecked_before_proof_or_allocation(
        self,
    ):
        fx = self.base.make()
        original = floor._permit_file
        workload = []

        def read(fd):
            result = original(fd)
            self.acl(self.path(fx), default=True)
            return result

        with self.base.actor(fx) as actor:
            with (
                patch.object(floor, "_permit_file", side_effect=read),
                self.assertRaises(c.LifecycleError),
            ):
                floor.require_unused(actor.fd, fx.record, fx.selection)
            with self.assertRaises(c.LifecycleError):
                actor.authorize_allocation()
                workload.append(True)
        self.no_authority(fx, workload)

    def test_postpublication_directory_acls_preserve_identity_mode_but_block_allocation(
        self,
    ):
        for default in (True, False):
            with self.subTest(default=default):
                fx = self.base.make()
                path = self.path(fx)
                before = path.stat()
                workload = []
                with self.base.actor(fx) as actor:
                    name = self.acl(path, default=default)
                    after = path.stat()
                    self.assertEqual(
                        (before.st_dev, before.st_ino, before.st_uid, before.st_mode),
                        (after.st_dev, after.st_ino, after.st_uid, after.st_mode),
                    )
                    with self.assertRaises(c.LifecycleError):
                        actor.authorize_allocation()
                        workload.append(True)
                self.no_authority(fx, workload)
                self.assertIn(name, os.listxattr(path))  # never repaired
                self.assertFalse(self.base.revoke(fx)["consumable"])

    def test_unused_original_permit_access_acl_blocks_noallocation_publication(self):
        fx = self.base.make()
        workload = []
        with self.base.actor(fx) as actor:
            path = self.path(fx) / "permit.json"
            original = path.stat()
            name = self.acl(path)
            self.assertEqual(path.stat().st_ino, original.st_ino)
            with self.assertRaises(c.LifecycleError):
                floor.require_unused(actor.fd, fx.record, fx.selection)
            # Test startup-revocation refusal BEFORE an allocation attempt can
            # taint the actor; the original floor ACL itself must block proof.
            with self.assertRaises(c.LifecycleError):
                actor.settle("cancelled")
            with self.assertRaises(c.LifecycleError):
                actor.authorize_allocation()
                workload.append(True)
        self.no_authority(fx, workload)
        self.assertIn(name, os.listxattr(path))
        self.assertFalse(self.base.revoke(fx)["consumable"])

    def test_consumed_publication_and_unlink_acl_races_never_publish_allocation(self):
        for change in ("inherited", "consumed_file", "after_original_unlink"):
            with self.subTest(change=change):
                fx = self.base.make()
                path = self.path(fx)
                original_publish, original_unlink = floor.publish, os.unlink
                seen, workload = [], []

                def publish(fd, name, value):
                    if name == "consumed.json" and change == "inherited":
                        self.acl(path, default=True)
                    original_publish(fd, name, value)
                    if name == "consumed.json":
                        if change == "consumed_file":
                            self.acl(path / name)
                        if change != "after_original_unlink":
                            self.assertIn(
                                "system.posix_acl_access", os.listxattr(path / name)
                            )
                        self.assertEqual(
                            stat.S_IMODE((path / name).stat().st_mode), 0o600
                        )
                        seen.append(True)

                def unlink(name, *args, **kwargs):
                    result = original_unlink(name, *args, **kwargs)
                    if name == "permit.json" and change == "after_original_unlink":
                        self.acl(path / "consumed.json")
                    return result

                with self.base.actor(fx) as actor:
                    with (
                        patch.object(floor, "publish", side_effect=publish),
                        patch.object(
                            os,
                            "unlink",
                            side_effect=unlink,
                        ),
                        self.assertRaises(c.LifecycleError),
                    ):
                        actor.authorize_allocation()
                        workload.append(True)
                    self.assertEqual(seen, [True])
                    with self.assertRaises(c.LifecycleError):
                        floor.require_unused(actor.fd, fx.record, fx.selection)
                    with self.assertRaises(c.LifecycleError):
                        floor.require_consumed(actor.fd, fx.declared)
                self.no_authority(fx, workload)
                self.assertTrue((path / "consumed.json").exists())
                self.assertEqual(
                    (path / "permit.json").exists(), change != "after_original_unlink"
                )

    def test_existing_consumed_floor_acl_drift_refuses_allocation_validation_and_settlement(
        self,
    ):
        for directory in (False, True):
            with self.subTest(directory=directory):
                fx = self.base.make()
                with self.base.actor(fx) as actor:
                    actor.authorize_allocation()
                    allocation = store.read(actor.fd, "allocation.json")
                    path = (
                        self.path(fx) if directory else self.path(fx) / "consumed.json"
                    )
                    name = self.acl(path, default=directory)
                    with self.assertRaises(c.LifecycleError):
                        store.validate_allocation(allocation, fx.declared, fd=actor.fd)
                    with self.assertRaises(c.LifecycleError):
                        actor.settle("cancelled")
                self.assertTrue((self.base.slot(fx) / "allocation.json").exists())
                self.assertEqual(list((self.base.slot(fx) / "receipts").iterdir()), [])
                self.assertIn(name, os.listxattr(path))

    def test_acl_drift_invalidates_previously_consumable_noallocation_receipt(self):
        for directory in (False, True):
            with self.subTest(directory=directory):
                fx = self.base.make()
                with self.base.actor(fx) as actor:
                    self.assertEqual(
                        actor.settle("cancelled")["disposition"], "no_allocation"
                    )
                path = self.path(fx) if directory else self.path(fx) / "permit.json"
                self.acl(path, default=directory)
                with self.assertRaises(c.LifecycleError):
                    runtime.inspect(
                        fx.slots, fx.declared["nonce"], fx.expected, fx.adapter
                    )
                self.assertFalse(self.base.revoke(fx)["consumable"])

    def test_selinux_attribute_is_not_mistaken_for_posix_acl(self):
        original = os.listxattr

        def labelled(fd, *args, **kwargs):
            return original(fd, *args, **kwargs) + ["security.selinux"]

        # Simulated label-name observation ONLY; no host security label changes.
        with patch.object(os, "listxattr", side_effect=labelled):
            fx = self.base.make()
            with self.base.actor(fx) as actor:
                floor.require_unused(actor.fd, fx.record, fx.selection)
                actor.authorize_allocation()
                floor.require_consumed(actor.fd, fx.declared)
                self.assertEqual(actor.settle("cancelled")["disposition"], "cleaned")

    def test_acl_inspection_error_has_no_permission_warning_or_empty_acl_fallback(self):
        fx = self.base.make()
        workload = []
        with self.base.actor(fx) as actor:
            with patch.object(
                os, "listxattr", side_effect=OSError(errno.EIO, "private xattr fault")
            ):
                with self.assertRaises(c.LifecycleError):
                    actor.authorize_allocation()
                    workload.append(True)
        self.no_authority(fx, workload)


if __name__ == "__main__":
    unittest.main()
