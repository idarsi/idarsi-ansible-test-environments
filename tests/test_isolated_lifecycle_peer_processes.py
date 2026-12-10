"""Tester-owned Linux process fixtures. AUTHORED ONLY during developer checks.

These are synthetic same-root allocator/descriptor tests, not native execution,
VM, TUI or cross-root qualification. No production native guard is disabled.
"""

import multiprocessing
import os
from pathlib import Path
import resource
import tempfile
import time
import unittest
import uuid

from fixture_allocator import retained_lease_directories, synthetic_payload
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_reservations as reservations
from isolated_runs.state import Store, lifecycle_leases


WAIT = 30  # fixture safety bounds only; never a V1 allocator-lock timeout policy


def _retain_process_arguments(cleanup, arguments):
    """Keep every child argument alive through its registered join/cleanup.

    Process.start() deletes the parent's Process._args before a spawned child
    necessarily unpickles them. The cleanup's default argument is deliberately
    a strong reference, including when start or a later assertion fails.
    """

    def retained_cleanup(*cleanup_args, _keepalive=arguments):
        return cleanup(*cleanup_args)

    return retained_cleanup


class ProcessArgumentOwnershipTests(unittest.TestCase):
    """Pure reference-lifetime regression: no processes or real semaphores."""

    def test_registered_cleanup_retains_all_arguments_through_failure(self):
        import gc
        from types import SimpleNamespace
        import weakref

        class Primitive:
            pass

        for failing in (False, True):
            with self.subTest(failing=failing):
                owner = unittest.TestCase()
                arguments = tuple(Primitive() for _ in range(5))
                references = [weakref.ref(item) for item in arguments]
                process = SimpleNamespace(_args=arguments)
                joined = []

                def cleanup():
                    self.assertTrue(all(item() is not None for item in references))
                    joined.append(True)  # synthetic joined boundary, no OS process
                    if failing:
                        raise RuntimeError("synthetic cleanup failure")

                owner.addCleanup(_retain_process_arguments(cleanup, arguments))
                # Model stdlib start() dropping _args and caller loop rebinding.
                del process._args
                del arguments
                gc.collect()
                self.assertTrue(all(item() is not None for item in references))
                try:
                    if failing:
                        with self.assertRaisesRegex(RuntimeError, "synthetic cleanup"):
                            owner._cleanups[-1][0]()
                    else:
                        owner._cleanups[-1][0]()
                    self.assertEqual(joined, [True])
                finally:
                    owner._cleanups.clear()
                gc.collect()
                self.assertTrue(all(item() is None for item in references))


def _original_owner_reopen(root, slot_root, nonce, expected, messages, inherited=None):
    """AUTHORED/UNRUN: neither fork inheritance nor fresh process mints permits."""
    from unittest.mock import patch
    import test_isolated_allocator_compat as component
    from isolated_runs import lifecycle_claim_authority as authority
    from isolated_runs import lifecycle_kvm as kvm
    from isolated_runs.lifecycle_store import Slots
    from isolated_runs.lifecycle_transport import RuntimeApproval
    from isolated_runs.state import RunError

    if inherited is not None:
        try:
            with inherited._claim_gate.positive():
                raise AssertionError("inherited gate accepted")
        except RunError:
            pass
        if authority._registry:
            raise AssertionError("fork registry was not cleared")
    selected = reservations.ReservationAuthority.open_existing(Path(root))
    with patch.object(RuntimeApproval, "verify", return_value=None):
        adapter = kvm.KvmLifecycleAdapter(
            slots=Slots(Path(slot_root)),
            nonce=nonce,
            expected=expected,
            approval=RuntimeApproval(root, b"{}", b"{}", b"{}", ()),
            allocator=Store.open_existing(Path(root)),
            reservation_authority=selected,
            workers=component.SyntheticWorkers(),
        )
        if adapter._claim_gate is not None:
            raise AssertionError("serialized owner was adopted")
        try:
            adapter.provision(None)
        except RunError:
            pass
        else:
            raise AssertionError("native entry accepted")
        try:
            with authority.adapter_positive(adapter):
                raise AssertionError("reconstructed positive authority")
        except RunError:
            pass
    messages.put(("original-owner", "retained"))


def _hold_forked_child(ready, release):
    from isolated_runs import lifecycle_claim_authority as authority

    if authority._allocator_fds:
        raise AssertionError("child retained a component allocator lifetime")
    ready.set()
    if not release.wait(WAIT):
        raise RuntimeError("fixture_release_missing")


def _allocator_contender(root, messages):
    selected = reservations.ReservationAuthority.open_existing(Path(root))
    try:
        with selected.allocator_lock() as fd:
            info = os.fstat(fd)
            messages.put(("acquired", info.st_dev, info.st_ino))
    except c.LifecycleError as exc:
        if exc.lifecycle_reason != "actor_busy":
            raise
        messages.put(("busy",))


class OriginalOwnerProcesses(unittest.TestCase):
    """Tester must run after focused review/security PASS; never developer-run."""

    def test_fork_and_fresh_process_cannot_recover_uncommitted_original_permit(self):
        import test_isolated_allocator_compat as component

        fixture = component.ComponentTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        actor = fixture.actor()
        actor.authorize_allocation()
        fixture.adapter.reserve(actor)
        for method in ("fork", "spawn"):
            ctx = multiprocessing.get_context(method)
            messages = ctx.Queue()
            self.addCleanup(messages.close)
            arguments = (
                str(fixture.root),
                str(fixture.slots.root),
                fixture.declared["nonce"],
                fixture.expected,
                messages,
                fixture.adapter if method == "fork" else None,
            )
            peer = ctx.Process(target=_original_owner_reopen, args=arguments)

            def cleanup(peer=peer):
                if peer.pid is not None:
                    if peer.is_alive():
                        peer.terminate()
                    peer.join(WAIT)
                    if peer.is_alive():
                        peer.kill()
                        peer.join(WAIT)

            self.addCleanup(_retain_process_arguments(cleanup, arguments))
            # Registered BEFORE start, including failure; retains previous peer args.
            peer.start()
            peer.join(WAIT)
            self.assertFalse(peer.is_alive())
            self.assertEqual(peer.exitcode, 0)
            self.assertEqual(messages.get(timeout=WAIT), ("original-owner", "retained"))
        self.assertTrue(fixture.workspace.exists())
        self.assertEqual(len(lifecycle_leases(fixture.root)), 1)
        # Unauthorized foreign refusal is not trusted denial IPC.
        self.assertEqual(fixture.adapter._claim_gate.state, "claimed")
        self.assertEqual(actor.settle("passed")["disposition"], "cleaned")


def _v1_peer(root, ready, start, done, messages, observe_wait=False, discovered=None):
    try:
        if observe_wait:
            original = reservations.fcntl.flock

            def flock(fd, operation):
                if operation == reservations.fcntl.LOCK_EX:
                    ready.set()  # parent must also observe the actual /proc/locks waiter
                return original(fd, operation)

            reservations.fcntl.flock = flock  # child-local deterministic observation
        else:
            ready.set()
        if not start.wait(WAIT):
            raise RuntimeError("fixture_start_missing")
        count = []

        def discovery():
            count.append(True)
            if discovered is not None:
                discovered.set()
            return []

        data = Store.open_existing(Path(root)).allocate(
            "kvm", {}, discovery, Path(root), "synthetic-peer"
        )
        messages.put(("v1", data["subnet"], len(count)))
    except BaseException as exc:
        messages.put(("error", type(exc).__name__))
        raise
    finally:
        done.set()


def _pending_writer(root, pending, release, messages):
    """Pause an actual claim append after durable pending/write HEAD publication."""
    root = Path(root)
    original = reservations._publish_root

    def publish(fd, name, value, *, replace=False):
        if name != reservations.HEAD or not replace:
            return original(fd, name, value, replace=replace)
        marker, temporary = ".pending-" + name, ".write-" + name
        reservations._exclusive(
            fd, marker, c.canonical({"target": name, "digest": c.digest(value)})
        )
        reservations._exclusive(fd, temporary, c.canonical(value))
        pending.set()
        if not release.wait(WAIT):
            raise RuntimeError("fixture_release_missing")
        os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
        os.unlink(marker, dir_fd=fd)
        os.fsync(fd)

    reservations._publish_root = publish
    try:
        selected = reservations.ReservationAuthority.open_existing(root)
        with selected.allocator_lock() as handle, selected.snapshot() as snapshot:
            # append updates this snapshot's complete bound publication state.
            lease = snapshot.append(
                synthetic_payload(root, str(uuid.uuid4())), allocator_lock=handle
            )
        messages.put(("v2", lease["subnet"], lease["generation"]))
    except BaseException as exc:
        messages.put(("error", type(exc).__name__))
        raise


def _reduced_limit_reader(root, messages):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    limit = min(
        64,
        soft if soft != resource.RLIM_INFINITY else 64,
        hard if hard != resource.RLIM_INFINITY else 64,
    )
    if limit < 64:
        raise RuntimeError("fixture_requires_64_descriptors")
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
    leases = lifecycle_leases(Path(root))
    messages.put(("inventory", len(leases), limit))


def _fifo_reader(messages):
    """Independent real FIFO opens: no flag mocks and no helper threads."""
    import test_isolated_allocator_compat as component
    from isolated_runs import lifecycle_authorization_floor as floor
    from isolated_runs import lifecycle_preparation as preparation
    from isolated_runs import lifecycle_worker_inventory as inventory
    from isolated_runs.lifecycle_store import child_directory
    from isolated_runs.startup_requests import root_directory
    from isolated_runs.state import RunError

    fixture = component.ComponentTests()
    try:
        fixture.setUp()
        checked = []

        def refused(label, callback):
            try:
                callback()
            except RunError:
                checked.append(label)
            else:
                raise AssertionError("FIFO accepted")

        with fixture.slots.open(fixture.declared["nonce"]) as fd:
            with child_directory(fd, floor.DIRECTORY) as directory:
                permit = (
                    fixture.slots.root
                    / fixture.declared["nonce"]
                    / floor.DIRECTORY
                    / "permit.json"
                )
                backup = fixture.root / "original-permit"
                permit.rename(backup)
                os.mkfifo(permit, 0o600)
                refused("floor", lambda: floor._permit_file(directory))
                permit.unlink()
                backup.rename(permit)
            lock = fixture.slots.root / fixture.declared["nonce"] / ".slot.lock"
            lock.rename(fixture.root / "original-lock")
            os.mkfifo(lock, 0o600)
            refused("preparation", lambda: preparation._entries(fd))
            refused(
                "store",
                lambda: fixture.slots.declared(
                    fd, fixture.declared["nonce"], fixture.expected
                ),
            )
        extra = fixture.root / "inventory-permit"
        extra.mkdir(mode=0o700)
        os.mkfifo(extra / "permit.json", 0o600)
        with root_directory(extra) as directory:
            refused("inventory", lambda: inventory._permit_file(directory))
        messages.put(("fifo", checked))
    finally:
        fixture.doCleanups()


class PeerProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name)
        self.root = reservations.create_fresh_allocator_root(self.parent / "allocator")
        self.ctx = multiprocessing.get_context("spawn")
        self.messages = self.ctx.Queue()
        self.addCleanup(self.messages.join_thread)
        self.addCleanup(self.messages.close)

    @staticmethod
    def finish(process, releases):
        # Registered BEFORE start, including failure during process.start().
        for event in releases:
            event.set()
        if process.pid is None:
            return
        process.join(3)
        if process.is_alive():
            process.terminate()
            process.join(3)
        if process.is_alive():
            process.kill()
            process.join(3)
        process.close()

    def start(self, target, args, *, releases=()):
        process = self.ctx.Process(target=target, args=args)
        self.addCleanup(_retain_process_arguments(self.finish, args), process, releases)
        process.start()
        return process

    def completed(self, process, timeout=WAIT):
        process.join(timeout)
        self.assertFalse(process.is_alive(), "bounded fixture deadline exceeded")
        self.assertEqual(process.exitcode, 0)

    def test_retained_v2_claim_does_not_require_global_idle_for_v1_peers(self):
        selected = reservations.ReservationAuthority.open_existing(self.root)
        with selected.allocator_lock() as handle, selected.snapshot() as snapshot:
            initial = snapshot.append(
                synthetic_payload(self.root, str(uuid.uuid4())), allocator_lock=handle
            )
        start = self.ctx.Event()
        peers = []
        for _ in range(2):
            ready, done = self.ctx.Event(), self.ctx.Event()
            peer = self.start(
                _v1_peer,
                (str(self.root), ready, start, done, self.messages),
                releases=(start,),
            )
            peers.append((peer, ready))
        for _, ready in peers:
            self.assertTrue(ready.wait(WAIT))
        start.set()
        results = [self.messages.get(timeout=WAIT) for _ in peers]
        for peer, _ in peers:
            self.completed(peer)
        self.assertTrue(all(row[0] == "v1" and row[2] == 1 for row in results), results)
        self.assertEqual(len({initial["subnet"], *(row[1] for row in results)}), 3)
        self.assertEqual(
            [row["generation"] for row in lifecycle_leases(self.root)],
            [initial["generation"]],
        )

    def test_v1_is_a_kernel_waiter_during_pending_v2_head_then_progresses_once(self):
        pending, release = self.ctx.Event(), self.ctx.Event()
        writer = self.start(
            _pending_writer,
            (str(self.root), pending, release, self.messages),
            releases=(release,),
        )
        self.assertTrue(pending.wait(WAIT))
        ready, start, done, discovered = (self.ctx.Event() for _ in range(4))
        start.set()
        reader = self.start(
            _v1_peer,
            (str(self.root), ready, start, done, self.messages, True, discovered),
            releases=(release, start),
        )
        self.assertTrue(ready.wait(WAIT), "V1 refused before attempting flock")
        identity = (self.root / ".allocator.lock").stat()
        wanted = (os.major(identity.st_dev), os.minor(identity.st_dev), identity.st_ino)
        deadline = time.monotonic() + WAIT
        while True:
            self.assertFalse(done.is_set(), "V1 returned/refused rather than blocking")
            self.assertFalse(
                discovered.is_set(), "V1 discovered before acquiring ALLOC"
            )
            found = False
            for line in Path("/proc/locks").read_text().splitlines():
                pieces = line.split()
                if (
                    "->" not in pieces
                    or "FLOCK" not in pieces
                    or str(reader.pid) not in pieces
                ):
                    continue
                for piece in pieces:
                    fields = piece.split(":")
                    if len(fields) == 3:
                        try:
                            found |= (
                                int(fields[0], 16),
                                int(fields[1], 16),
                                int(fields[2]),
                            ) == wanted
                        except ValueError:
                            pass
            if found:
                break  # positive kernel blocking observation, not a timing-only assertion
            self.assertLess(
                time.monotonic(), deadline, "kernel waiter observation missing"
            )
            done.wait(0.01)
        self.assertTrue((self.root / (".pending-" + reservations.HEAD)).exists())
        release.set()
        results = [self.messages.get(timeout=WAIT) for _ in range(2)]
        self.completed(writer)
        self.completed(reader)
        self.assertEqual({row[0] for row in results}, {"v1", "v2"}, results)
        self.assertEqual(len({row[1] for row in results}), 2)
        self.assertEqual(next(row[2] for row in results if row[0] == "v1"), 1)

    def test_retained_lease_directories_exceed_reduced_descriptor_limit(self):
        retained_lease_directories(self.root, 80)
        child = self.start(_reduced_limit_reader, (str(self.root), self.messages))
        self.completed(
            child, timeout=120
        )  # history verification cost, not allocator contention policy
        result = self.messages.get(timeout=WAIT)
        self.assertEqual(result[:2], ("inventory", 80))
        self.assertLess(result[2], 80)

    def test_real_fifo_readers_refuse_in_bounded_independent_process(self):
        child = self.start(_fifo_reader, (self.messages,))
        self.completed(child)
        self.assertEqual(
            self.messages.get(timeout=WAIT),
            ("fifo", ["floor", "preparation", "store", "inventory"]),
        )


class ForkAllocatorFdTests(unittest.TestCase):
    """AUTHORED/UNRUN: live child must neither retain nor unlock parent's OFD."""

    setUp = PeerProcessTests.setUp
    finish = staticmethod(PeerProcessTests.finish)
    start = PeerProcessTests.start
    completed = PeerProcessTests.completed

    def test_forked_child_cannot_keep_or_unlock_parent_allocator_lock(self):
        from unittest.mock import patch

        for scope in ("existing", "factory"):
            with self.subTest(scope=scope):
                root = self.root if scope == "existing" else self.parent / "factory"
                fork = multiprocessing.get_context("fork")
                ready, release = fork.Event(), fork.Event()
                child = fork.Process(target=_hold_forked_child, args=(ready, release))
                self.addCleanup(
                    _retain_process_arguments(self.finish, (ready, release)),
                    child,
                    (release,),
                )  # BEFORE start
                observed = []

                def held():
                    observed.append((root / ".allocator.lock").stat())
                    child.start()
                    self.assertTrue(ready.wait(WAIT))
                    blocked = self.start(
                        _allocator_contender, (str(root), self.messages)
                    )
                    self.completed(blocked)
                    self.assertEqual(self.messages.get(timeout=WAIT), ("busy",))

                if scope == "existing":
                    selected = reservations.ReservationAuthority.open_existing(root)
                    with selected.allocator_lock():
                        held()
                else:
                    publish = reservations._publish_root

                    def publishing(fd, name, value, **kwargs):
                        result = publish(fd, name, value, **kwargs)
                        if name == reservations.HEAD:
                            # Source is fully readable, but factory's original
                            # exclusive FD still holds ALLOC until return.
                            held()
                        return result

                    with patch.object(
                        reservations, "_publish_root", side_effect=publishing
                    ):
                        reservations.create_fresh_allocator_root(root)
                self.assertEqual(len(observed), 1)
                original = observed[0]
                self.assertTrue(
                    child.is_alive(), "child must remain alive during contention check"
                )
                acquired = self.start(_allocator_contender, (str(root), self.messages))
                self.completed(acquired)
                self.assertEqual(
                    self.messages.get(timeout=WAIT),
                    ("acquired", original.st_dev, original.st_ino),
                )
                self.assertTrue(
                    child.is_alive(), "success must not depend on child exit"
                )
                release.set()
                self.completed(child)
