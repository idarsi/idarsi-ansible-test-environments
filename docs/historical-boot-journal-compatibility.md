# Historical boot journal metadata compatibility

## Scope and baseline

This packet was developed from the explicitly authorized stable helper
`75fa014cf52931ee233cdddfc89e56eb5553daf0`, whose parent is default-branch
`56ba796e33a647ad8676365ed5196257a628ffd6`. It is now consolidated locally on
`update/cache-owned-power-claims` at integration baseline
`1c2bc13f2c0b8c2ca83ca992e5e0a02f99c29e4d`, preserving the integrated RHSM and
cooperative-stop changes. Both affected tracked files were identical between
the packet's base and that integration baseline; the tracked delta applied
without conflicts. The original journal worktree remains unchanged.
The new delta is limited to the metadata reader, its synthetic tests, and this
document. No default or remote refs are updated. There is no commit,
publication, activation, recovery execution, reservation change, administrative
release, or eligibility override authorized here.

The old historical query combined `--field=_MACHINE_ID` with a positional
`_BOOT_ID=...` match, a combination unsupported by the journalctl in question.
The replacement uses only the already trusted executable and selected files:

```text
/usr/bin/journalctl --file SELECTED_FILE [--file SELECTED_FILE ...] --quiet --no-pager --output=json --output-fields=_BOOT_ID,_MACHINE_ID _BOOT_ID=CANONICAL_32_HEX
```

The environment remains exactly `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C`.
There is no shell, inherited environment, field enumeration, tail, fallback,
or caller-supplied option. `journal_command()` and its 8192-byte capture
limit remain unchanged.

## Complete, bounded proof

Each boot requires stdout and stderr EOF, exit zero, and at least one complete
valid newline-terminated UTF-8 JSON record. Every record must contain
`_BOOT_ID`, `_MACHINE_ID`, `__CURSOR`, `__REALTIME_TIMESTAMP`, and
`__MONOTONIC_TIMESTAMP`. The closed schema accepts exactly these five keys,
or exactly these five plus **both** `__SEQNUM` and `__SEQNUM_ID`. A lone sequence
key or any other key is rejected; there is no catchall or schema fallback.

The locally installed `journalctl(1)` documentation
for `--output-fields` says the cursor, both timestamps, and boot ID are always
printed. The earlier inference that these plus machine ID were exhaustive was
incorrect: the tester's authorized single-record diagnostic identified the
additional sequence pair. That diagnostic is not complete-history proof.

The [journal fields documentation](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
documents the sequence pair added in version 254.
In [systemd v259 `src/shared/logs-show.c`](https://github.com/systemd/systemd/blob/v259/src/shared/logs-show.c),
`output_json` formats the sequence with `PRIu64` and its ID with
`SD_ID128_TO_STRING`.
[`sd_id128_to_string`](https://www.freedesktop.org/software/systemd/man/latest/sd_id128_to_string.html)
produces 32 lowercase hexadecimal characters. Accordingly, sequence values must
be JSON strings: `__SEQNUM` is canonical ASCII `0` or `[1-9][0-9]{0,19}` and at
most uint64 maximum; `__SEQNUM_ID` is exactly `[0-9a-f]{32}`. These are transport
addresses, not boot or machine authority. No identity comparison, ordering, or
shared sequence-ID requirement is imposed across records or files.
This source-backed schema correction does not itself qualify actual histories.

Duplicate, missing, or unknown keys (including MESSAGE), non-string values,
nonfinite/malformed JSON, blank or incomplete records, and conflicting IDs
fail closed. IDs must be lower-case ASCII 32-hex and match the requested boot
and measured machine. Cursors are nonempty printable ASCII opaque strings,
bounded by the record budget. Timestamps are 1–20 ASCII decimal digits with
value at most uint64 maximum. No raw metadata or stderr is logged or retained.

Per-boot streaming-work budgets:

| Work | Maximum |
|---|---:|
| Execution, reads, and exit | 15 monotonic seconds |
| Stdout | 134217728 bytes |
| Records | 262144 |
| Encoded record including LF | 8192 bytes |
| Stderr | 8192 bytes |
| Each pipe read | 4096 bytes |

These are finite proof budgets, not evidence that real histories fit.
Overflow is unproven, never truncated success. Binary nonblocking pipes and
selectors drain both streams; memory is bounded independently of history.
Record count and encoded size are checked before decoding. A conflicting last
record fails just like the first. Child exit does not replace complete drain;
early pipe closure does not exempt a live child from the deadline.

Failure or cancellation kills only the owned metadata-query child if live,
closes its pipes, and reaps it with a separate bounded one-second allowance.
Cancellation propagates; cleanup/reaping failure cannot establish proof.
If cleanup fails during cancellation, the original cancellation is re-raised
with only a generic refusal as its explicit cause. Without active cancellation,
cleanup failure raises the generic refusal rather than allowing proof.
No unbounded Popen-context exit wait is used by the new reader.

Same-boot rejection still precedes journal reads. Root-controlled machine ID,
executable/directory/file trust checks, the 256 selected-file maximum, verification
of all selected journals with its existing timeout, final prerequisite and file
stamp checks, successful return schema, and authorization semantics are unchanged.
The reader is a private helper boundary, not a new public policy interface;
no broader refactoring or dependency changes are needed.

## Qualification boundary

Tests use only synthetic metadata and owned private Python child processes.
They do not read real journals or invoke recovery or backend operations.
Cheap targeted developer checks are not a full-project PASS or a release claim.
Actual-journal read-only qualification belongs to the tester after review and
security approval, with the full proof strength unchanged. Historical proof
does not make independently ineligible current-boot generations eligible.

### Scoped native qualification — 2026-12-08

Following code, security, and Linux review passes, the tester reported a native
read-only PASS of the staged `boot_fence` implementation with systemd 259.10
and Python 3.12.16. The assessed staged binary-diff SHA-256 was
`2f59bb009230bfbd931b3cc2f892f38c36d2347cc484e917b11a178f2fa47482`,
before this documentation-only evidence update.

The proof covered two historical-boot queries across five trusted selected
journals:

| Query | Records | Stdout bytes | Query elapsed |
|---|---:|---:|---:|
| First historical boot | 121916 | 47515867 | 1.097 seconds |
| Second historical boot | 66995 | 25958584 | 0.604 seconds |

Both queries reached stdout and stderr EOF, exited zero, and emitted zero
stderr bytes. Each completed within the unchanged per-boot limits of 15 seconds,
134217728 stdout bytes, 262144 records, 8192 encoded bytes per record including
LF, and 8192 stderr bytes, using reads of at most 4096 bytes. The full check took
6.941 seconds. Prerequisite, directory, selected-file, and current-boot final
checks remained stable.

This qualifies only these two queries against those selected files, not all
possible journal histories, other platforms, or future executions. It grants no
recovery authorization and changes no eligibility policy. The previously passing
17 synthetic tests remain separate evidence; neither result is a full-suite
claim. No production or test source changed for this evidence update.
