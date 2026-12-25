"""Append-only, hash-chained audit log, write-before-operate (S3).

Ported from the same author's nextcloud-access-broker broker/audit.py
(GPL-3.0-or-later) per the S3 design note, with the PIM field adaptations:

- ``account`` replaces ``instance``;
- ``resource`` carries the backend-shaped resource (mail folder, calendar,
  address book, task list);
- an optional ``backend`` field names the protocol family
  (imap | smtp | caldav | carddav | msgraph);
- Tier-2 lifecycle event types are recorded in ``decision``:
  submitted, approved, rejected, revoked, expired_notice, executed,
  refused (LIFECYCLE_EVENTS). Each Tier-2 execution writes its intent
  entry BEFORE the backend call via the ``then`` callback.

Goal contract requirements (unchanged from the reference):

- Write-before-operate. record() writes and flushes the entry, and only
  then runs the caller's operation via the ``then`` callback. If the log
  write fails for ANY reason (disk, permissions, injected fault), the
  callback never runs and LogWriteError propagates. The wall does not
  operate unobserved.
- Append-only, fsync per record.
- Tamper evidence: every record carries prev_sha256, the hash of the
  canonical JSON of the previous record (64 zeros for the first).
  verify_chain() walks the chain and reports the first break, detecting
  truncation, reordering, and edits.
- No secrets: any field containing a configured secret-shaped string is
  rejected with ValueError before it is ever written. The configured
  secrets list is injected by the caller (config, later stage); the log
  itself never sees credentials otherwise.
- The clock is injected (same clock provider as grants/policy: a
  Callable[[], datetime]; the timestamp is written ISO-8601).

Record format (one JSON object per line, canonical key order):
  {"timestamp": ..., "account": ..., "backend": ..., "resource": ...,
   "operation": ..., "grant_id": ..., "decision": ..., "reason": ...,
   "principal": ..., "custody": ..., "screen": ..., "prev_sha256": ..., "sha256": ...}

The chain hash is computed over the record WITHOUT prev_sha256, so a
record's own hash does not depend on the chain position of its writer,
and verify_chain() recomputes identically. Optional fields (backend,
principal, custody, screen) are hashed only when present, so legacy
lines still verify.

Truncation detection: a hash chain alone cannot detect the loss of its
own tail (a shorter chain is internally consistent). So every write also
updates a sidecar checkpoint file (<path>.head) holding the chain head
hash and the line count. verify_chain() compares the log against the
checkpoint; a missing tail is reported as a chain break.

No protocol coupling, no I/O beyond the log file and its checkpoint, no
network, no wall-clock reads.
"""

# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from access_broker_core.custody import CustodyClass

GENESIS = "0" * 64

_CHAINED_FIELDS = (
    "timestamp",
    "account",
    "backend",
    "resource",
    "operation",
    "grant_id",
    "decision",
    "reason",
    "principal",
    "custody",
    "screen",
    # App-protocol fields (approval-client design note, B1/R6): all
    # OPTIONAL-WHEN-PRESENT, exactly as custody/screen were added, so
    # every legacy line still verifies.
    "device_id",
    "credential_class",
    "channel",
    "request_digest",
    # Auto-class fields (auto-classes design note 2026-12-25, decision
    # 7): OPTIONAL-WHEN-PRESENT on the same legacy-compatible seam, so
    # every line written before 0.5.0 still verifies.
    "auto_class",
    "auto_model",
    "auto_score",
    "auto_policy_sha256",
)

#: Tier-2 lifecycle event types (goal contract D5): the values written in
#: the ``decision`` field for grant lifecycle entries. Each Tier-2
#: execution writes its intent entry (``executed`` pending the backend
#: call) BEFORE the backend call, via the ``then`` callback.
LIFECYCLE_EVENTS = frozenset(
    {"submitted", "approved", "rejected", "revoked", "expired_notice", "executed", "refused"}
)


#: The recognized custody vocabulary (S6-1): the string values a
#: record's ``custody`` field may carry. Anything else is refused
#: before write.
_CUSTODY_VALUES = frozenset(c.value for c in CustodyClass)

#: The recognized screen vocabulary (content-screening design note
#: 2026-10-01, Stage 2): the fixed string values a record's optional
#: ``screen`` field may carry — the deterministic engine's verdicts,
#: plus the model-arm postures reserved for the later annotator
#: (``unscreened``, ``model_unavailable``). Anything else is refused
#: before write; the chain must never carry a screen statement outside
#: the vocabulary (same fail-closed discipline as custody).
SCREEN_VALUES = frozenset(
    {
        "clear",
        "flagged",
        "refused",
        "unscreened",
        "model_unavailable",
        "screen_error",
    }
)

#: The recognized channel vocabulary (approval-client design note, R6/R11):
#: WHERE a human decision came from. ``android-app`` is a decision relayed
#: by the hub from the paired app device; ``text-fallback`` is a decision
#: typed (or reacted) in the approval room. Anything else is refused before
#: write — the chain must never carry a provenance statement outside the
#: vocabulary (same fail-closed discipline as custody/screen).
CHANNEL_VALUES = frozenset({"android-app", "text-fallback"})

#: The approval-plane credential class (D-C/R2): the per-device public-key
#: credential. Fixed vocabulary of one today; a second member (e.g. an mTLS
#: device cert class) would be an owner decision.
CREDENTIAL_CLASS_VALUES = frozenset({"approval-device"})

#: Shape of the optional ``device_id`` provenance field (R1): a bounded
#: single-line identifier, never free text.
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

#: The optional ``request_digest`` (B3/B5, R5) is the canonical sha256 of
#: the exact authorization being granted — always 64 lowercase hex.
_REQUEST_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

#: Auto-class field shapes (auto-classes design note 2026-12-25,
#: decision 7). ``auto_class`` names the owner-approved class that
#: cleared the execution; ``auto_policy_sha256`` is the digest of the
#: class table it was cleared under; ``auto_model`` and ``auto_score``
#: are present exactly when a decision model scored the request.
_AUTO_CLASS_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_AUTO_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
#: The reason prefix an auto-cleared execution carries (``auto.py``).
AUTO_GRANTED_PREFIX = "auto_granted:"


def _check_screen_value(screen) -> None:
    """Fail-closed vocabulary gate on the optional screen field (the
    same seam discipline as custody): runs BEFORE the entry is built,
    so a refused value leaves no partial record behind."""
    if screen is None or screen in SCREEN_VALUES:
        return
    raise ValueError(f"refusing to record screen value {screen!r}: not a recognized screen verdict")


def _check_custody_value(custody) -> None:
    """Fail-closed vocabulary gate on the optional custody field: the
    chain must never carry a custody statement outside the recognized
    vocabulary. Runs BEFORE the entry is built, so a refused value
    leaves no partial record behind. The enum member itself is
    normalized by the caller."""
    if custody is None or isinstance(custody, CustodyClass):
        return
    if not isinstance(custody, str) or custody not in _CUSTODY_VALUES:
        raise ValueError(
            f"refusing to record custody value {custody!r}: not a "
            "recognized custody class (scoped | account_wide | unscopable)"
        )


def _check_app_protocol_fields(
    device_id=None, credential_class=None, channel=None, request_digest=None
) -> None:
    """Fail-closed gates on the optional app-protocol provenance fields
    (approval-client design note B1/R6): device_id is one bounded line,
    credential_class and channel are fixed vocabularies, request_digest
    is 64 lowercase hex. Runs BEFORE the entry is built; a refused value
    leaves no partial record behind. All four are optional — a legacy
    caller passing nothing is unaffected, and legacy lines verify."""
    if device_id is not None and (
        not isinstance(device_id, str) or not _DEVICE_ID_RE.match(device_id)
    ):
        raise ValueError(
            f"refusing to record device_id {device_id!r}: not a bounded"
            " single-line device identifier"
        )
    if credential_class is not None and (
        not isinstance(credential_class, str)
        or credential_class not in CREDENTIAL_CLASS_VALUES
    ):
        raise ValueError(
            f"refusing to record credential_class {credential_class!r}:"
            " not a recognized approval credential class"
            " (approval-device)"
        )
    if channel is not None and (
        not isinstance(channel, str) or channel not in CHANNEL_VALUES
    ):
        raise ValueError(
            f"refusing to record channel {channel!r}: not a recognized"
            " decision channel (android-app | text-fallback)"
        )
    if request_digest is not None and (
        not isinstance(request_digest, str)
        or not _REQUEST_DIGEST_RE.match(request_digest)
    ):
        raise ValueError(
            f"refusing to record request_digest {request_digest!r}: not"
            " a canonical sha256 request digest (64 lowercase hex)"
        )


def _check_auto_fields(
    auto_class=None, auto_model=None, auto_score=None, auto_policy_sha256=None
) -> None:
    """Fail-closed gates on the optional auto-class fields (design note
    2026-12-25, decision 7). Runs BEFORE the entry is built.

    The four fields are written as ONE group and only on an auto-cleared
    execution, so a line can never read as both a human-approved grant
    and a machine clear:

    - the group is either absent entirely or led by ``auto_class``;
    - it rides ONLY an ``executed`` entry whose reason is
      ``auto_granted:<auto_class>`` — the identity lives in the reason,
      the class field must agree with it, and a lifecycle entry (a
      submission, a human decision, a refusal) can never carry it;
    - ``auto_policy_sha256`` is 64 lowercase hex and required with the
      class;
    - ``auto_model`` is a bounded single-line model name and
      ``auto_score`` a real number in [0, 1]; a score without a model
      is refused (a number nobody can attribute is not a score). A
      cleared request with no endpoint configured carries neither.
    """
    absent = (
        auto_class is None
        and auto_model is None
        and auto_score is None
        and auto_policy_sha256 is None
    )
    if absent:
        return
    if (
        auto_class is None
        or not isinstance(auto_class, str)
        or not _AUTO_CLASS_RE.match(auto_class)
    ):
        raise ValueError(
            f"refusing to record auto fields without a valid auto_class {auto_class!r}"
            " (lowercase [a-z0-9_], max 64)"
        )
    if (
        auto_policy_sha256 is None
        or not isinstance(auto_policy_sha256, str)
        or not _REQUEST_DIGEST_RE.match(auto_policy_sha256)
    ):
        raise ValueError(
            "refusing to record auto fields without a valid auto_policy_sha256 (64 lowercase hex)"
        )
    if auto_model is not None and (
        not isinstance(auto_model, str) or not _AUTO_MODEL_RE.match(auto_model)
    ):
        raise ValueError(
            f"refusing to record auto_model {auto_model!r}: not a bounded single-line model name"
        )
    if auto_score is not None and (
        isinstance(auto_score, bool)
        or not isinstance(auto_score, (int, float))
        or not 0 <= auto_score <= 1
    ):
        raise ValueError(f"refusing to record auto_score {auto_score!r}: not a number in [0, 1]")
    if auto_score is not None and auto_model is None:
        raise ValueError(
            "refusing to record auto_score without auto_model: a score must name its model"
        )
    if auto_model is not None and auto_score is None:
        raise ValueError(
            "refusing to record auto_model without auto_score: a model name must carry its score"
        )


def _check_auto_reason(decision, reason, auto_class) -> None:
    """Second half of the auto-field gate (see ``_check_auto_fields``):
    the group rides only an executed entry whose reason names the same
    class. Called by ``record`` with the ALREADY validated class, so
    the class and the reason cannot disagree. An ``auto_granted:``
    reason with no auto fields at all is refused (it must not read as a
    machine clear without the group)."""
    if auto_class is None:
        if isinstance(reason, str) and reason.startswith(AUTO_GRANTED_PREFIX):
            raise ValueError(
                f"refusing to record {AUTO_GRANTED_PREFIX} reason {reason!r} without auto fields"
            )
        return
    if decision != "executed" or not isinstance(reason, str):
        raise ValueError(
            f"refusing to record auto_class {auto_class!r} on a {decision!r} entry:"
            " an auto clear is written only as an executed entry"
        )
    if reason != f"{AUTO_GRANTED_PREFIX}{auto_class}":
        raise ValueError(
            f"refusing to record auto_class {auto_class!r} with reason {reason!r}:"
            f" the reason of an auto-cleared execution is {AUTO_GRANTED_PREFIX}<class>"
        )


class LogWriteError(Exception):
    """The audit write failed; the operation was refused.

    Carries the security contract of the audit gate: whatever operation
    was to be recorded has NOT run, and the caller must fail the request
    closed. Raised both for I/O failures and for an unreadable
    pre-existing tail at open time.
    """


@dataclass(frozen=True)
class ChainResult:
    """Outcome of verify_chain(): ok=False means the log cannot be trusted
    as a faithful, complete record (edit, reorder, truncation, or
    checkpoint mismatch); error names the first problem, lines is the
    verified record count (0 on most failures)."""

    ok: bool
    error: str | None = None
    lines: int = 0


def _canonical(record: dict) -> str:
    """Serialize with sorted keys so the same record always hashes
    identically, regardless of dict construction order."""
    return json.dumps(record, sort_keys=True)


def _chain_payload(record: dict) -> str:
    """The subset of fields that get hashed: everything except prev_sha256."""
    return _canonical({k: record[k] for k in _CHAINED_FIELDS if k in record})


class AuditLog:
    """Append-only audit log writer (module docstring carries the full
    security contract: write-before-operate, fsync per record, chain
    hashing, checkpoint sidecar, secret scrubbing). One instance per
    process, constructed at boot with the shared injected clock."""

    def __init__(
        self,
        path: Path | str,
        clock: Callable[[], datetime],
        secrets: list[str] | None = None,
    ):
        """Open the audit log and recover the chain head from disk.

        path: append-only JSONL log file; the sidecar checkpoint is
        <path>.head. clock: injected clock (same provider as
        grants/policy) returning the datetime written ISO-8601 into
        records. secrets: configured secret-shaped strings; any field
        containing one is refused before write (credential-scrubbing
        guarantee - the log never stores secrets).
        Raises LogWriteError if the existing tail is unreadable: a
        broken chain is never silently extended.
        """
        self._path = Path(path)
        self._head_path = Path(str(self._path) + ".head")
        self._clock = clock
        self._secrets = [s for s in (secrets or []) if s]
        self._prev_sha256, self._lines = self._load_last_hash()

    def _load_last_hash(self) -> tuple[str, int]:
        """Recover the chain head on restart: read the last valid line's
        stored hash-of-record and the line count. If the file does not
        exist, genesis. Raises LogWriteError on an unreadable tail."""
        if not self._path.exists():
            return GENESIS, 0
        try:
            with open(self._path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                if size == 0:
                    return GENESIS, 0
                # count lines and take the last in one pass
                f.seek(0)
                raw = f.read().decode("utf-8", errors="replace")
            lines = [ln for ln in raw.splitlines() if ln.strip()]
            if not lines:
                return GENESIS, 0
            last = json.loads(lines[-1])
            return last["sha256"], len(lines)
        except (ValueError, KeyError, OSError):
            # Corrupt tail: refuse to extend a broken chain. The operator
            # must verify_chain() and resolve before the broker continues.
            raise LogWriteError(
                f"audit log tail unreadable at {self._path}: verify and resolve before continuing"
            ) from None

    @property
    def head_hash(self) -> str:
        """The chain head hash (the ``sha256`` of the last written record,
        or GENESIS when nothing has been written).

        Public read-only accessor: a decision receipt carries this so a
        client can verify the decision LANDED in the hash chain rather
        than merely trusting the store transition (design note, sixth
        pass). It is the hash already fsynced with the record; reading
        it never writes.
        """
        return self._prev_sha256

    def _check_secrets(self, *values):
        """Refuse to write any string field containing a configured secret
        (the audit log must never become a credential store). Runs
        BEFORE the entry is built, so a rejected value leaves no partial
        record behind.
        """
        for value in values:
            if not isinstance(value, str):
                continue
            for secret in self._secrets:
                if secret in value:
                    raise ValueError(
                        "refusing to log a value containing a configured secret"
                    )

    def record(
        self,
        account: str,
        resource: str,
        operation: str,
        grant_id: int | None,
        decision: str,
        reason: str,
        then: Callable[[], object] | None = None,
        _fail_inject: bool = False,
        backend: str | None = None,
        principal: str | None = None,
        custody: str | CustodyClass | None = None,
        screen: str | None = None,
        device_id: str | None = None,
        credential_class: str | None = None,
        channel: str | None = None,
        request_digest: str | None = None,
        auto_class: str | None = None,
        auto_model: str | None = None,
        auto_score: float | None = None,
        auto_policy_sha256: str | None = None,
    ) -> object:
        """Write the audit entry, flush, then run ``then``. Returns whatever
        ``then`` returns, or None when ``then`` is not given.

        backend names the protocol family (imap | smtp | caldav |
        carddav | msgraph) when the entry concerns a specific backend
        resource; None for broker-level lifecycle entries. It is part of
        the chain hash but optional.

        principal records which surface authorized the operation
        ('agent' | 'transfer'); None means a caller that does not name a
        principal. It is part of the chain hash but optional, so legacy
        lines still verify.

        custody carries the custody class of the backend principal
        (S6-1): the string value of a CustodyClass member ('scoped' |
        'account_wide' | 'unscopable') or the member itself, normalized
        at the seam. None means a caller that does not declare it (and
        a legacy line that predates the field). It is part of the chain
        hash but optional. Any OTHER string value is refused before
        write (fail-closed: the chain must never carry a custody
        statement outside the recognized vocabulary).

        For Tier-2 lifecycle entries, decision carries the event type
        (LIFECYCLE_EVENTS); each execution writes its intent entry
        BEFORE the backend call via ``then``.

        screen carries the content-screening verdict for the call
        (content-screening design note 2026-10-01): one of the fixed
        SCREEN_VALUES vocabulary ('clear' | 'flagged' | 'refused' |
        'unscreened' | 'model_unavailable' | 'screen_error'). It is
        part of the chain hash but optional, so legacy lines still
        verify. None means a caller that does not declare a screen
        (screen off, or a broker that has not adopted the layer); a
        clear verdict is recorded explicitly as 'clear' when the screen
        ran and passed. Any OTHER string value is refused before write
        (fail-closed: the chain must never carry a screen statement
        outside the recognized vocabulary).

        device_id / credential_class / channel / request_digest carry the
        app-protocol decision provenance (approval-client design note,
        B1/R6): WHICH device decided (bounded id), WHICH credential class
        authorized it ('approval-device' — the per-device public-key
        class, D-C), WHICH channel it arrived on ('android-app' |
        'text-fallback', R11), and the canonical request digest binding
        the decision to the exact authorization (R5). All four are part
        of the chain hash but optional, so legacy lines still verify;
        a value outside its shape or vocabulary is refused before write.

        auto_class / auto_policy_sha256 / auto_model / auto_score carry
        the auto-class clear (auto-classes design note 2026-12-25,
        decision 7): WHICH owner-approved class cleared the execution
        and the digest of the class table it was cleared under, plus —
        exactly when a decision model scored the request — the model
        name and its score. The group rides ONLY an ``executed`` entry
        whose reason is ``auto_granted:<auto_class>``, so a line can
        never read as both a human-approved grant and a machine clear.
        All four are part of the chain hash but optional, so legacy
        lines still verify; a value outside its shape is refused before
        write.

        Raises LogWriteError when the write fails (callback NOT run).
        Raises ValueError when a field would contain a configured secret
        (also NOT run - and not written).
        """
        self._check_secrets(
            account,
            resource,
            operation,
            decision,
            reason,
            auto_class,
            auto_model,
            auto_policy_sha256,
        )
        _check_custody_value(custody)
        _check_screen_value(screen)
        _check_app_protocol_fields(
            device_id=device_id,
            credential_class=credential_class,
            channel=channel,
            request_digest=request_digest,
        )
        _check_auto_fields(
            auto_class=auto_class,
            auto_model=auto_model,
            auto_score=auto_score,
            auto_policy_sha256=auto_policy_sha256,
        )
        _check_auto_reason(decision, reason, auto_class)

        entry = {
            "timestamp": self._clock().isoformat(),
            "account": account,
            "resource": resource,
            "operation": operation,
            "grant_id": grant_id,
            "decision": decision,
            "reason": reason,
        }
        if backend is not None:
            entry["backend"] = backend
        if principal is not None:
            entry["principal"] = principal
        if custody is not None:
            entry["custody"] = (
                custody.value if isinstance(custody, CustodyClass) else custody
            )
        if screen is not None:
            entry["screen"] = screen
        # App-protocol provenance (B1/R6): optional-when-present, hashed
        # only when present — the same legacy-compatibility seam as
        # custody/screen.
        if device_id is not None:
            entry["device_id"] = device_id
        if credential_class is not None:
            entry["credential_class"] = credential_class
        if channel is not None:
            entry["channel"] = channel
        if request_digest is not None:
            entry["request_digest"] = request_digest
        # Auto-class clear (decision 7): optional-when-present, hashed
        # only when present — the same legacy-compatible seam.
        if auto_class is not None:
            entry["auto_class"] = auto_class
        if auto_model is not None:
            entry["auto_model"] = auto_model
        if auto_score is not None:
            entry["auto_score"] = float(auto_score)
        if auto_policy_sha256 is not None:
            entry["auto_policy_sha256"] = auto_policy_sha256
        line_record = dict(entry)
        line_record["prev_sha256"] = self._prev_sha256
        line_record["sha256"] = hashlib.sha256(_chain_payload(entry).encode()).hexdigest()
        line = _canonical(line_record) + "\n"

        if _fail_inject:
            raise LogWriteError("injected write failure")

        try:
            with open(self._path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            raise LogWriteError(f"audit write failed: {exc}") from exc

        self._prev_sha256 = line_record["sha256"]
        self._lines += 1

        # Checkpoint: chain head + line count, for truncation detection.
        try:
            head = {"sha256": self._prev_sha256, "lines": self._lines}
            with open(self._head_path, "w", encoding="utf-8") as f:
                f.write(_canonical(head) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            # The record IS written, but the checkpoint is not: the next
            # verify_chain() will flag a mismatch, which is the safe
            # direction. Surface it so the operator notices immediately.
            raise LogWriteError(f"audit checkpoint write failed: {exc}") from exc

        if then is not None:
            return then()
        return None


def verify_chain(path: Path | str) -> ChainResult:  # noqa: PLR0911 - fail-fast walk
    """Walk the whole chain and check it against the checkpoint sidecar
    (<path>.head). Returns ChainResult with ok=False and an error
    message naming the first broken line (1-indexed). A missing or
    mismatched checkpoint is a chain break: the log has lost its tail
    or the checkpoint was tampered with. A missing sidecar is itself a
    chain break (the checkpoint mechanism is the truncation detector:
    without it a truncated log would verify silently). An empty log
    with no sidecar verifies (nothing has been written yet)."""  # noqa: PLR0911 - fail-fast walk
    p = Path(path)
    if not p.exists():
        return ChainResult(False, f"no such file: {p}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        return ChainResult(False, f"unreadable: {exc}")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    prev = GENESIS
    for i, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError:
            return ChainResult(False, f"line {i}: not valid JSON", i)
        if record.get("prev_sha256") != prev:
            return ChainResult(False, f"line {i}: chain break (prev mismatch)", i)
        recomputed = hashlib.sha256(_chain_payload(record).encode()).hexdigest()
        if recomputed != record.get("sha256"):
            return ChainResult(False, f"line {i}: record hash mismatch (edited?)", i)
        prev = record["sha256"]
    # Checkpoint comparison (see module docstring): the sidecar turns
    # silent truncation into a detectable break. Only compared AFTER the
    # full walk succeeds, so chain corruption is reported with a line
    # number first. A MISSING sidecar on a non-empty log is itself a
    # chain break: without the sidecar, a truncated log verifies
    # silently — the exact case this check exists to catch. (An empty
    # log with no sidecar is a fresh file, not a truncation.)
    head_path = Path(str(p) + ".head")
    if not head_path.exists():
        if lines:
            return ChainResult(False, "checkpoint missing: log truncated or sidecar removed")
        return ChainResult(True, None, 0)
    try:
        head = json.loads(head_path.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return ChainResult(False, "checkpoint unreadable")
    if head.get("sha256") != prev:
        return ChainResult(
            False, "checkpoint mismatch: log truncated or checkpoint tampered"
        )
    if head.get("lines") != len(lines):
        return ChainResult(
            False,
            f"checkpoint line count {head.get('lines')} != actual {len(lines)} (truncated?)",
        )
    return ChainResult(True, None, len(lines))
