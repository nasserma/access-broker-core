# Security addendum — 0.5.0 auto classes and decision model

**Scope:** the security-relevant properties of the 0.5.0 change
(auto-classes design note `review/autoClassesDesignNote-2026-12-25.md`,
decisions 1 to 10 as ruled 2026-12-25). This release changes a shipped
default, so this section states the supersession, what still holds,
and the residual risk plainly.

## Supersession (owner ruling 2026-12-25)

The suite rule "model judgment annotates, it never releases" is no
longer the shipped default for requests INSIDE an owner-approved class.
The owner's direction: an always-prompting broker gets abandoned, and
abandonment is a larger risk than a decision model making an occasional
poor decision inside a bounded class. What replaces it, stated so the
two rules can be read side by side:

- The RULE releases, and a human approved the rule: an auto class is
  owner configuration, parsed strictly at boot.
- The model is one input inside the rule, and it fails toward the human.
- `auto: off` restores the previous behaviour, in which the model
  releases nothing.

Outside a class nothing changed: the wall (`policy.py::check()` and
its stage order), the grant shape, the approval surface, the two-token
rule, custody and the single-owner posture are untouched.

## What holds

- **Deny by default outside a class.** A request no enabled class
  contains asks (`out_of_class`). The agent holds no new tool: it cannot
  create, list or widen a class, and an agent-supplied score or risk
  estimate is never an input.
- **The floor outranks class and model.** Delete, trash and permanent
  delete; grant, approval and revocation; credentials and secrets
  (operation names and resource paths); locks, doors and alarms; email;
  sudo and shell strings always ask. A class that lists a floor
  operation or a floor resource refuses the start. The owner deny list
  (`auto.floor`) can only add to the floor.
- **Fail direction toward the human on every arm.** Malformed request,
  floor, out of class, normalization failure, an unmet or absent class
  condition, a pending card for the account, first use of a resource,
  burst, budget spent, model score at or above the threshold, model
  unreachable, model answer malformed, and a half-configured model
  endpoint all ask. A clock that steps backwards does not hand back
  budget (a future-dated clear counts as inside the window).
- **The model is bounded.** It is consulted only after the deterministic
  stage clears. It sees backend, account, resource, operation, an
  argument summary cut to 8 KiB, the justification cut to 512 bytes and
  the class name; never bulk content. The request text is sent as
  untrusted. The endpoint is named by environment variables
  (`AUTO_MODEL_URL`, `AUTO_MODEL_NAME`, `AUTO_MODEL_API_KEY`); the key
  travels only in a request header, redirects are refused, the response
  is capped at 64 KiB, and one call is bounded by a timeout (default 5
  s, at most 60 s). A non-200, an oversized or undecodable body, or an
  answer without a usable score is an ask, never a clear.
- **Scope is judged with the wall's own normalizer.** Class scopes and
  request resources are both normalized through the broker's registered
  `PolicyRegistry` normalizer and compared with the wall's
  component-prefix containment, so a class cannot cover a resource the
  wall would judge differently. Class operations must be registered with
  the broker; an unregistered name refuses the start.
- **Config is fail-closed.** An unknown key, an unknown condition, an
  unregistered operation or backend, a half-configured model endpoint
  or a malformed value refuses the start. The block is validated in full
  before `enabled` is read.
- **A class never overrides a screen refusal.** The content screen runs
  first at the broker and blocks before the request is submitted; the
  request type carries no screen result and no entry point of the lane
  accepts one.
- **The audit chain still means what it meant.** A cleared execution is
  `executed` with reason `auto_granted:<class>` and the optional hashed
  fields `auto_class`, `auto_policy_sha256`, `auto_model`, `auto_score`.
  The four are written as ONE group and only on an `executed` entry whose
  reason names the same class, so a line can never read as both a
  human-approved grant and a machine clear, in either direction. They
  are optional-when-present: lines written before 0.5.0 verify unchanged.
  `auto_policy_sha256` is the digest of the class table the clear was
  granted under.

## Residual risk, stated plainly

- An unusual request inside a class that the model scores low runs
  without the owner. It is bounded by the class's operations and scope
  and by the budget, and it is in the audit chain with the score.
- The threshold (0.2) is the Hermes decision gate's value, carried over.
  No labelled set of broker requests exists, so it is not calibrated.
- With no model endpoint configured, a class clears on the
  deterministic conditions alone: the boot notice says so.
- The request's justification and argument summary are agent-composed
  text. They are bounded and sent as untrusted, and they can still
  steer a model score; that is the reason the deterministic conditions
  and the floor do not depend on it.
- The class history (budget, burst, first use) is process memory. A
  restart hands back the budget unless the broker replays its audit
  chain into the ledger (`AutoLedger.replay`); the adopting broker wires
  that in its own pin round (plan Stage 2).
- An owner's deny list and floor are exact-name and pattern matches on
  the broker's canonical operation names. A broker that names the same
  destructive act differently from every floor token (for example
  `file.erase`, a floor synonym, versus a name carrying none of them)
  relies on the owner deny list and on that class not listing it.

## Constants open to owner ratification

`DEFAULT_THRESHOLD` (0.2), `DEFAULT_BUDGET` (50 per class per 24 h),
`DEFAULT_BURST` (10 per 10 min), `DEFAULT_MODEL_TIMEOUT_SECONDS` (5),
`MODEL_WINDOW_BYTES` (8 KiB) and `MODEL_JUSTIFICATION_BYTES` (512) are
implementation defaults. The threshold, the budget and the burst are
configurable per block or class; the window sizes are not.

---

# Security addendum — 0.4.0 app-protocol closure (B1–B8)

**Scope:** the security-relevant properties of the 0.4.0 changes
(approval-client design note `review/approvalClientDesignNote-2026-11-07.md`,
items B1–B8). The shared spine is the suite invariants in README.md;
each broker repository carries its own SECURITY.md with the domain
threat model. This file is the core's own record of what changed in the
chain, the wire and the code lifecycle — stated once, here.

## Audit provenance fields (B1/R6)

The four app-protocol fields — `device_id`, `credential_class`,
`channel`, `request_digest` — ride the hash-chained audit log **the same
way `custody` and `screen` do**:

- **optional-when-present:** a caller passing nothing writes legacy
  lines, and every chain written before 0.4.0 still verifies
  byte-for-byte (no re-hash, no migration);
- **hashed when present:** the fields are part of the record payload
  that produces the chain hash, so a provenance statement is tamper-evident
  with the rest of the entry;
- **fail-closed gates before the write:** `device_id` is a bounded
  single-line id (`[A-Za-z0-9._:-]{1,128}`), `credential_class` a fixed
  vocabulary (`approval-device`), `channel` a fixed vocabulary
  (`android-app` | `text-fallback`), `request_digest` 64 lowercase hex.
  A value outside its shape or vocabulary raises before any record is
  built — the chain never carries an out-of-vocabulary provenance
  statement;
- **stamped by the route, never client-declared (channel/class):** the
  approval surface stamps `channel="android-app"` +
  `credential_class="approval-device"` itself; the room path stamps
  `channel="text-fallback"`. A client can name its device and its
  digest, never its own channel or credential class.

## Decision freshness vs the replay window (B6/R4)

The decision route requires a timezone-qualified `issued_at` and
refuses (`stale_issued_at`, HTTP-hint 409) anything further than
**`DECISION_FRESHNESS_SECONDS` = 120s** from the broker's clock — past
OR future (bounded both ways) — checked **before** the `decision_id`
replay cache and before any store read.

The window is deliberately **tighter than the replay TTL**
(`REPLAY_TTL_SECONDS` = 300s): a replayed `decision_id` cannot resurrect
a decision composed against authorization state older than the
freshness window, so idempotent retry can never be used as a
stale-authorization oracle. The freshness gate reads the broker's wall
clock, not the caller's; the wire speaks UTC and a naive timestamp is
refused.

The digest bound (R5) is the second half of the same property: the
broker recomputes the canonical request digest from the live record and
refuses `request_digest_mismatch` (409, audited, nothing applied) on
both the fresh and the replay paths — what the human signed must be
byte-identical to what the broker holds.

## One-time approve codes (B4/D-F)

- **In-memory only:** the code registry is process state, like the undo
  windows. A broker restart discards it **together with the pending
  requests it gates** (the store's restart-discard rule), so a code can
  never outlive its request — there is nothing on disk to steal or
  replay across a restart.
- **Hashed at rest (in memory):** the registry stores the sha256 of the
  normalized code and compares constant-time; the plaintext exists only
  in the hub's registration call and the human's typed command.
- **Single-use, success-only:** the code is consumed only when the
  comparison succeeds; a failed attempt (wrong, malformed, unknown,
  expired) consumes nothing.
- **Bounded lifetime:** registration accepts `ttl_seconds` in [60, 900]
  only; an out-of-window TTL is refused (the code never registers), so
  no eternal approval code can exist as a standing bypass of the D-F
  narrowing (approve-by-reaction is refused; typed approve is
  code-gated).

## Constants flagged for owner confirmation

`DECISION_FRESHNESS_SECONDS` (120), `ONE_TIME_CODE_MIN_TTL_SECONDS`
(60) and `ONE_TIME_CODE_MAX_TTL_SECONDS` (900) are implementation
defaults, not config, in this release — flagged in CHANGELOG 0.4.0 as
owner decisions pending. B9 (an API undo verb) was not added; the undo
window remains room-path-only.
