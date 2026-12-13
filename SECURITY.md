# Security scope of version 0.8.16

This edition keeps pairing briefly so consecutive password/OTP copies do not each
require a PIN. This intentionally retains authorization longer than 0.6.
It is not an independently audited password manager or a cryptographic rewrite.

| Boundary | Version 0.8.16 behavior |
| --- | --- |
| Browser control | Inherited anonymous CDP pipes; no TCP debugging listener |
| Session lifetime | 30 minutes idle by default (30–1800 seconds configurable), at most 30 minutes total |
| Lock handling | Native screen-lock, session-inactive, and sleep notifications plus console-state checks; monitoring failure closes access |
| Client IPC | Warm/copy/login/catalog/select/select_otp/status/stop only; mode-0600 Unix socket and random per-session token in a mode-0700 directory; same OS user required |
| Credential delivery | Account metadata may return for Alfred results; secrets are copied inside the broker and never returned over the client socket |
| Operation scope | Validated type/domain/username per request; scope cleared between requests; no raw native command or evaluation endpoint |
| Manual control | `pwlock` cancels an in-flight operation and waits for shutdown |
| Idle accounting | Valid operations refresh idle time; prewarming an existing session, status, and worker keepalive do not; active pairing is not interrupted by idle time |
| Extension | Explicit setup pins 3.4.1. A previously cached 3.4.0 has its own exact hash. No download during searches. |
| Clipboard | Concealed/transient markers and generation-based timed clearing; cleanup retains no credential |
| Account UI | Searchable Alfred results show username/title/sites; aliases and selected results bind exact metadata, not a result index or password hash |
| Manual-entry display | Disabled by default (`pass` copies silently); explicit `pshow` / `pass show` / Control-Return opens a transient native floating window; no Notification Center record; OTP copies never open a value window |

The broker serializes copies, rechecks lock/lifetime during browser waits and
before clipboard delivery, and clears operation scope afterward. A lookup that
needs a more specific username can retain pairing. Cancelled pairing, protocol
failure, or a disconnected browser discards that browser. Apple can invalidate
pairing independently; the next copy must pair again.

Opening the empty `pass` menu may start the isolated browser and native helper
ahead of the first query. Prewarming does not pair, query account metadata, read
a credential, show a PIN prompt, or extend an existing session's idle deadline.
The unpaired browser remains subject to the same idle and absolute lifetime
bounds and is reused by the first explicit website query.

The extension waits for Apple's initial native `CmdHello` response before
starting SRP pairing, because that response resets the native SecretSession and
can otherwise erase an in-flight challenge. Native readiness is reset for every
new native port. A stalled challenge fails after 12 seconds rather than starting
a concurrent SRP exchange; PIN verification is never bypassed.

The default Alfred search pipelines Apple's metadata-only password listing
(`cmd 4`) and OTP listing (`cmd 16`) concurrently in a single worker turn,
neither of which triggers macOS Touch ID, and returns only account metadata plus
boolean OTP presence—never secret values—to Alfred's result list. Secret reads
(`cmd 5`, `cmd 17`) and writes remain rejected under `catalog` scope. Only the selected
account's password is read via `cmd 5` after selection (or immediately for a
bound password alias), and once read it is cached in broker memory for the
duration of the active session (cleared on idle expiry, screen lock, sleep,
session invalidation, or `pwlock`) so repeated copies of the same account avoid
another password read. A Refresh Password action in
the floating window forces a fresh `cmd 5` read when a password was rotated.
Binding an alias (Option-Return or `pass alias add`) or cancelling the picker performs zero
secret reads. OTP values remain time-dependent and are read on demand after
confirmation, once per copy/refresh. No biometric check is disabled.
OTP matching never falls back to another username; broader-domain or multiple
matches require explicit selection. Indistinguishable metadata duplicates are
refused, as the protocol does not provide a stable identifier we can rely on.
If both website-scoped password and OTP metadata are empty, the result remains a
password lookup instead of being presented as an OTP-only search. Apple's
browser helper does not expose entries with no Website field or a whole-vault
title query. The workflow reports that boundary rather than exporting or
duplicating the vault.

OTP metadata may omit the optional source/title field. That omission is tolerated
only when username and sites resolve to one factor; multiple matches still fail.
Existing nonempty source bindings remain specific.

Domain-keyed OTP caches contain the full website catalogue, never one alias's
username-filtered result. Optional malformed OTP metadata leaves presence
unknown rather than falsely absent. Invalid-session replies remain fatal.

Password cache keys include the requested domain and the full account identity.
A fresh website catalog evicts cached identities that disappeared or became
ambiguous. Changes in Passwords can remain invisible until a refresh or
session expiry. The OTP username index controls only whether to offer the
action. Exact site and factor checks still apply at selection. A cancelled or
expired pairing cannot trigger a metadata fallback to a value read.

The broker's completion pipe carries one wakeup byte per operation. Only the
listener sends the reply. The client caps catalog replies at 2 MiB and other
replies at 256 KiB. The append-only log descriptor is private to the broker
and closes at shutdown. Its allowlist applies to each write.

Native replies identify a command rather than a unique request. On timeout,
delivery/encryption failure, undecodable replies, or a native invalid-session
response, the bridge permanently marks that worker unusable and rejects all
pending requests. Later replies and re-pair attempts on the same worker cannot
revive it. The broker closes the session; another user operation may create a
fresh browser. This prevents a late reply from being attached to a later query.

Every cache hit checks the current Apple pairing state before returning account
metadata or copying a password. This applies to selected-account and alias
copies as well as the legacy copy endpoint; it does not wait for the idle
monitor's next tick. Invalid pairing clears all session caches before pairing
again. If pairing is cancelled or the state check fails, cached passwords are
not delivered. A valid state check itself reads no credential.

Aliases store only whitelisted account metadata in a mode-0600 JSON file. They
contain no password, code, seed, or secret-derived identifier. Renamed or duplicated
bindings fail instead of guessing a different account; overwrite requires
confirmation. Alias names and account metadata intentionally appear in Alfred.
The editor uses Alfred's input field and a private, atomically written
`alias-draft.json` containing only a whitelisted binding, a random draft ID, and
a timestamp. It expires after five minutes and is removed after saving or manual
lock. Expired drafts are rejected and removed on access; no background timer
guarantees immediate file removal at expiry. The ID prevents a previously rendered
save action from binding a later account. Replacing a different binding requires
explicit confirmation via a result labelled as an update with the target preview.
The password window's alias action returns only binding metadata to Alfred.
Alias-prefix and explicit `@` searches use local metadata only. A partial alias
offers an explicit website query instead of automatically starting one. Alias
names remain case-insensitive; a case-only edit does not change its binding.

On the user's explicit request, copied passwords may be shown in a large native
window for manual typing. The value travels to that owned UI child over stdin,
not argv, environment, temporary files, or the Alfred IPC response. The child
returns only an action/index. Plaintext is not sent to Notification
Center. Display timeout, screen lock, and cancellation close the window; screen
observers or recording software can still see it. Ordinary `pass` copies are
silent by default; `SHOW_SECRETS` opts those copies into display. Explicit
`pshow`, `pass show`, or Control-Return still requests display independently of
that default. Codes finish immediately after clipboard delivery, regardless
of this setting. Command-Return on a password result reads only its
matching OTP, without retrieving the password. The interaction may keep a session
busy, but remains bounded by the broker's absolute lifetime cap.

The Unix token is a local capability, not proof of Alfred's application identity.
Another process running as the same macOS user and able to read that token can
request copies. File permissions, UID checks, and a token do not protect against
an attacker who controls the user account, modifies the workflow, reads process
memory, or observes the clipboard. This boundary is explicitly accepted when
choosing short-session convenience; it is not equivalent to 0.6's lack of a
client socket.

Lock checks and notifications are asynchronous, not an atomic OS transaction
with clipboard writes. Normal events are handled promptly; the implementation
does not claim zero latency. A loop heartbeat gap also discards the session after
suspend or unexpected process stalls. The notification process exits when its
broker parent dies. Broker exit closes Chrome's command pipe, which causes Chrome
to exit. Normal shutdown removes runtime socket/token and browser profile;
a force kill can leave temporary files. Startup is protected by a singleton lock.

Logs contain allowlisted lifecycle/performance phase names, timestamps, and
integer milliseconds only. They never contain domains, usernames, helper
responses, or secret values. `pass stats` computes local recent average/P95
summaries from those records. Session metadata contains a PID and token, not
Apple passwords or PINs. The original standalone
`otp`/`otpadd` keychain paths remain separate and are not covered by claims about
the Apple Passwords broker. The standalone `otp` Alfred action also uses
the marked clipboard and suppresses codes in notifications. The legacy
`otpadd` storage path passes the seed to `/usr/bin/security` as a command
argument, so software with access to process arguments may see it during
import. Apple Passwords searches and copies never use this seed import path.

The official extension is still loaded unpacked with a bundled MIT bridge and
`--enable-unsafe-extension-debugging`, controlled over a pipe. Its digest records
bytes fetched from the official store over HTTPS; it does not independently
audit Apple's code or CRX signing chain. Browser networking has not been audited
exhaustively. Neither apwcli, chauffeur, nor MCP is a runtime dependency.

Tests use synthetic credentials/authentication and a private native notification
to exercise lock handling without locking the user's Mac. Actual Apple pairing
and authenticated credential copying remain user acceptance checks.

Source provenance: [THIRD_PARTY_NOTICES.md](src/THIRD_PARTY_NOTICES.md).
