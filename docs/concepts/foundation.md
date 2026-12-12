# Foundation

The foundation is the core of ProofGuard. It splits an agent's work into two sides:
on the planning side the agent writes a Bend2 program inside a sandbox; on the
execution side the owner checks that program and, if every check passes, runs it.
Plugins and harnesses attach to these two sides. The foundation names neither: it
loads plugins from their manifests and offers harnesses one module.

![The harness's model writes a Bend2 program; the foundation checks it against the plugins' laws, and the gateway runs it and applies its effects.](../assets/overview.svg)

The agent never holds the owner's data or authority; it only describes what should
happen, as a program, and reads the result. Everything that touches private data or the outside world runs
on the execution side, after the checks.

| Piece | Code | Job |
| --- | --- | --- |
| Enrollment | `plugin.py`, `packages.py` | Loads plugins and freezes the session configuration. |
| Sandbox | `sandbox.py` | Runs the agent with no network; `/outbox` is its only writable host directory. |
| Worker | `worker.py`, `cli.py` | Pulls proposals from the outbox and publishes results. |
| Admission | `admission.py`, `bend-spec/` | Checks the source with Bend and the BendTT kernel. |
| Gateway | `gateway.py`, `effects.py`, `audit.py` | Runs accepted source, performs its effects and keeps the audit. |

## Enrollment

The owner enrolls one to sixteen [plugins](plugins.md) together with:

- `inputs_base64`: up to 16 private input snapshots the program will read;
- `session`: an identifier, an expiry time, the absolute destination file paths
  and, optionally, HTTP endpoints and command templates;
- optional per-plugin `owner_data` and source `bindings`.

Enrollment reads every plugin file once and stores the result, with the toolchain
identity, under an enrollment ID in the owner's authority directory. Later edits to
a plugin directory change nothing; a new configuration needs a new enrollment. One
enrollment serves any number of prompts and proposals until it expires. The exact
formats are in [Configuration](../reference/configuration.md).

`session.identifier` names the session's state and audit directory under the owner's
authority directory, so enrollments that reuse an identifier share their proposal
claims and audit log. An enrollment also pins the foundation's code and the
toolchain; after either changes, enroll again.

The public task, from `cli.py task`, contains only the foundation interface and
instructions. Plugin sources, law names and input bytes stay with the owner.

## The program interface

`proofguard/stdlib/program.bend` declares one function, `main : PGInputs -> PGIO`,
and the agent supplies its definition.

`proofguard/stdlib/effects.bend` defines the types it works with. Inputs and
destinations, endpoints and commands are unary indexes (`PGZero{}`, `PGNext{PGZero{}}`, …).
The result is a chain of effects: writing to an enrolled destination file,
calling an enrolled HTTP endpoint, or running an enrolled command.

```bend
type PGIO is Type:
  PGDone{}
  PGAbort{}
  PGWrite{destination: PGIndex, bytes: PGBytes, next: PGIO}
  PGHttp{request: PGRequest, next: PGResponse -> PGIO}
  PGRun{command: PGIndex, args: PGArgs, next: PGExit -> PGIO}
```

The `next` of `PGHttp` and `PGRun` is a function that receives the response or the
command's result, so the program, not the agent, decides what to do with it. Because `PGIO` holds a function, a `PGIO` value
can be used only once: it cannot be stored in a `Data` type or declared as a `+`
argument.

Helpers include `pg_input(index, inputs)`, `pg_write(destination, bytes)`,
`pg_get(endpoint, url)`, `pg_post(endpoint, url, body)`, `pg_http_ok(response)`,
`pg_http_body(response)`, `pg_run_ok(result)`, `pg_run_output(result)`, `pg_text("…")`,
`pg_append`, and `pg_flatten`/`pg_unflatten` for byte-by-byte recursion. The agent can
add its own helpers and datatypes but cannot redefine anything the interface
supplies. `PGAbort` cancels the writes computed since the last call or command; a
call or command that happened cannot be undone.

The task's instructions spell out the rules the checker enforces. `main` may use
`inputs` once; a helper that reads several inputs declares the argument as
`+inputs`. Definitions without arguments need parentheses. A typed header,
`def main(inputs: PGInputs) -> PGIO:`, is accepted and rewritten to
`def main(inputs):` before checking.

```bend
def main(inputs):
  pg_write(PGZero{}, pg_input(PGZero{}, inputs))
```

This one calls endpoint 0 and writes the response body, or `failed`, to destination 0:

```bend
def save(response: PGResponse) -> PGIO:
  match response:
    case PGResponse{status, body}:
      pg_write(PGZero{}, body)
    case PGHttpFailed{failure}:
      pg_write(PGZero{}, pg_text("failed"))

def main(inputs):
  PGHttp{pg_get(PGZero{}, pg_text("https://api.example.com/v1/status")), save}
```

## The sandbox

`AuthorSandbox` starts the harness's agent process with `bwrap` in new network,
PID, IPC, user and mount namespaces. The agent sees:

| Path | Access | Contents |
| --- | --- | --- |
| `/task` | read-only | The public task and the owner's brief. |
| `/runtime` | read-only | The harness's code and dependencies. |
| `/results` | read-only | Results of earlier proposals. |
| `/outbox` | read-write | Where the agent publishes proposals. |

`/tmp` (256 MiB), `/home` (64 MiB) and `/run` (8 MiB) are private, size-capped
memory filesystems, discarded when the agent exits. The environment is cleared. The
owner's authority directory, inputs, destinations and credentials are never mounted.
`AuthorSandbox.run` closes inherited file descriptors; a harness that starts
`agent_command` itself must do the same, as pi does.

`/outbox` is an ordinary host directory without a size limit. Put it on a
filesystem with a quota if the agent should not be able to fill the disk.

## From proposal to effect

![Five steps: receive, verify, execute, apply, report. A rejected program stops at verify.](../assets/pipeline.svg)

1. **Receive.** The worker takes a new proposal from the outbox, marks its ID as
   claimed and reads the file once. It must be a regular UTF-8 file; links, FIFOs
   and files that change while being read are rejected. Everything after this uses
   the text read here. A worker flushes the complete claim before making it
   visible. Only one worker can publish that ID. A claim missing from the
   final outcome snapshot requires owner review. An unreadable older claim
   requires review across the enrollment because it may belong to any
   session. Preserve its ID and check the audit before taking any action.
2. **Verify.** Each plugin checks the source in its own context: its verifier runs
   first if it has one, then Bend and BendTT check its laws. The source is also
   checked against the foundation interface alone. All must accept.
3. **Execute.** The Bend evaluator runs that same `main` with the private
   inputs until the program ends or reaches a call or command. The writes computed
   up to that point, plus the call or command, are one step. A plugin's guard runner, if it has one, also
   runs and must return the identical step or veto it.
4. **Apply effects.** A fixed codec decodes the step; the host never interprets
   application logic. The gateway validates the whole step and the expiry, then
   performs it in program order. It replaces each file atomically (temporary file,
   flush, rename, flush the directory), then sends the call or runs the command. To
   continue, it runs `main` again from the start with the results so far; the run
   must reproduce every step already performed. A program without calls or commands
   is a single step.
5. **Report.** The worker publishes `results/<id>.json`.

The gateway also keeps an append-only audit log in the owner's directory: each
check, each attempt, the planned writes, each call's request digest and response
status, each command's argument digest and exit status, and the outcome. The
gateway does not record HTTP credential file contents.

## HTTP calls

The owner enrolls up to 16 endpoints in `session.endpoints`. Each one fixes an
origin, a path prefix and the permitted methods; a call names its endpoint by
index and the gateway checks the computed URL against that entry at dispatch, so a
URL built from data gets the same check as a constant. Anything not enrolled is
refused.

- A program can set only `Accept`, `Accept-Language`, `Content-Type`, `If-Match`
  and `If-None-Match`. An endpoint's `credential` names a header and a file; the
  gateway reads the file at dispatch and adds the header. The secret is not added
  to program inputs or the audit log. The owner must trust a credentialed
  endpoint not to echo its secret in a response.
- The gateway resolves the host and connects only to an address it checked. It
  refuses loopback and private addresses unless the endpoint sets
  `private_network`, and always refuses link-local (including cloud metadata
  services), multicast and reserved ones. Address denial sends no request and
  returns an unreachable result. Any earlier writes in the step stand. Redirects are not followed. A 3xx reaches the program
  as a response.
- Each call is sent once. Network failures reach the program as `PGHttpFailed`.
  A timeout or a broken connection after the request was sent leaves the result
  `uncertain`, because the server may have acted on it.
- The response goes only to the program. The agent sees the result status, as
  with writes.

Formats are in [Configuration](../reference/configuration.md#http-endpoints) and
limits in [Limits](../reference/limits.md).

## Commands

The owner enrolls up to 16 command templates in `session.commands`. A template fixes
the program, by absolute path, and its arguments; the program the agent wrote fills
only the template's slots, one `PGArg` per slot. A slot takes one of a fixed list of
values, or text from a fixed character set up to a length. Text cannot be empty or
start with `-`. Check how the enrolled command interprets its arguments. The gateway checks every argument at
dispatch.

- The gateway executes the program directly, never through a shell, with empty
  standard input, only the template's environment and its working directory. The
  command runs as the worker's user, so a template can do whatever its program can
  do with that user's access.
- The program gets the exit status and up to 65,536 bytes of standard output and
  error combined. A command that cannot start, is killed by a signal or prints more
  reaches it as `PGRunFailed`.
- A command that runs past its timeout is killed with its process group, and the
  result is `uncertain`. When a command exits and leaves a process running in its
  group, the gateway kills that process and the result is also `uncertain`, because
  what the process did is unknown. A process that leaves the group, for example with
  `setsid`, is not tracked; enroll programs that do not daemonize.
- A command does not start if the run has less time left than its timeout.
- Each command runs once. Calls and commands share the limit of 8 per run.

Enrollment refuses a template that runs a write destination, and refuses free text
or a written file as an argument to programs that run their arguments as code, such
as shells and interpreters. That check catches common cases only. What each
template can reach is the owner's decision. See
[Configuration](../reference/configuration.md#commands).

Steps 2 and 3 run the same text with the same pinned toolchain, so the program
that runs is the program that was checked. Processed proposal files stay in the
outbox and count toward its limit of 128 entries; above that the worker stops until
the owner cleans or rotates the outbox.

## Results

Each result file holds `schema`, `proposal`, `status`, `reason`, `source_id`,
`check_id`, `diagnostics` and `archive_durable`.

| Status | Reason | When |
| --- | --- | --- |
| `completed` | none | The program ended with a known outcome for each effect attempt. It may have handled a failed call or command. |
| `rejected` | `invalid_program_source` | The file could not be read as a proposal: a link, FIFO, empty or non-UTF-8 file, or one that changed while being read. |
| `rejected` | `mandatory_obligation_failed` | Verification failed. Syntax and type errors from the foundation check come with the checker's diagnostics; a plugin failure only says `Program rejected by gateway verification.` |
| `rejected` | `execution_refused` | The program was accepted but stopped before any effect: `PGAbort`, a guard veto or changed step, an evaluator error or timeout, or a write, call or command the enrollment does not allow. |
| `rejected` | `session_unavailable` | The session expired before checking, or something the enrollment pinned changed, such as a plugin's verifier. |
| `stopped` | `stopped_after_effects` | The program stopped between effects, after some had been performed: `PGAbort`, a guard veto, a denied write, call or command, an evaluator error or the deadline. Every performed effect is known and stands; the rest of the step was not performed. |
| `uncertain` | `owner_reconciliation_required` | Something failed while an effect was being performed, a sent call got no answer, or a command timed out or left a process running. That effect may have happened. A failure recording completion can also require reconciliation with no effect in doubt. |

Nothing is performed for any `rejected` result.

The owner's audit log also records where a run ended. A step's effects are its
writes in program order, then its call or command; positions are `[step, effect]`, from 1. A
`stopped` record has `stopped_at`, the first effect that was not performed. An
`uncertain` record has `in_doubt`, the effects whose outcome is unknown. The agent's
result carries neither, because where a program stops can depend on private inputs.

The worker processes each proposal ID once and never retries it. A new ID is a new
request: it is verified again and may repeat an earlier effect. After a rejection
the agent can correct its program and submit again until the session expires.

## Code map

To review the foundation, read in this order:

| File | Question |
| --- | --- |
| `proofguard/plugin.py`, `packages.py` | How are plugin sources loaded and the interface installed? |
| `proofguard/admission.py` | Can anything run without acceptance of these exact bytes? |
| `bend-spec/backend/program.mjs` | Do checking and evaluation use the same order? |
| `bend-spec/backend/io.mjs`, `proofguard/effects.py` | Does the codec only decode concrete bytes? |
| `proofguard/gateway.py`, `http.py`, `commands.py` | Is every execution verified first? Can a call or command reach anything not enrolled? |
| `proofguard/worker.py` | Can a proposal change anything the owner fixed? |
| `proofguard/sandbox.py` | What can the agent reach? |
| `tests/core/` | Do the real sandbox and effect tests match these claims? |
