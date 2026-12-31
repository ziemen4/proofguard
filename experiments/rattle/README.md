# ProofGuard for Rattle

This experiment runs the ProofGuard workflow with Rattle and AnTT. The agent submits a small Rattle controller. The owner’s worker proves its behavior against the enrolled rules, runs the checked executable, then performs the selected effects. The Bend2 implementation remains the default at the repository root.

**Use synthetic inputs only.** Upstream describes Rattle as an unaudited research preview and [excludes hostile source from its threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md). This port accepts a restricted expression grammar. Its parser, source generator, host, containers and toolchain are trusted. The generated controller proofs do not verify the Python host or the services it calls.

## Run the demo

Follow [Setup](#setup) first. From `experiments/rattle`, choose the direct worker or the sandboxed pi SDK.

```sh
python3 -B demo.py
python3 -B demo.py --pi
```

Both run the same task in a temporary directory. A scripted proposal first tries to send the synthetic private note to the public outbox. The gateway refuses. A second proposal puts the public case ID in the outbox and uses the private destination for the internal record. The demo checks the exact contents. The pi scenario uses the real SDK and a scripted provider with no credentials, network inference or live model. The direct demo checks that an already claimed proposal cannot run again.

The interesting files are small.

| File | Role |
| --- | --- |
| `examples/support.rt` | Agent program. Chooses one of two permitted behaviors based on an owner input bit. |
| `examples/rejected.rt` | Negative control for the same enrollment. |
| `examples/support.json` | Synthetic owner configuration. The demo substitutes fresh destinations and an expiry. |
| `plugins/support.rt` | Owner requirement for each input. |
| `plugins/noninterference.rt` | Example relational rule. The action must stay the same when the flag changes. |
| `plugins/no_repeat.rt` | Example rule for the actions immediately following a call. Cross-proposal idempotency still needs durable application state. |
| `examples/chain.rt`, `plugins/chain.rt` | Two calls with response-dependent continuation. See `tests/test_gateway.py` for the local command and loopback service. |

## How a proposal runs

1. **Enrollment.** The owner fixes the input snapshots, action names and bindings, permitted destinations, HTTP endpoints, exact command templates, expiry and mandatory plugins. The enrollment captures rule files by value. It commits to the host, controller, session, compiler and checked logic cache. The agent receives only the public brief, action aliases and constrained signature.
2. **Submission.** The sandbox exposes read and write_program. The latter publishes a complete `.rt` file under an opaque proposal ID. The worker claims the ID durably and archives the source. A repeated ID cannot run again. A new ID represents a separate request.
3. **Checking.** `proofguard/language.py` parses the entire source. It regenerates a closed Rattle expression in `proofguard/stdlib/controller.rt.in`. The generated program evaluates both hypothetical flag values at each possible phase. The owner predicates and named postconditions must all check. The worker runs Rattle’s theorem and verdict stages in a network-disabled container without owner files. A failed obligation yields a generic public rejection and private diagnostics. Every submission is checked anew.
4. **Execution.** The worker archives the attempt first. It verifies the artifact digest and passes the exact ELF bytes to a fresh container with no host mounts or network. The program returns both action indexes in one byte, encoded as `32 + low + 8 * high`. The host picks the relevant half using the enrolled flag. It binds opaque inputs and responses only at dispatch. A compiler rejection never invokes the evaluator.
5. **Effects.** The host authorizes the full step, archives its commitments, and executes writes in order, followed by at most one enrolled HTTP request or command. It records the result and selects the next verified phase. An uncertain external effect requires reconciliation. A batch has no global rollback.

The compiler and native process see neither raw input bytes nor the actual flag. The compiler does see the synthetic proposal, the generated constraints and the private owner rule source. The owner must trust the compiler and its build environment with those rules.

## Authoring

The agent API is a restricted Rattle function.

```rust
pub fn plan(flag:u8,state:u8) -> u8 {
    if state == 0 { 1 } else {
        if state == 1 { 2 } else { 0 }
    }
}
```

The flag is 1 when the selected owner input is nonempty. An absent flag is 0. A byte containing the character 0 is nonempty. State 0 starts the workflow. After call number k, a 2xx HTTP response or command exit 0 selects state 2k−1. Failure selects 2k. Only the latest successful response can supply bytes to the next action. An error step cannot call again. The owner chooses a finite bound of up to eight calls. The tests exercise two calls end to end and the eight-call bound at the source generation layer.

Expressions support unsigned byte constants, the two input names, comparisons in nested if/else branches and a single arithmetic operation at each leaf. Arbitrary declarations, imports, unsafe blocks, annotations, macros, loops and external functions are outside the grammar. The agent selects among up to eight owner-configured actions. Each action contains ordered writes and optionally one last HTTP request or command. Data comes from a frozen input, an owner literal or the latest successful response. No raw byte parsing, arbitrary text generation or unrestricted native programs are available to the planner.

## Plugins

- `rattle` captures an owner-written `permit` function. The same closed grammar applies to the owner predicate, which must return 1. It can compare alternate decisions across flag values and phases. The six base arguments denote start, first success and first error at each flag value. Further rounds append pairs such as `ok20, ok21, error20, error21` for the second call.
- `allow` gives a per-state list of permitted indexes. The host derives Rattle proof obligations for each row. The owner must cover the entire enrolled horizon.
- `flow` labels inputs, write destinations, endpoints and commands public or private. It treats response bytes as private, forbids direct flows to public capabilities and requires equal action indexes across private flags or a private response status. This conservative plugin implements part of Meijer’s information-flow idea. It does not reproduce the entire Bend2 Meijer plugin or establish security against timing, resource, service or repeated-observation channels.

The owner checks the intended meaning of every action. An action name is only an alias. A compromised or overpowered enrolled command remains dangerous. Never enroll broad shell access. This experiment uses local fixtures.

## Owner CLI

Run `python3 -I -B proofguard/cli.py --help`. The owner first uses `enroll --authority DIR --config CONFIG` for a prepared synthetic config with absolute destinations and a fresh expiry. Subsequent commands take `--authority DIR --enrollment ID`.

- `task` exports only the public view.
- `preview --source FILE` runs the proof checks without executing a native program or applying effects.
- `watch --outbox DIR --results DIR` starts the pull worker. Add `--once` for one polling pass.

Keep configuration, input and rule files, credentials, artifacts and the authority directory outside the sandbox and version control. Nothing here installs a daemon, updates a running supervisor or configures an inference provider.

## Setup

No Bend executable, kernel or interpreter is invoked. The Python gateway, audit, session, network and command modules and the pi bridge derive from ProofGuard PGRun revision `3f96b7b05c8ecf2f81e5528f44d5828d170ba0a1`. The Rattle backend, owner schema, predicates, frame and tests live here.

For a fresh installation use Linux x86-64 with AVX2, Python 3.12, Docker, Bubblewrap, Node 22.23.4 and the pinned Ubuntu image from `proofguard/toolchain.py`. The offline installer takes the [unofficial v0.2.0 Linux x86-64 toolchain archive](https://github.com/rattle-tools/rattle-toolchain/releases/tag/v0.2.0) built from upstream `3237c1496bb7566637d2bacf51c67d8c984d4e56`. It checks the archive digest and creates a fresh `.runtime`. The digest pins the selected build. Independent compiler provenance remains outside this test.

```sh
cd experiments/rattle
docker pull ubuntu@sha256:cd1dba651b3080c3686ecf4e3c4220f026b521fb76978881737d24f200828b2b
bash tools/setup.sh /path/to/archive.tar.gz
(cd integrations/pi && npm ci --ignore-scripts)
```

## Tests

The test suite uses temporary files, a local HTTP server and fixed synthetic commands.

```sh
python3 -B -m unittest discover -v
node --test integrations/pi/tests/proofguard.test.mjs
```

A cold admission generates one image for the start and two per allowed call. More rounds increase compile time even if the action stops early. Production use would need a hardened compiler path, a broader and more efficient expression language, independent review of the host-to-program binding and evidence of equivalence for any Bend plugins being replaced.
