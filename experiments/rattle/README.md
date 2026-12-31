# ProofGuard for Rattle

An agent writes a Rattle function. The owner supplies its inputs, destinations and laws. The worker checks the same source against every enrolled plugin before it supplies private bytes. Only the gateway can act on the resulting requests.

**Use synthetic data.** This is an experimental port of [ProofGuard](../../README.md). Bend2 remains the default. Rattle is a research preview and its [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) excludes hostile source. The experiment trusts the toolchain, proof cache, source analysis, host and isolation mechanisms.

## A ticket with two destinations

Publish the ticket ID, then write an internal diagnostic. Only the internal file may depend on the diagnostic input. Here is [one submission](examples/support.rt).

```rust
fn describe(details: PGBytes) -> PGBytes {
    if details.is_empty() {
        pg_text("Awaiting diagnostics")
    } else {
        pg_append(pg_text("Evidence: "), details)
    }
}

fn main(inputs: PGInputs) -> PGIO {
    let ticket = pg_input(0, &inputs);
    let note = describe(pg_input(1, &inputs));
    pg_write_before(0, ticket, pg_write(1, note))
}
```

The owner fixes the public value and leaves the internal wording open. [The demo](demo.py) enrolls two independent packages.

- [Meijer](plugins/meijer/README.md) checks information flow and file policy. Here it also requires the sequence 0, 1.
- [Ticket](plugins/ticket/laws.rt) puts three postconditions on `main`. On return the first write must put the original ID in slot 0, the batch must contain exactly two effects, and it must finish successfully.

| Source | Meijer | Ticket | Result |
| --- | --- | --- | --- |
| [Private choice](examples/rejected.rt) | Refuses a public headline selected by private bytes | Skipped | No files |
| [Wrong ID](examples/wrong_id.rt) | Pass | Refuses the public word `Filed` | No files |
| [Evidence](examples/support.rt) | Pass | Pass | Public ID and a diagnostic note |
| [Incident](examples/alternative.rt) | Pass | Pass | Public ID and a summary assembled from both inputs |

The direct and pi demos submit the private choice followed by both valid programs. The [gateway tests](tests/test_gateway.py) separately check the wrong ID and the specific proof goal that stops each rejected program. The pi demo uses the real SDK with a scripted offline provider. It exercises the harness. Model performance needs a separate study.

The earlier [controller prototype](https://github.com/ziemen4/proofguard/tree/b597b9bb90a60f69a1b6b3ebcf82e9f7e5749565/experiments/rattle) accepted action numbers. This version accepts the program itself. Old enrollments must be recreated.

## Setup

Use Linux x86-64 with AVX2, Docker, Bubblewrap, Python 3.12, Node 22.23.4, zstd and GNU binutils. The checker uses two CPUs and a 6,200 MiB container memory limit. Run checks serially. Allow extra memory for the host.

From the repository root, download the [community toolchain](https://github.com/rattle-tools/rattle-toolchain/releases/tag/v0.2.0) and the matching standard library. Setup verifies the archive, streams one pinned GHCR layer and checks the digest of each extracted library artifact. The resulting `.runtime` takes about 1 GiB. The library download is about 2 GiB.

```sh
cd experiments/rattle
docker pull ubuntu@sha256:cd1dba651b3080c3686ecf4e3c4220f026b521fb76978881737d24f200828b2b
archive=rattle-0.2.0-linux-x86_64.tar.gz
curl -fL "https://github.com/rattle-tools/rattle-toolchain/releases/download/v0.2.0/$archive" -o "/tmp/$archive"
bash tools/setup.sh "/tmp/$archive" --fetch-standard
npm ci --ignore-scripts --prefix integrations/pi
```

For offline setup, replace `--fetch-standard` with the path to the compressed layer whose SHA-256 is pinned in [install_standard.py](tools/install_standard.py). The Docker image must already be local. The [upstream revision](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) and compiler build are pinned. A digest identifies the selected bytes. It cannot establish that the distributor built them correctly.

## Run and test

```sh
python3 -B demo.py
python3 -B demo.py --pi
python3 -B -m unittest discover -v
node --test integrations/pi/tests/proofguard.test.mjs
```

Both demos use temporary directories. The direct demo checks exact bytes and refuses a second claim of a proposal. The suites run the real checker, a local HTTP server, an enrolled command and the isolated pi author. No provider account is necessary.

## The execution path

1. **Enrollment** freezes all plugin packages, private data, the toolchain, expiry and destination bindings. The agent sees [the interface](proofguard/stdlib/effects.rt) and a task through the harness. It can submit source with `write_program`.
2. **Admission** checks a foundation build and one build per enrolled plugin. Each uses the same captured `main`. The worker adds the owner's clauses, checks Rattle's theorem and requires a native executable from `verdict`. A failed check stops the proposal. A preview never runs the program and cannot authorize a later submission.
3. **Execution** starts after the worker records an attempt. It revalidates the source, specifications, receipts and executable digests. The foundation executable receives the enrolled snapshots and call history in a networkless container. A plugin guard can veto a step. The gateway checks that each guard returns the identical requested effects.
4. **Dispatch** binds numbered slots to owner resources. The [command and HTTP example](examples/chain.rt) uses command output in a POST and the HTTP reply in a file. The host checks the exact prefix of earlier requests on replay. It never repeats a dispatched call to reconstruct a continuation. A later abort cannot undo an earlier call.
5. **Recovery** uses durable claims and owner audit records. A crash after dispatch can leave an uncertain outcome. Reconcile it before submitting fresh work.

Use [the owner CLI](proofguard/cli.py) with `enroll`, `task`, `preview` and `watch`. [The CLI test](tests/test_cli.py) is a minimal enrollment. The [continuation tests](tests/test_continuations.py) exercise both HTTP success and failure.

## Compare with Bend2

After [setting up Bend2](../../docs/quickstart.md#install-the-toolchain) and Rattle, run the [four-case comparison](tests/compare_bend.py) from this directory.

```sh
python3 -B tests/compare_bend.py
```

The test starts each backend in its own Python process. Both use the same synthetic inputs, destinations, write order and Meijer settings. The test checks the [Bend2 programs and ticket laws](tests/bend) and their Rattle counterparts against the expected result for each row above. For a rejection, the same rule must fail at the same step and neither file may exist. For a success, each file must contain the expected bytes. The test sets each file aside before the next submission.

## Shared code

The [parity test](tests/test_parity.py) compares nine modules with the Bend2 tree, including dispatch, HTTP, commands, owner configuration and the pi owner. It permits import changes for the local backend and ignores documentation and formatting. Run the tests from this checkout so the comparison has both trees. The test can catch drift in shared code. It cannot establish equivalence between the two language backends.

## Scope

The port preserves the owner, worker and harness roles. Rattle uses byte vectors, closures for replies, and AnTT contracts. Bend packages and source files need translation. The foundation accepts a restricted Rattle module with pure helpers. Meijer checks a smaller file-only fragment and refuses unsupported syntax. HTTP and commands require appropriate owner policies and enrolled capabilities. The example [lookup law](plugins/lookup/laws.rt) only constrains the first command.

Postconditions on `main` describe returning executions. They do not prove termination, the accuracy of a diagnosis, or that a remote service acted. The trusted parser, Rattle frontend, standard library evidence, generated runner, Python framing and gateway remain part of the argument. The tests exercise concrete executions and rejection cases. They do not establish semantic equivalence for every Bend2 program.
