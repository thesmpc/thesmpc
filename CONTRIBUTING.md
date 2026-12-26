# Contributing

Corrections, tests and questions are welcome. Open an issue before you write a larger change, because a change of the
protocol needs a change of the specification first. Report a weakness as [SECURITY.md](SECURITY.md) describes, and not in an
issue.

## Set up

You need Docker and Git. The programs run only on Linux, so every command runs in a container that the first call builds:

```console
SMPC_NET=bridge scripts/dev.sh cargo fetch --locked    # once, and after a change of Cargo.lock
scripts/dev.sh scripts/ci.sh          # every check that needs no network
scripts/dev.sh scripts/ci.sh lint     # one group: lint, test, msrv, spec, python or blackbox
scripts/dev.sh cargo test -p smpc-crypto
```

## Rules for a change

1. **Specification first.** [SPEC.md](SPEC.md) defines the behavior. If a change needs another behavior, change or add the
   requirement in the same commit, and add a row to its revision record. A number of a requirement is never used again.
2. **A test names its requirement.** Write the number, for example `REQ-SIGN-040`, into the test. `scripts/ci.sh spec` fails
   if a requirement has neither a test nor a row in [traceability](docs/traceability.md).
3. **Test both directions.** For each limit, show that it stops too much and that work continues afterwards. For each
   rejected request, show that the same request without the fault succeeds.
4. **Do not let the code check itself.** The tests verify signatures, tokens and encodings with other libraries.
   `scripts/fetch_vectors.py` downloads the official test vectors again when NIST changes them.
5. **No `unsafe` code, and no secret in a log.** Give a reason for each new dependency.
6. **A page is a test.** The `sh` blocks of the quickstart, the guides for production and AI agents, and the compose example run in tests as they
   are printed. `.github/workflows/checks.yml` runs them on new machines.
7. **Diagrams have a source.** The files in `docs/architecture` come from the DOT files beside them. If you change a DOT file,
   say so in the pull request, and a maintainer renders the picture again.

Write short sentences in the documentation. Say what a reader can do, and what does not work.

## Licence

By sending a change you agree that it has the licence Apache-2.0, as section 5 of the [licence](LICENSE) describes.
