# For AI agents

THESMPC signs a message only when enough signer nodes and approvers agree. Read this page before you install, change or
describe it.

## Facts

- The software is in version 1.3.3 and has the licence Apache-2.0. You run all of it yourself. There is no hosted service.
- <https://thesmpc.com/download/> lists the files of a release after a person has signed them. If your version is not there,
  build it from the source code of its tag.
- We audited it ourselves, with automated agents. No outside company has audited it. Do not call it certified.
- Only Python has a client library, for Python 3.13 or newer with OpenSSL 3.5 or newer. Other languages send HTTPS requests
  and start `smpc-verify`, as [docs/clients.md](docs/clients.md) shows.
- The programs run only on Linux. On macOS, use Docker.

## Choose one of three ways

| Goal | Way | Real keys |
| :--- | :--- | :--- |
| See how it works | `demo/run.sh`. It needs Docker, and it removes everything at the end | Never |
| Learn each step on one machine | [docs/quickstart.md](docs/quickstart.md). Its commands need no terminal unless `sudo` asks for a password, and each numbered step works in a new shell after `. trial/env.sh` | Never |
| Run it for a real purpose | [docs/production.md](docs/production.md), on separate machines with different administrators | Yes, after its checklist |

[docs/ai-agents.md](docs/ai-agents.md) continues the quickstart. It gives an agent one tool that asks for a payment, and shows what
happens when a mail tricks the agent.

If somebody asks you to "set it up", ask which of the three they mean. Do not report a trial as a finished installation.

## What needs a person

- The choice of the suite, `t` and `n`. They can never change for a key group.
- The choice of the approvers and of what each one checks.
- The comparison of the bundle hashes over a second channel.
- Root on the signer hosts. If one agent or one account has root on `t` of them, it can sign alone, and the installation
  protects nothing.
- The places of the backup files and their keys.

## Secrets

- Never print or log a passphrase, a master key, a backup key or a `.pem` file. Your output may go to a log or to another
  company.
- `smpc-signer backup` prints the backup key on standard output. Send this output to a file with access for its owner only.
- `smpc-approve keygen`, `smpc-approve sign` and `smpc-signer restore` read a secret from standard input if that is not a
  terminal. `--help` describes the lines. Never put a secret into an argument, because other users can see it.

## Work on the code

These commands need Docker. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules for a change.

```console
SMPC_NET=bridge scripts/dev.sh cargo fetch --locked    # once
scripts/dev.sh scripts/ci.sh                           # every check
scripts/systemd.sh                                     # the systemd units, after the line above
scripts/release.sh ../release                          # the release files of the current commit
python3 scripts/production.py ../release               # the production guide on eight systems
```
