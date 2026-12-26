# thesmpc-server

The programs of [THESMPC](https://thesmpc.com/) for Linux, ready to run. THESMPC signs a message only when enough
independent machines and enough approvers agree.

```console
pip install "thesmpc[server]"
```

This command installs the Python client [`thesmpc`](https://pypi.org/project/thesmpc/) and five programs:

| Program | Use |
| :--- | :--- |
| `smpc-signer` | The signer node. It holds one key share and checks every approval itself |
| `smpc-coordinator` | The coordinator. It carries the messages between the signer nodes and holds no key material |
| `smpc-verify` | Checks keys, signatures and the status of signer nodes offline, and writes policy files |
| `smpc-approve` | Creates an approver key and signs approval tokens |
| `smpc-coordinate` | Signs with the signer nodes directly when the coordinator is not available |

If you need only the programs, use `pip install thesmpc-server`.

The [quickstart](https://thesmpc.com/docs/quickstart/) sets up three signer nodes and a coordinator on one machine, signs
a file, and recovers a lost signer node. It is a trial, because all key shares are then on one machine.

## Requirements

You need Linux on x86_64 (Intel and AMD) or aarch64 (64-bit ARM). The programs are static, so the distribution does not
matter. On macOS and Windows, `pip` finds no package for your system, and you can install the client alone with
`pip install thesmpc`.

## Real servers

This package is for a trial and for development. For a real key, use the signed files from
<https://thesmpc.com/download/> and follow the [production guide](https://thesmpc.com/docs/production/):

- `pip` does not check our release signature.
- `pip` installs the programs into a directory that your own user can change. The guide installs the signer node for a
  separate user, with a systemd unit that limits what it can reach.

The programs in this package are the same files as in the release archive. This command prints the hash of one of them,
and the file `SHA512SUMS` inside the archive must contain it:

```console
sha512sum "$(command -v smpc-signer)"
```

## Licence

THESMPC has the licence Apache-2.0. The package contains the licences of the included software in `THIRD-PARTY.txt`.
