"""Run in the network of the first signer node: nothing but this node and the coordinator is reachable."""

import socket


def reachable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


assert reachable("signer-1", 7443), "the control: the node of this network does not answer"
assert reachable("coordinator", 8443), "the coordinator is not in this network"
for host, port in (("signer-2", 7443), ("signer-3", 7443), ("1.1.1.1", 443)):
    assert not reachable(host, port), f"{host} is reachable from the network of signer-1"
print("the network of a signer node reaches no other signer node")
