"""Fixtures of the coordinator suite."""

from __future__ import annotations

import signal
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

# This suite uses the harness of the signer suite and the source of the client.
ROOT = Path(__file__).resolve().parents[2]
sys.path[1:1] = [str(ROOT / "tests" / "blackbox"), str(ROOT / "python")]

from harness import Cluster  # noqa: E402
from service import Client, Service, real, remote  # noqa: E402


class World:
    """Starts the service with real or with Python signer nodes, and stops everything after the test."""

    def __init__(self, directory: Path) -> None:
        self.cluster = Cluster(directory)
        self.services: list[Service] = []

    def real(self, suite: str, t: int, n: int, **options: Any) -> tuple[Service, Client]:
        return self._keep(real(self.cluster, suite, t, n, **options))

    def remote(self, suite: str, t: int, n: int, **settings: int) -> tuple[Service, Client]:
        return self._keep(remote(self.cluster, suite, t, n, **settings))

    def _keep(self, started: tuple[Service, Client]) -> tuple[Service, Client]:
        self.services.append(started[0])
        return started


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    world = World(tmp_path)
    yield world
    for service in world.services:
        if service.process and service.process.process.poll() is None:
            service.stop(signal.SIGKILL)
    world.cluster.close()
