"""Fixtures of the black-box suite."""

from __future__ import annotations

import fcntl
import shutil
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from harness import Cluster

# The client SDK is not installed. The tests use its source.
sys.path.insert(0, str(Path(__file__).parents[2] / "python"))


@pytest.fixture
def new_cluster(tmp_path: Path) -> Iterator[Callable[..., Cluster]]:
    clusters: list[Cluster] = []

    def create(binary: str = "smpc-signer") -> Cluster:
        directory = tmp_path / f"cluster-{len(clusters)}"
        directory.mkdir()
        clusters.append(Cluster(directory, binary))
        return clusters[-1]

    yield create
    for cluster in clusters:
        cluster.close()


@pytest.fixture
def small() -> Iterator[Path]:
    """Lend a small file system that a test can fill to one test at a time."""
    place = Path("/small")
    with (place / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield place
        shutil.rmtree(place / "data", ignore_errors=True)
        (place / "fill").unlink(missing_ok=True)


@pytest.fixture
def cluster(new_cluster: Callable[..., Cluster]) -> Cluster:
    return new_cluster()
