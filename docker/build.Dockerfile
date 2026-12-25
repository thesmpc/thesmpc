# The image that builds a release. The base image has a fixed digest, and it contains the compiler.
# scripts/release.sh writes the versions of the other packages into the release, because they can change.
FROM rust:1.99.1-alpine3.24@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383

RUN apk add --no-cache build-base clang cmake git linux-headers perl python3 py3-pip \
 && python3 -m venv /opt/py \
 && /opt/py/bin/pip install --no-cache-dir setuptools==84.2.1

ENV PATH="/opt/py/bin:${PATH}" CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
