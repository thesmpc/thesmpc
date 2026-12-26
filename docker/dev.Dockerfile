# Build and test image. It is not published.
# Alpine gives a native musl toolchain, so release binaries are static without a cross compiler.
FROM rust:1.99.1-alpine3.24

RUN apk add --no-cache \
    bash build-base clang cmake git linux-headers openssl perl python3 py3-pip strace \
 && rustup component add clippy rustfmt \
 && rustup toolchain install 1.89.0 --profile minimal \
 && cargo install --locked --root /usr/local cargo-audit \
 && python3 -m venv /opt/py \
 && /opt/py/bin/pip install --no-cache-dir \
    cryptography==51.0.1 mcp==2.4.1 mypy==2.5.0 pytest==9.2.0 pytest-xdist==3.9.0 rfc8785==0.1.4 ruff==0.17.8

ENV PATH="/opt/py/bin:${PATH}" CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
WORKDIR /src
