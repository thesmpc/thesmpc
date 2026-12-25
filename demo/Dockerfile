# The programs and the application of the demo. demo/run.sh builds this image from the root of the repository.
# docs/quickstart.md takes only the programs out of it, with the target `programs`.
FROM rust:1.99.1-alpine3.24 AS build
RUN apk add --no-cache build-base clang cmake git linux-headers perl
WORKDIR /src
COPY . .
# The profile `fast` needs less time to compile. A release uses other settings.
RUN cargo build --locked --profile fast -p smpc-signer -p smpc-coordinator -p smpc-tools

FROM scratch AS programs
COPY --from=build /src/target/fast/smpc-signer /src/target/fast/smpc-coordinator /src/target/fast/smpc-verify \
  /src/target/fast/smpc-approve /src/target/fast/smpc-coordinate /

FROM python:3.14-alpine3.24
RUN pip install --no-cache-dir --root-user-action=ignore cryptography==51.0.1
COPY --from=programs / /usr/local/bin/
COPY python/thesmpc /demo/thesmpc
COPY demo/*.py /demo/
ENV PYTHONPATH=/demo PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
