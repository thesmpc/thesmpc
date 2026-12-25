# Both programs are static, so the image contains only them and an empty directory with the right owner.
FROM alpine:3.24 AS base
RUN install -d -m 700 -o 65532 -g 65532 /data

FROM scratch
COPY --from=base --chown=65532:65532 /data /data
COPY smpc-signer smpc-coordinator /
USER 65532:65532
