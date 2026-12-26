# One machine of docs/production.md: Debian 13 with systemd and a software TPM. scripts/production.py builds it.
FROM debian:trixie-slim
RUN apt-get -qq update && apt-get -qq install -y --no-install-recommends systemd systemd-sysv openssl python3-venv \
    swtpm libtss2-esys-3.0.2-0t64 libtss2-mu-4.0.1-0t64 libtss2-rc0t64 libtss2-tcti-swtpm0t64 >/dev/null \
 && useradd --create-home --shell /bin/bash person
# The machines have no internet, so pip takes the libraries of the client from this directory.
RUN python3 -m venv /tmp/venv && /tmp/venv/bin/pip download -q -d /wheels cryptography==51.0.1 && rm -r /tmp/venv
COPY tpm.service /etc/systemd/system/
# systemd and its tools use this TPM in the place of /dev/tpmrm0.
ENV SYSTEMD_TPM2_DEVICE=swtpm:host=127.0.0.1,port=2321
RUN systemctl enable -q tpm.service && mkdir /etc/systemd/system.conf.d \
 && printf '[Manager]\nDefaultEnvironment=%s\n' "SYSTEMD_TPM2_DEVICE=$SYSTEMD_TPM2_DEVICE" > /etc/systemd/system.conf.d/tpm.conf
CMD ["/sbin/init"]
