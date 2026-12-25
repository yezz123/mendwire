# The image of Opengrep, which offers programs but no image. Docker downloads the
# program and checks it, and Mendwire runs what comes out. To take a newer
# version, change it here together with both checksums, which are the digests of
# the files at https://github.com/opengrep/opengrep/releases, and run
# `make test-rules`.
ARG TARGETARCH

FROM scratch AS amd64
ADD --checksum=sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 --chmod=755 https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 /opengrep

FROM scratch AS arm64
ADD --checksum=sha256:135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca --chmod=755 https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64 /opengrep

# hadolint ignore=DL3006
FROM ${TARGETARCH}
ENTRYPOINT ["/opengrep"]
