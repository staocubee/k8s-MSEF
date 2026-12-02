# Second Layer 1 test image: a SUPPORTED Ubuntu release (22.04, jammy), so that
# ground-truth stratum A (fix available in the release's standard repositories and
# not installed) is not empty. The bionic image in ../vulnerable-image is unchanged
# and remains the image for stratum B. Decided 2026-12-02 (READINESS.md).
#
# Reproducible package set:
#   - the base image is pinned by digest (tag jammy-20230301);
#   - every package comes from snapshot.ubuntu.com at 2023-03-01T00:00:00Z, so the
#     installed versions do not move when the archive is updated.
# The base image contains no CA certificates and the snapshot service is https only,
# so apt is told not to verify the TLS peer. Package integrity does not rest on TLS:
# apt verifies the signed InRelease files with the archive keyring that is part of
# the pinned base image. Check-Valid-Until is disabled because a dated snapshot's
# Release files are, by design, past their Valid-Until date.
# No pip packages are installed (unlike the bionic image): PyPI is not pinned by the
# snapshot, and the ground truth is derived from the dpkg database only.
FROM docker.io/library/ubuntu@sha256:2adf22367284330af9f832ffefb717c78239f6251d9d0f58de50b86229ed1427

RUN printf '%s\n' \
        'deb https://snapshot.ubuntu.com/ubuntu/20230301T000000Z jammy main restricted universe' \
        'deb https://snapshot.ubuntu.com/ubuntu/20230301T000000Z jammy-updates main restricted universe' \
        'deb https://snapshot.ubuntu.com/ubuntu/20230301T000000Z jammy-security main restricted universe' \
        > /etc/apt/sources.list && \
    apt-get -o Acquire::https::Verify-Peer=false -o Acquire::Check-Valid-Until=false update && \
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::https::Verify-Peer=false install -y \
        openssl \
        curl \
        wget \
        sudo \
        vim \
        python3 \
        python3-pip

CMD ["bash"]
