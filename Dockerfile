# driftsniff CE container image.
#
# Stage one downloads wheels for the hash-locked requirements (--require-hashes, binary wheels
# only, so no compiler is needed). Stage two upgrades the Debian packages that have security fixes
# and installs only those wheels. The final stage copies that file system as a single layer, so
# the upgraded packages are not stored a second time on top of the base layer.
# No credential is baked in: the master key and the database live on the /keys and /data volumes.

FROM python:3.12-slim-bookworm AS wheels

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY requirements.txt ./
RUN python -m pip wheel \
        --require-hashes \
        --only-binary=:all: \
        --no-deps \
        --wheel-dir /wheels \
        --requirement requirements.txt


FROM python:3.12-slim-bookworm AS system

# Pick up the Debian security fixes the base layer may be older than: the OpenSSL libraries
# (CVE-2026-84782, fixed in 3.0.22-1~deb12u2), Linux-PAM (CVE-2025-6020, fixed in
# 1.5.2-6+deb12u3), zstd (CVE-2026-124851, fixed in 1.5.4+dfsg2-5+deb12u1), glibc
# (CVE-2026-136270, fixed in 2.36-9+deb12u15), util-linux (CVE-2026-53613, fixed in
# 2.38.1-5+deb12u4), zlib (CVE-2026-85091, fixed in 1:1.2.13.dfsg-1+deb12u1) and shadow-utils
# (CVE-2026-150246, fixed in 1:4.13.1+dfsg1-0+deb12u1). Only these packages are upgraded, no
# package is added, and the apt lists are removed so the image carries no package index.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade libssl3 openssl \
        libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 \
        libc6 libc-bin \
        bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra \
        zlib1g login passwd \
    && rm -rf /var/lib/apt/lists/*

# Install only the locked wheels (no index access, hashes enforced), then drop pip itself. The
# licences of the installed packages are written to /licenses/THIRD_PARTY_NOTICES from the lock
# and the installed metadata (scripts/gen_notices.py); the scripts are not copied into the image.
RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels \
    --mount=type=bind,source=requirements.txt,target=/requirements.txt \
    --mount=type=bind,source=scripts,target=/build-scripts \
    python -m pip install \
        --no-index \
        --find-links /wheels \
        --require-hashes \
        --no-deps \
        --no-cache-dir \
        --requirement /requirements.txt \
    && python -m pip uninstall --yes pip \
    && install --directory --mode 0755 /licenses \
    && PYTHONDONTWRITEBYTECODE=1 python /build-scripts/gen_notices.py \
        --output /licenses/THIRD_PARTY_NOTICES /requirements.txt /no-development-lock


FROM scratch AS runtime

COPY --from=system / /

ARG SOURCE_SHA=unknown
# The package version (src/driftsniff/__init__.py); CI passes it, a local build says unknown.
ARG VERSION=unknown

LABEL org.opencontainers.image.title="driftsniff" \
      org.opencontainers.image.source="https://github.com/Theriark/driftsniff-ce" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.revision="${SOURCE_SHA}" \
      org.opencontainers.image.version="${VERSION}"

# FROM scratch keeps no configuration of the base image, so its PATH and LANG are set again. The
# build commit is public information; /healthz reports it so a release can verify the runtime.
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    DRIFTSNIFF_COMMIT=${SOURCE_SHA}

# Fixed ids so volume ownership is the same on every host. /keys and /data are the only
# writable places besides the /tmp tmpfs; the root file system is run read-only.
RUN groupadd --gid 10001 driftsniff \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin driftsniff \
    && install --directory --owner 10001 --group 10001 --mode 0700 /data /keys

WORKDIR /app
COPY src /app/src
COPY LICENSE /licenses/driftsniff-LICENSE

USER 10001:10001
VOLUME ["/data", "/keys"]
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-m", "driftsniff", "healthcheck"]

ENTRYPOINT ["python", "-m", "driftsniff", "serve"]
