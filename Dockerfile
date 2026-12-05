# syntax=docker/dockerfile:1
# USBGuard-MCP container image. Read-only MCP server over STDIO; no ports, no daemon, no shell entrypoint.
ARG PYTHON_IMAGE=python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN pip install --no-cache-dir "uv==0.11.*" && python -m venv /opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# Dependencies come from uv.lock with hashes; the project itself is installed without resolving anything.
RUN uv export --frozen --no-dev --no-emit-project --hashes -o /tmp/requirements.txt \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && /opt/venv/bin/pip install --no-cache-dir --no-deps . \
 && /opt/venv/bin/pip uninstall -y pip

FROM ${PYTHON_IMAGE}
ARG VERSION=0.1.0
ARG REVISION=unknown
ARG CREATED=unknown
LABEL org.opencontainers.image.title="USBGuard-MCP" \
      org.opencontainers.image.description="Read-only MCP server for Linux USB security (USBGuard). STDIO only." \
      org.opencontainers.image.url="https://github.com/0x5t4l1n/USBGuard-MCP" \
      org.opencontainers.image.source="https://github.com/0x5t4l1n/USBGuard-MCP" \
      org.opencontainers.image.documentation="https://github.com/0x5t4l1n/USBGuard-MCP/blob/main/docs/docker.md" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="0x5t4l1n" \
      org.opencontainers.image.vendor="0x5t4l1n" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"
# Only the usbguard client is kept. The daemon, rule tooling and D-Bus bridge are removed so the image can neither
# enforce policy nor change it; the server also never issues anything but list-devices, list-rules, watch and --version.
RUN apk upgrade --no-cache && apk add --no-cache usbguard \
 && rm -f /usr/sbin/usbguard-daemon /usr/bin/usbguard-rule-parser /usr/bin/usbguard-dbus /usr/sbin/usbguard-dbus \
 && rm -rf /etc/usbguard /etc/apk /var/cache/apk /sbin/apk /usr/bin/pip* /usr/local/bin/pip* /usr/local/lib/python3*/site-packages/pip* /usr/local/lib/python3*/ensurepip \
 && addgroup -g 10001 -S usbguardmcp && adduser -u 10001 -S -D -H -s /sbin/nologin -G usbguardmcp usbguardmcp
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["usbguard-mcp"]
