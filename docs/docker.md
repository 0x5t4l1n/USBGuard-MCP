# Running USBGuard-MCP in a container

Image: `ghcr.io/0x5t4l1n/usbguard-mcp` (tags `0.1.0` and `latest`; the tag always equals the PyPI version).
It is the same Python package as on PyPI, built from this repository with the dependency versions and hashes
pinned in `uv.lock`. It speaks MCP over **STDIO only**: no port is opened, nothing is published.

## What is in the image

- Alpine, Python 3.13, the `usbguard` **client** (same 1.1.4 line as the host daemon). The USBGuard daemon, the
  rule parser and the D-Bus bridge are deleted from the image; `apk` and `pip` are removed.
- Runs as user `10001` by default. No shell entrypoint (`ENTRYPOINT ["usbguard-mcp"]`).
- OCI labels link it to this repository (`org.opencontainers.image.source`).
- Scanned with Trivy in CI and before every publish (fixable HIGH/CRITICAL findings, secrets, misconfiguration
  fail the build). Releases carry SBOM and provenance attestations.

## 1. Try it without any hardware (mock mode)

```bash
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges ghcr.io/0x5t4l1n/usbguard-mcp:0.1.0 --mock
```

Mock data is synthetic and every response says so. The mock backend is used only when you pass `--mock`
(or `USBGUARD_MCP_BACKEND=mock`); it is never a fallback.

## 2. Connect to the real USBGuard daemon

Read the next section first: this needs two host namespaces to be shared.

```bash
# one-time, on the host: a read-only IPC identity for the user the container will run as
sudo usbguard add-user "$USER" --devices=list,listen --policy=list

docker run --rm -i \
  --network host --ipc host \
  --user "$(id -u):$(id -g)" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 64 --memory 256m \
  ghcr.io/0x5t4l1n/usbguard-mcp:0.1.0
```

Check it with the `check_permissions` and `health_check` tools, or
`python scripts/smoke_live.py docker run --rm -i --network host --ipc host --user "$(id -u):$(id -g)" IMAGE`
(prints counts only, never device identifiers).

MCP client configuration (Claude Code, Codex, OpenCode and others accept the same command form):

```json
{
  "mcpServers": {
    "usbguard": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--network", "host", "--ipc", "host",
               "--user", "1000:1000", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "ghcr.io/0x5t4l1n/usbguard-mcp:0.1.0"]
    }
  }
}
```

Replace `1000:1000` with the output of `id -u` and `id -g` for the user that has the IPC ACL entry.

## Why a mounted socket is not the answer, and what is

USBGuard's IPC does **not** use a socket file. The daemon listens on an **abstract** UNIX socket (`@usbguard`),
which belongs to the host *network namespace*, and passes its ring buffers through `/dev/shm`, which belongs to the
host *IPC namespace*. So there is nothing to bind-mount, and a container with its own namespaces cannot connect
(verified: with default namespaces the server reports `DAEMON_UNAVAILABLE`; with `--network host` alone the
connection fails because `/dev/shm` differs).

Authorization is a separate step and is the real security boundary. The daemon identifies the caller by the
**numeric UID** on the connection (`SO_PEERCRED`) and checks it against its IPC ACL
(`/etc/usbguard/IPCAccessControl.d/`, readable only by root). Sharing the namespaces only makes the daemon
*reachable*; it grants nothing. Verified with this image: the ACL user is served, UID `65534` and UID `10001`
(not in the ACL) get `PERMISSION_DENIED`. The ACL above grants only `Devices=list,listen` and `Policy=list`, so
even a fully compromised container cannot allow, block, reject or remove anything. Never grant `modify`, and
never use the legacy `IPCAllowedUsers`/`IPCAllowedGroups` options (they grant full access).

## Security requirements and honest limitations

Required: a non-root `--user` that matches an ACL entry; `--cap-drop ALL`; `no-new-privileges`; read-only root
filesystem. Never use `--privileged`, never mount the Docker socket, never mount host directories.

Limitations you accept when connecting to the real daemon:

- `--network host` gives the process the host's network namespace (loopback services, abstract sockets). The server
  has no network code and opens no socket, but a compromised dependency would see the host network.
- `--ipc host` exposes the host's `/dev/shm` and SysV IPC to the container user. The container can touch only what
  that UID may touch. **Use a dedicated low-privilege UID** (for example a system user with no login and no other
  processes, added with `usbguard add-user`) rather than your login user, so this exposure is as small as possible.
  The verified path in `docs/validation.md` used the login user; the dedicated-UID setup uses the same mechanism
  but was not separately tested.
- The container is therefore a hardening layer for the Python process, not a sandbox for the daemon connection.
  If you cannot accept these namespace shares, use `uvx usbguard-mcp` on the host, or stay on `--mock`.
- Rootless Podman and user-namespace remapping change the UID the daemon sees, so the ACL will not match unless the
  UID is preserved (for example `--userns=keep-id` in Podman). Not tested.
- Linux amd64 only. The USBGuard version in the image must be compatible with the daemon's IPC protocol; the image
  ships the 1.1.4 client and was tested against a 1.1.4 daemon only.
- Read-only behavior is enforced by the server (its command allow-list has no write operation) *and* by the daemon
  ACL; the container flags are defense in depth.

## Build locally

```bash
docker build -t usbguard-mcp:dev .
```

Publishing is done by `.github/workflows/docker-publish.yml` (on release, or manually for an existing version),
using only the repository `GITHUB_TOKEN` with `packages: write`.
