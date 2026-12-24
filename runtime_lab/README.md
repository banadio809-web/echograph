# Opt-in WordPress runtime observation lab

This package is separate from all static Cog operations. It executes the
explicitly selected local plugin during WordPress bootstrap/activation inside
a disposable Docker Compose project; it is not included in `run_audit`, the CLI
audit sequence, or stage-level Cog tools.

Before enabling the `wp_audit_runtime_lab_trace` MCP tool, the operator must:

1. Use a local MCP server with a local Docker Engine context (`npipe://` or
   `unix://`); remote Docker contexts are rejected.
2. Set `WP_AUDIT_RUNTIME_LAB_ENABLED=1` in the MCP host environment and keep
   plugin and output paths inside `WP_AUDIT_ALLOWED_ROOTS`.
3. Have the chosen WordPress CLI and MariaDB images already present locally and
   supply their exact `@sha256:` digest references. The lab never pulls images.
4. Select an extracted local plugin directory and its PHP entry file, choose an
   empty output directory, and explicitly pass `confirm_execution=true`.

The runner validates the normalized Compose model before startup and inspects
the running containers and network before it executes the lab script. The
containers use an internal-only network, no published ports, read-only root
filesystems, read-only plugin source, bounded memory/CPU/process counts, dropped
capabilities, disabled PHP network/process functions, and disposable tmpfs
WordPress/database state. Runtime traces are capped at 1 MiB and written only
to the single selected trace file. The result is untrusted: plugin code can
influence runtime observations, and a quiet trace never means safe.

Docker containers share the host kernel and are not a substitute for a
disposable VM when analyzing high-risk samples. Use only a local disposable
fixture/plugin, never a production site or production data. If a local image,
container restriction, mount, or no-egress network cannot be verified, the
runner refuses to proceed. Do not mount the host Docker socket into the harness
container.