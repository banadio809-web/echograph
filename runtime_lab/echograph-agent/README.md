# EchoGraph PHP agent (Phase 2 placeholder)

Lives beside runtime_lab/mu-plugin/auditor-tracer.php, which is the
existing tracer this agent extends or replaces. Do not create a new
top-level php-bridge folder: the repo already has
cog3_graph/php_bridge/ for static parsing and php_worker/ for the
slicing worker. Runtime instrumentation belongs in runtime_lab/.
