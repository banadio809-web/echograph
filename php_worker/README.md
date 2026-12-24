# Optional PHP AST worker

This package is an optional, per-plugin static analysis subprocess. It parses
PHP source using the pinned `nikic/php-parser` dependency and never includes,
boots, installs, or executes plugin files or plugin-controlled configuration.
Python/Cog 4 remains the orchestrator and deterministic gate authority; worker
findings are candidates only.

Install the isolated dependency once from this directory with
`composer install --no-interaction`. The core Python package does not require
PHP, Composer, or this dependency. To opt in, use `--run-php-worker` with the
CLI or enable `run_php_worker` in the Cog 4 MCP operation.

The JSON request and response are versioned in `contract/`. The worker records
its capabilities, dependency version, citations, and pass coverage. Current
support includes PHP AST parsing, literal/constant hook and REST registrations,
literal filter bridges, a narrow early-exit guard subset, direct and simple
intra-function taint propagation, selected sink arguments, and source-line
citations. Dynamic callable factories, complete CFG/dominator analysis,
interprocedural summaries, general global/object flow, and mixed-template HTML
context analysis remain incomplete. Unsupported or unresolved constructs are
never evidence that a finding is safe.

The Python adapter enforces a 45-second timeout, a 384 MiB PHP memory limit,
source-size/file limits, `open_basedir`, disabled network URL access, and
disabled process-execution functions. Worker output is schema/version checked
and each cited relative source location is revalidated by Python before it is
accepted into Cog 4.