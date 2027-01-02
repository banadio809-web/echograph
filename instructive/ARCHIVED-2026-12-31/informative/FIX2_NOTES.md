# EchoGraph Phase 7 fix 2: uopz.exit

Root cause: sandbox image installs uopz; `uopz.exit` defaults to 0,
making exit/die no-ops. Guards resumed, authz-safe falsely confirmed.

## Apply (repo root)
    py runtime_lab\echograph\patch_uopz_exit.py
    php -l runtime_lab\echograph\agent.php
    py -m unittest discover -s tests -p "test_echograph_*.py" -v

## Rebuild sandbox (Dockerfile changed)
    cd runtime_lab\echograph
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-authz-safe.yml build wordpress
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-authz-safe.yml up -d --force-recreate
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-authz-safe.yml exec wordpress php -i | Select-String 'uopz.exit'
    cd ..\..

Expect `uopz.exit => 1 => 1`.

## Rerun pair
Rerun the authz-safe differential exactly as before. Expect
refuted_candidate / guard_effective: admin writes; subscriber valid
nonce gets forbidden only; absent/invalid nonce gets -1 only; no
saved body, no trailing 0, no state effect for blocked attempts.
Then authz-vuln override + rerun: expect confirmed_candidate /
missing_capability_and_nonce, subscriber writes in all nonce modes,
anonymous blocked, no trailing 0.

Note: every earlier fixture result was collected with die disabled.
SQLi/XSS confirmations stand (sink oracles, not guard termination),
but any guard_effective/refuted verdict from before this fix should
be rerun before being trusted.
