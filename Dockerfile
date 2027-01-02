FROM python:3.12-slim-bookworm

ARG INSTALL_PSALM=0
ARG INSTALL_OPENGREP=0
ARG INSTALL_PHP_WORKER=0
ARG OPENGREP_VERSION=1.16.5

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WP_AUDIT_ALLOWED_ROOTS=/plugins,/out,/cache,/app

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        unzip \
        php-cli \
        php-mbstring \
        php-xml \
        php-curl \
        php-zip \
        composer \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md ./
COPY cog1_intake ./cog1_intake
COPY cog2_eligibility ./cog2_eligibility
COPY cog3_graph ./cog3_graph
COPY cog4_gates ./cog4_gates
COPY cog5_agent ./cog5_agent
COPY cog6_export ./cog6_export
COPY php_worker ./php_worker
COPY runtime_lab ./runtime_lab
COPY npm_leg ./npm_leg
COPY policies ./policies
COPY schema ./schema
COPY wp_audit_harness ./wp_audit_harness

# Install the harness package (jsonschema is a core dependency)
RUN pip install --no-cache-dir -e .

# Install Cog 3 nikic/php-parser-5 AST bridge dependencies if composer.json exists
RUN if [ -f cog3_graph/php_bridge/composer.json ]; then \
        cd cog3_graph/php_bridge && composer install --no-dev --no-interaction --prefer-dist; \
    fi

# Optional bounded PHP AST worker dependencies for Cog 4 (--run-php-worker)
RUN if [ "$INSTALL_PHP_WORKER" = "1" ]; then \
        composer install --working-dir=/app/php_worker --no-dev --no-interaction --prefer-dist; \
    fi

# Optional: Psalm static/taint analyzer for Cog 4 (--run-psalm)
# Install under /opt/composer so the non-root auditor user can execute it.
RUN if [ "$INSTALL_PSALM" = "1" ]; then \
        mkdir -p /opt/composer && \
        COMPOSER_HOME=/opt/composer composer global require --no-interaction vimeo/psalm:^7.0 && \
        chmod -R a+rX /opt/composer && \
        ln -sf /opt/composer/vendor/bin/psalm /usr/local/bin/psalm; \
    fi

# Optional: OpenGrep binary for Cog 4 (--run-opengrep)
RUN if [ "$INSTALL_OPENGREP" = "1" ]; then \
        set -eu; \
        ARCH="$(dpkg --print-architecture)"; \
        case "$ARCH" in \
            amd64) OG_ARCH="x86_64" ;; \
            arm64) OG_ARCH="aarch64" ;; \
            *) echo "OpenGrep is not supported for architecture: $ARCH" >&2; exit 1 ;; \
        esac; \
        curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${OG_ARCH}" \
            -o /usr/local/bin/opengrep; \
        chmod 0755 /usr/local/bin/opengrep; \
        /usr/local/bin/opengrep --version; \
    fi

RUN mkdir -p /plugins /out /cache && \
    useradd -m -u 1000 auditor && \
    chown -R auditor:auditor /app /out /cache

USER auditor

ENTRYPOINT ["python3", "-m", "wp_audit_harness"]
CMD ["--help"]
