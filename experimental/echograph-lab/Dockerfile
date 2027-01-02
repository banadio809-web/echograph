FROM wordpress:php8.3-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        default-mysql-client less curl unzip \
    && rm -rf /var/lib/apt/lists/*

RUN pecl install uopz pcov \
    && docker-php-ext-enable uopz pcov

RUN curl -fsSL -o /usr/local/bin/wp \
        https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar \
    && chmod +x /usr/local/bin/wp

# Sandbox only image. No production secrets, no egress by design
# in compose: the WordPress port binds to localhost only.

# uopz.exit defaults to 0, which makes exit/die no-ops and lets
# guarded code fall through. EchoGraph requires real termination.
RUN echo 'uopz.exit=1' > /usr/local/etc/php/conf.d/echograph-uopz-exit.ini
