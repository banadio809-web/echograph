.PHONY: install test build analyze-example

install:
	cd php-engine && composer install

test:
	cd php-engine && vendor/bin/phpunit

build:
	mkdir -p bin && cd orchestrator && go build -o ../bin/orchestrator ./cmd/orchestrator

analyze-example:
	php php-engine/bin/analyze.php --plugin-dir=php-engine/tests/fixtures/vuln-is-admin-only --slug=vuln-is-admin-only
