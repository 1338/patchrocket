FROM composer:2 AS composer
FROM php:8.2-cli
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git unzip golang-go gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
WORKDIR /tools
COPY tools/composer.json tools/composer.lock ./
RUN set -eu; \
    for attempt in 1 2 3; do \
        if COMPOSER_MAX_PARALLEL_HTTP=4 composer install --no-interaction --prefer-dist --no-plugins --no-scripts --no-progress; then \
            exit 0; \
        fi; \
        if [ "$attempt" -eq 3 ]; then exit 1; fi; \
        printf 'Composer tools install failed on attempt %s. Retrying.\n' "$attempt" >&2; \
        sleep "$((attempt * 5))"; \
    done
ENTRYPOINT []
