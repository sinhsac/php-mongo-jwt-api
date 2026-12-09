# ==============================================================================
# Stage 1: Install Composer dependencies & generate authoritative classmap
# ==============================================================================
FROM composer:2 AS vendor

WORKDIR /app

COPY composer.json composer.lock ./
RUN composer install \
    --no-dev \
    --prefer-dist \
    --no-interaction \
    --no-progress \
    --no-autoloader

COPY src/ ./src/
RUN composer dump-autoload --no-dev --optimize --classmap-authoritative

# ==============================================================================
# Stage 2: Production PHP 8.3 + Apache Runtime (multi-arch: amd64 / arm64)
# ==============================================================================
FROM php:8.3-apache-bookworm AS runtime

LABEL org.opencontainers.image.title="PHP MongoDB JWT API" \
      org.opencontainers.image.description="Dynamic REST API Platform & BaaS with PHP 8.3, MongoDB, JWT Auth, Anti-DDoS Shield & Dashboard UI" \
      org.opencontainers.image.source="https://github.com/sinhsac/php-mongo-jwt-api" \
      org.opencontainers.image.licenses="MIT"

# System runtime packages:
# - fonts-dejavu-core: TrueType font for GD PNG CAPTCHA (SpamGuard)
# - curl: container healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Install required PHP extensions (pin ext-mongodb 1.21.x for mongodb/mongodb ^1.19)
COPY --from=mlocati/php-extension-installer:2 /usr/bin/install-php-extensions /usr/local/bin/
RUN install-php-extensions \
        mongodb-1.21.16 \
        gd \
        opcache \
    && rm -f /usr/local/bin/install-php-extensions

# Enable required Apache modules & apply hardened vhost / PHP ini
RUN a2enmod rewrite headers deflate remoteip

COPY docker/apache-vhost.conf /etc/apache2/sites-available/000-default.conf
COPY docker/apache-security.conf /etc/apache2/conf-available/security-hardening.conf
COPY docker/php.ini /usr/local/etc/php/conf.d/99-production.ini
RUN a2enconf security-hardening

WORKDIR /var/www/html

# Copy application source & pre-built vendor directory
COPY --from=vendor /app/vendor ./vendor
COPY composer.json composer.lock openapi.yaml config.inc.php.example LICENSE README.md ./
COPY public/ ./public/
COPY src/ ./src/
COPY scripts/ ./scripts/

# Prepare local runtime storage directories (mounted as a persistent volume in Compose)
RUN mkdir -p \
        storage/bans \
        storage/cache/analytics \
        storage/cache/apikeys \
        storage/cache/geoip \
        storage/cache/schemas \
        storage/cache/users \
        storage/challenges \
        storage/logs \
        storage/ratelimit \
        storage/revoked \
        storage/usage \
    && printf "Require all denied\n" > storage/.htaccess \
    && chown -R www-data:www-data /var/www/html/storage

COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1/health || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["apache2-foreground"]
