#!/usr/bin/env bash
set -euo pipefail

STORAGE_DIR="/var/www/html/storage"

# Ensure all local runtime storage subdirectories exist (especially when mounting a fresh Docker volume)
mkdir -p \
    "${STORAGE_DIR}/bans" \
    "${STORAGE_DIR}/cache/analytics" \
    "${STORAGE_DIR}/cache/apikeys" \
    "${STORAGE_DIR}/cache/geoip" \
    "${STORAGE_DIR}/cache/schemas" \
    "${STORAGE_DIR}/cache/users" \
    "${STORAGE_DIR}/challenges" \
    "${STORAGE_DIR}/logs" \
    "${STORAGE_DIR}/ratelimit" \
    "${STORAGE_DIR}/revoked" \
    "${STORAGE_DIR}/usage"

if [ ! -f "${STORAGE_DIR}/.htaccess" ]; then
    printf "Require all denied\n" > "${STORAGE_DIR}/.htaccess"
fi

chown -R www-data:www-data "${STORAGE_DIR}"
chmod -R u+rwX,g+rwX "${STORAGE_DIR}"

# Automatically ensure MongoDB indexes on startup (idempotent, bounded retry while MongoDB boots)
AUTO_INIT="${AUTO_INIT_INDEXES:-true}"
if [ "${AUTO_INIT}" = "true" ] || [ "${AUTO_INIT}" = "1" ]; then
    if [ -n "${MONGODB_URI:-}" ] || [ -f "/var/www/html/config.inc.php" ] || [ -f "/var/www/html/.env" ]; then
        echo "[entrypoint] Ensuring MongoDB indexes..."
        ok=0
        for attempt in $(seq 1 15); do
            if php /var/www/html/scripts/init_indexes.php; then
                ok=1
                break
            fi
            echo "[entrypoint] Waiting for MongoDB (attempt ${attempt}/15)..."
            sleep 2
        done
        if [ "${ok}" -ne 1 ]; then
            echo "[entrypoint] WARNING: Could not initialize MongoDB indexes after 15 attempts. Continuing startup..." >&2
        fi
    fi
fi

exec "$@"
