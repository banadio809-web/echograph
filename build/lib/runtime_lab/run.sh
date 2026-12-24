#!/bin/sh
set -eu

slug="${WP_AUDIT_PLUGIN_SLUG:?}"
plugin_file="${WP_AUDIT_PLUGIN_FILE:?}"

mkdir -p /var/www/html /var/www/html/wp-content/plugins /var/www/html/wp-content/mu-plugins
cp -a /usr/src/wordpress/. /var/www/html/
ln -s /lab/plugin "/var/www/html/wp-content/plugins/${slug}"
cp /lab/auditor-tracer.php /var/www/html/wp-content/mu-plugins/wp-audit-lab-tracer.php
cd /var/www/html

wp config create \
  --dbname="${WORDPRESS_DB_NAME}" \
  --dbuser="${WORDPRESS_DB_USER}" \
  --dbpass="${WORDPRESS_DB_PASSWORD}" \
  --dbhost="${WORDPRESS_DB_HOST}" \
  --skip-check \
  --quiet
wp config set WP_AUDIT_TRACE_OUTPUT "'/trace/trace.json'" --raw --quiet

attempt=0
until wp db check --quiet; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    exit 20
  fi
  sleep 1
done

wp core install \
  --url="http://wp-audit.invalid" \
  --title="Disposable wp-audit lab" \
  --admin_user="wp_audit_lab_admin" \
  --admin_password="${WP_AUDIT_ADMIN_PASSWORD}" \
  --admin_email="lab@example.invalid" \
  --skip-email \
  --quiet
wp plugin activate "${slug}/${plugin_file}" --quiet
wp eval 'do_action("wp_loaded"); do_action("rest_api_init");' --quiet