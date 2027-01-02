#!/bin/sh
# EchoGraph sandbox seed (EG-202). Sandbox only credentials.
set -eu
cd /var/www/html
if ! wp core is-installed --allow-root 2>/dev/null; then
  wp core install --allow-root \
    --url=http://127.0.0.1:8080 \
    --title="EchoGraph Sandbox" \
    --admin_user=eg_administrator \
    --admin_password=eg-sandbox-only \
    --admin_email=eg_administrator@sandbox.local
fi
for role in editor author contributor subscriber; do
  wp user create "eg_${role}" "eg_${role}@sandbox.local" \
    --role="${role}" --user_pass=eg-sandbox-only --allow-root \
    2>/dev/null || true
done
wp option update blogname "EchoGraph Sandbox" --allow-root
wp option update eg_fixture_notice_message "seed notice" --allow-root
wp option update permalink_structure "/%postname%/" --allow-root
wp post create --allow-root --post_title="EchoGraph seed post one" \
  --post_status=publish --post_author=eg_administrator >/dev/null
wp post create --allow-root --post_title="EchoGraph seed draft" \
  --post_status=draft --post_author=eg_author >/dev/null
echo "seed complete"
