#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="${1:-/media/sf_Diplom}"
SOURCE_DIR="$PROJECT_ROOT/resource-gateway"
TLS_DIR="/etc/password-manager-gateway/tls"
CONNECTOR_DIRECTORY="/etc/password-manager-gateway/connectors.d"

test -f "$SOURCE_DIR/pki/server-cert.pem"
test -f "$SOURCE_DIR/pki/server-key.pem"
test -f "$SOURCE_DIR/pki/ca-cert.pem"
test -f "$SOURCE_DIR/nginx-password-manager.conf"

apt-get update
apt-get install -y nginx
install -d -m 0750 -o root -g www-data "$TLS_DIR"
install -d -m 0750 -o root -g root "$CONNECTOR_DIRECTORY"
install -m 0644 -o root -g root "$SOURCE_DIR/pki/server-cert.pem" "$TLS_DIR/server-cert.pem"
install -m 0640 -o root -g www-data "$SOURCE_DIR/pki/server-key.pem" "$TLS_DIR/server-key.pem"
install -m 0644 -o root -g root "$SOURCE_DIR/pki/ca-cert.pem" "$TLS_DIR/ca-cert.pem"
install -m 0644 -o root -g root "$SOURCE_DIR/nginx-password-manager.conf" /etc/nginx/sites-available/password-manager-gateway.conf
ln -sfn /etc/nginx/sites-available/password-manager-gateway.conf /etc/nginx/sites-enabled/password-manager-gateway.conf
nginx -t
systemctl restart nginx

echo 'Resource gateway is listening on 8443 and requires the backend client certificate.'
