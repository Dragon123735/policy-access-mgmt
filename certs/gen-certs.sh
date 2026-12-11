#!/bin/sh
# Generates a throwaway DEV certificate authority plus:
#   opa.crt/opa.key      server cert for OPA        (SAN: opa, opa-sandbox, localhost)
#   client.crt/client.key client cert for the app    (CN: pac-app)
# Used by the `certs` init service in docker-compose.yml, or run by hand:  ./certs/gen-certs.sh ./certs/out
#
# DEV ONLY. Keys are written world-readable because the OPA and app containers run as different
# non-root users and share them through a volume. In production use short-lived certificates from
# a real CA (cert-manager / AWS Private CA / SPIFFE) and per-service key permissions.
set -eu

OUT="${1:-/certs}"
mkdir -p "$OUT"
cd "$OUT"

# Certs from an older version (before the sandbox OPA existed) lack the opa-sandbox name: regenerate them.
if [ -f ca.crt ] && [ -f opa.crt ] && [ -f client.crt ] && openssl x509 -in opa.crt -noout -ext subjectAltName 2>/dev/null | grep -q "opa-sandbox"; then
  echo "certs already present in $OUT - leaving them alone (delete the volume to rotate)"
  exit 0
fi

DAYS=825

# --- CA -----------------------------------------------------------------------------------
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -x509 -new -nodes -key ca.key -sha256 -days "$DAYS" -subj "/CN=pac-dev-ca" -out ca.crt

# --- OPA server cert ----------------------------------------------------------------------
openssl genrsa -out opa.key 2048 2>/dev/null
openssl req -new -key opa.key -subj "/CN=opa" -out opa.csr
cat > opa.ext <<EOF
subjectAltName = DNS:opa, DNS:opa-sandbox, DNS:localhost, IP:127.0.0.1
extendedKeyUsage = serverAuth
keyUsage = digitalSignature, keyEncipherment
EOF
openssl x509 -req -in opa.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out opa.crt -days "$DAYS" -sha256 -extfile opa.ext 2>/dev/null

# --- app client cert ----------------------------------------------------------------------
openssl genrsa -out client.key 2048 2>/dev/null
openssl req -new -key client.key -subj "/CN=pac-app" -out client.csr
cat > client.ext <<EOF
extendedKeyUsage = clientAuth
keyUsage = digitalSignature
EOF
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days "$DAYS" -sha256 -extfile client.ext 2>/dev/null

# The CA private key is only needed to sign; remove it so nothing at runtime can mint certs.
rm -f ca.key ca.srl *.csr *.ext
chmod 644 ca.crt opa.crt opa.key client.crt client.key
echo "generated dev CA + opa + client certificates in $OUT"
