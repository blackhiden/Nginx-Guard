#!/bin/sh
set -eu

artifact=${1:?usage: verify.sh DIST_DIRECTORY}

test -x "$artifact/bin/nginx-guard"
test -x "$artifact/bin/nginx-guardd"
test -x "$artifact/bin/nginx-guard-web"
test -f "$artifact/nginx-guardd.service"
test -f "$artifact/nginx-guard-web.service"
test -f "$artifact/nginx-guard.tmpfiles"
test -x "$artifact/install-debian.sh"
test -f "$artifact/BUILD-METADATA"
sh -n "$artifact/install-debian.sh"

if find "$artifact" -type f \( -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' -o -name '*.log' -o -name '*.jsonl' \) | grep -q .; then
    echo "release contains runtime data" >&2
    exit 1
fi
if find "$artifact" -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.service' -o -name '*.tmpfiles' -o -name '*.conf' -o -name 'BUILD-METADATA' \) -print0 | xargs -0 grep -n -E '(password|session|csrf|token)[=:][^[:space:]]+' >/dev/null 2>&1; then
    echo "release contains credential-like values" >&2
    exit 1
fi

# Verify the signed release manifest and every artifact checksum. When a public
# key or signing key file is available, the signature is mandatory; a local
# build without a key is checked for checksums only.
require_signature=""
if [ -n "${NGINX_GUARD_PUBLIC_KEY:-}" ] || [ -n "${NGINX_GUARD_SIGNING_KEY_FILE:-}" ]; then
    require_signature="--require-signature"
fi
go run ./cmd/nginx-guard-release verify --dir "$artifact" $require_signature
