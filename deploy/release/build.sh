#!/bin/sh
set -eu

version=${NGINX_GUARD_VERSION:?set NGINX_GUARD_VERSION, for example v0.1.0}
commit=${NGINX_GUARD_COMMIT:-unknown}
date=${NGINX_GUARD_BUILD_DATE:-unknown}
channel=${NGINX_GUARD_CHANNEL:-stable}
arch=${NGINX_GUARD_ARCH:-linux/amd64}
min_schema=${NGINX_GUARD_MIN_SCHEMA:-1}
max_schema=${NGINX_GUARD_MAX_SCHEMA:-5}
ldflags="-s -w -X github.com/nginx-guard/nginx-guard/internal/build.Version=${version}"

rm -rf dist
mkdir -p dist/bin dist/web
go build -trimpath -ldflags "$ldflags" -o dist/bin/nginx-guard ./cmd/nginx-guard
go build -trimpath -ldflags "$ldflags" -o dist/bin/nginx-guardd ./cmd/nginx-guardd
go build -trimpath -ldflags "$ldflags" -o dist/bin/nginx-guard-web ./cmd/nginx-guard-web
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cp -R web/dist/. dist/web/
mkdir -p dist/configs/policies.d
cp configs/config.example.yaml dist/configs/
cp configs/web-abuse-default.example.yaml dist/configs/policies.d/
cp deploy/systemd/*.service deploy/systemd/*.tmpfiles dist/
install -m 0755 deploy/debian/install.sh dist/install-debian.sh
cp -R deploy/nginx deploy/prometheus dist/
printf '%s\n' "version=${version}" "commit=${commit}" "build_date=${date}" > dist/BUILD-METADATA

# Generate the signed release manifest. The private key is supplied only by the
# release environment (CI secret); a local build without a key produces an
# unsigned manifest that verify.sh checks for checksums only.
if [ -n "${NGINX_GUARD_SIGNING_KEY_FILE:-}" ]; then
    go run ./cmd/nginx-guard-release sign \
        --dir dist \
        --version "$version" \
        --commit "$commit" \
        --build-date "$date" \
        --channel "$channel" \
        --arch "$arch" \
        --min-schema "$min_schema" \
        --max-schema "$max_schema" \
        --key-file "$NGINX_GUARD_SIGNING_KEY_FILE"
else
    echo "warning: NGINX_GUARD_SIGNING_KEY_FILE is not set; writing an unsigned release manifest" >&2
    go run ./cmd/nginx-guard-release sign \
        --dir dist \
        --version "$version" \
        --commit "$commit" \
        --build-date "$date" \
        --channel "$channel" \
        --arch "$arch" \
        --min-schema "$min_schema" \
        --max-schema "$max_schema"
fi
