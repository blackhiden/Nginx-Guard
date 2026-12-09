#!/bin/sh
set -eu

version=${NGINX_GUARD_VERSION:?set NGINX_GUARD_VERSION, for example v0.1.0}
commit=${NGINX_GUARD_COMMIT:-unknown}
date=${NGINX_GUARD_BUILD_DATE:-unknown}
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