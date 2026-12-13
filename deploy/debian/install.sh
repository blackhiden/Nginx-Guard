#!/bin/sh
set -eu
umask 077

SERVICE_GROUP=nginx-guard
DAEMON_USER=nginx-guard
CLI_USER=nginx-guard-cli
WEB_USER=nginx-guard-web
LOG_GROUP=nginx-guard-logs
CONFIG_DIR=/etc/nginx-guard
CONFIG_FILE=$CONFIG_DIR/config.yaml
POLICY_DIR=$CONFIG_DIR/policies.d
SOCKET_PATH=/run/nginx-guard/daemon.sock
DATABASE_PATH=/var/lib/nginx-guard/guard.db
BIN_DIR=/usr/libexec/nginx-guard
ASSET_DIR=/usr/share/nginx-guard/web
START_SERVICES=1
TEMP_CONFIG=

fail() {
    printf 'nginx-guard installer: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TEMP_CONFIG" ]; then
        rm -f -- "$TEMP_CONFIG"
    fi
}

trap cleanup 0
trap 'exit 1' HUP INT TERM

usage() {
    printf 'Usage: %s [--release-dir DIR] [--no-start]\n' "$0"
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$SCRIPT_DIR/bin/nginx-guardd" ]; then
    RELEASE_DIR=$SCRIPT_DIR
elif [ -x "$SCRIPT_DIR/../../dist/bin/nginx-guardd" ] && [ -f "$SCRIPT_DIR/../../dist/web/index.html" ]; then
    RELEASE_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../../dist" && pwd)
else
    RELEASE_DIR=$SCRIPT_DIR
fi
while [ "$#" -gt 0 ]; do
    case "$1" in
        --release-dir)
            [ "$#" -ge 2 ] || fail '--release-dir requires a directory'
            RELEASE_DIR=$2
            shift 2
            ;;
        --no-start)
            START_SERVICES=0
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "unknown option: $1"
            ;;
    esac
done
RELEASE_DIR=$(CDPATH= cd -- "$RELEASE_DIR" && pwd) || fail "cannot access release directory: $RELEASE_DIR"

[ "$(id -u)" -eq 0 ] || fail 'run this installer as root (for example: sudo ./install-debian.sh)'
[ -f /etc/debian_version ] || fail 'this installer supports Debian-based systems only'
[ -d /run/systemd/system ] || fail 'systemd is not running; install from a booted systemd host'

for command_name in getent groupadd useradd usermod id install chown chmod cp find grep awk sed head ln systemctl systemd-tmpfiles systemd-analyze mktemp dirname mv rm; do
    command -v "$command_name" >/dev/null 2>&1 || fail "required command not found: $command_name"
done

for required_file in \
    bin/nginx-guard bin/nginx-guardd bin/nginx-guard-web \
    web/index.html configs/config.example.yaml \
    configs/policies.d/web-abuse-default.example.yaml \
    nginx-guardd.service nginx-guard-web.service nginx-guard.tmpfiles \
    BUILD-METADATA; do
    [ -f "$RELEASE_DIR/$required_file" ] || fail "release bundle is missing $required_file"
done
for binary in nginx-guard nginx-guardd nginx-guard-web; do
    [ -x "$RELEASE_DIR/bin/$binary" ] || fail "release binary is not executable: $binary"
done
[ -z "$(find "$RELEASE_DIR/web" -type l -print -quit)" ] || fail 'WebUI asset bundle must not contain symbolic links'

VERSION=$(sed -n 's/^version=//p' "$RELEASE_DIR/BUILD-METADATA" | head -n 1)
[ -n "$VERSION" ] || fail 'release bundle is missing a version in BUILD-METADATA'
case "$VERSION" in
    *[!A-Za-z0-9._-]*) fail "release version contains unsafe characters: $VERSION" ;;
esac
BIN_VERSION_DIR=$BIN_DIR/versions/$VERSION
ASSET_VERSION_DIR=$ASSET_DIR/versions/$VERSION

NOLOGIN=/usr/sbin/nologin
[ -x "$NOLOGIN" ] || fail "required no-login shell not found: $NOLOGIN"

ensure_group() {
    if ! getent group "$1" >/dev/null; then
        groupadd --system "$1"
    fi
}

ensure_user() {
    username=$1
    primary_group=$2
    if account=$(getent passwd "$username"); then
        actual_group=$(id -gn "$username")
        actual_shell=$(printf '%s\n' "$account" | awk -F: '{print $7}')
        [ "$actual_group" = "$primary_group" ] || fail "existing $username account must use primary group $primary_group"
        [ "$actual_shell" = "$NOLOGIN" ] || fail "existing $username account must use $NOLOGIN as its shell"
    else
        useradd --system --no-create-home --home-dir /nonexistent --shell "$NOLOGIN" --gid "$primary_group" "$username"
    fi
}

ensure_group "$SERVICE_GROUP"
ensure_group "$CLI_USER"
ensure_group "$WEB_USER"
ensure_group "$LOG_GROUP"
ensure_user "$DAEMON_USER" "$SERVICE_GROUP"
ensure_user "$CLI_USER" "$CLI_USER"
ensure_user "$WEB_USER" "$WEB_USER"
for account in "$DAEMON_USER" "$CLI_USER" "$WEB_USER"; do
    usermod --lock "$account"
done
usermod --append --groups "$SERVICE_GROUP" "$CLI_USER"
usermod --append --groups "$SERVICE_GROUP" "$WEB_USER"
usermod --append --groups "$LOG_GROUP" "$DAEMON_USER"

service_group_members=$(getent group "$SERVICE_GROUP" | awk -F: '{print $4}')
old_ifs=$IFS
IFS=,
for member in $service_group_members; do
    case "$member" in
        "$DAEMON_USER"|"$CLI_USER"|"$WEB_USER") ;;
        *) IFS=$old_ifs; fail "socket group $SERVICE_GROUP contains unexpected member $member" ;;
    esac
done
IFS=$old_ifs

DAEMON_UID=$(id -u "$DAEMON_USER")
CLI_UID=$(id -u "$CLI_USER")
WEB_UID=$(id -u "$WEB_USER")
[ "$DAEMON_UID" -gt 0 ] && [ "$CLI_UID" -gt 0 ] && [ "$WEB_UID" -gt 0 ] || \
    fail 'daemon, CLI, and WebUI service accounts must not use UID 0'
[ "$DAEMON_UID" != "$CLI_UID" ] && [ "$DAEMON_UID" != "$WEB_UID" ] && [ "$CLI_UID" != "$WEB_UID" ] || \
    fail 'daemon, CLI, and WebUI service accounts must have distinct UIDs'

[ ! -L "$CONFIG_DIR" ] || fail "$CONFIG_DIR must not be a symbolic link"
[ ! -L "$POLICY_DIR" ] || fail "$POLICY_DIR must not be a symbolic link"
[ ! -L "$BIN_DIR" ] || fail "$BIN_DIR must not be a symbolic link"
[ ! -L /usr/share/nginx-guard ] || fail '/usr/share/nginx-guard must not be a symbolic link'
[ ! -L "$ASSET_DIR" ] || fail "$ASSET_DIR must not be a symbolic link"
for path in \
    /etc/systemd/system/nginx-guardd.service \
    /etc/systemd/system/nginx-guard-web.service \
    /usr/lib/tmpfiles.d/nginx-guard.conf \
    /run/nginx-guard /var/lib/nginx-guard; do
    [ ! -L "$path" ] || fail "$path must not be a symbolic link"
done
[ -z "$(find "$ASSET_VERSION_DIR" -type l -print -quit 2>/dev/null || true)" ] || \
    fail 'installed WebUI assets must not contain symbolic links'
install -d -o root -g root -m 0755 "$BIN_DIR" "$BIN_DIR/versions" /usr/share/nginx-guard
install -d -o root -g root -m 0755 "$ASSET_DIR" "$ASSET_DIR/versions"
install -d -o root -g root -m 0755 "$BIN_VERSION_DIR" "$ASSET_VERSION_DIR"
install -d -o root -g "$SERVICE_GROUP" -m 0750 "$CONFIG_DIR" "$POLICY_DIR"
chown root:"$SERVICE_GROUP" "$CONFIG_DIR" "$POLICY_DIR"
chmod 0750 "$CONFIG_DIR" "$POLICY_DIR"

install -o root -g root -m 0755 "$RELEASE_DIR/bin/nginx-guard" "$BIN_VERSION_DIR/nginx-guard"
install -o root -g root -m 0755 "$RELEASE_DIR/bin/nginx-guardd" "$BIN_VERSION_DIR/nginx-guardd"
install -o root -g root -m 0755 "$RELEASE_DIR/bin/nginx-guard-web" "$BIN_VERSION_DIR/nginx-guard-web"
cp -R "$RELEASE_DIR/web/." "$ASSET_VERSION_DIR/"
chown -R root:root "$ASSET_VERSION_DIR"
find "$ASSET_VERSION_DIR" -type d -exec chmod 0755 {} +
find "$ASSET_VERSION_DIR" -type f -exec chmod 0644 {} +

flip_current() {
    link=$1
    target=$2
    temp=$link.tmp
    rm -f -- "$temp"
    ln -s "$target" "$temp"
    mv -T -- "$temp" "$link"
}
flip_current "$BIN_DIR/current" "versions/$VERSION"
flip_current "$ASSET_DIR/current" "versions/$VERSION"

if [ ! -e "$POLICY_DIR/web-abuse-default.yaml" ]; then
    [ ! -L "$POLICY_DIR/web-abuse-default.yaml" ] || fail 'default policy path must not be a symbolic link'
    install -o root -g "$SERVICE_GROUP" -m 0640 \
        "$RELEASE_DIR/configs/policies.d/web-abuse-default.example.yaml" \
        "$POLICY_DIR/web-abuse-default.yaml"
fi
[ ! -L "$POLICY_DIR/web-abuse-default.yaml" ] || fail 'default policy path must not be a symbolic link'
chown root:"$SERVICE_GROUP" "$POLICY_DIR/web-abuse-default.yaml"
chmod 0640 "$POLICY_DIR/web-abuse-default.yaml"

[ ! -L "$CONFIG_FILE" ] || fail "$CONFIG_FILE must not be a symbolic link"
if [ -e "$CONFIG_FILE" ]; then
    [ -f "$CONFIG_FILE" ] || fail "$CONFIG_FILE must be a regular file"
    for key in socket database control_uids web_uids; do
        [ "$(grep -c "^  $key:" "$CONFIG_FILE" || true)" -eq 1 ] || \
            fail "existing config must contain exactly one runtime.$key entry"
    done
    for expected in \
        "  socket: $SOCKET_PATH" \
        "  database: $DATABASE_PATH" \
        "  control_uids: [$CLI_UID]" \
        "  web_uids: [$WEB_UID]"; do
        grep -Fqx "$expected" "$CONFIG_FILE" || \
            fail "existing config must contain '$expected'; update it manually after reviewing the deployment paths"
    done
    chown root:"$SERVICE_GROUP" "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"
    "$BIN_DIR/current/nginx-guard" config validate --file "$CONFIG_FILE" >/dev/null || \
        fail 'existing configuration validation failed; services were not activated'
else
    TEMP_CONFIG=$(mktemp "$CONFIG_DIR/.config.yaml.XXXXXX")
    sed \
        -e "s|^  socket: .*|  socket: $SOCKET_PATH|" \
        -e "s|^  database: .*|  database: $DATABASE_PATH|" \
        -e "s|^  control_uids: .*|  control_uids: [$CLI_UID]|" \
        -e "s|^  web_uids: .*|  web_uids: [$WEB_UID]|" \
        -e 's|^  mode: .*|  mode: observe|' \
        -e 's|^    topology: direct$|    topology: observe_only|' \
        -e '/^nftables:$/,/^[^ ]/s|^  enabled: .*|  enabled: false|' \
        "$RELEASE_DIR/configs/config.example.yaml" > "$TEMP_CONFIG"
    chown root:"$SERVICE_GROUP" "$TEMP_CONFIG"
    chmod 0640 "$TEMP_CONFIG"
    "$BIN_DIR/current/nginx-guard" config validate --file "$TEMP_CONFIG" >/dev/null || \
        fail 'configuration validation failed; no services were activated'
    mv "$TEMP_CONFIG" "$CONFIG_FILE"
    TEMP_CONFIG=
    chown root:"$SERVICE_GROUP" "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"
fi

install -o root -g root -m 0644 "$RELEASE_DIR/nginx-guardd.service" \
    /etc/systemd/system/nginx-guardd.service
install -o root -g root -m 0644 "$RELEASE_DIR/nginx-guard-web.service" \
    /etc/systemd/system/nginx-guard-web.service
install -o root -g root -m 0644 "$RELEASE_DIR/nginx-guard.tmpfiles" \
    /usr/lib/tmpfiles.d/nginx-guard.conf

systemd-analyze verify \
    /etc/systemd/system/nginx-guardd.service \
    /etc/systemd/system/nginx-guard-web.service || \
    fail 'systemd unit verification failed; services were not activated'
systemd-tmpfiles --create /usr/lib/tmpfiles.d/nginx-guard.conf
install -d -o "$DAEMON_USER" -g "$SERVICE_GROUP" -m 0750 /run/nginx-guard /var/lib/nginx-guard
systemctl daemon-reload

systemctl enable nginx-guardd.service nginx-guard-web.service
if [ "$START_SERVICES" -eq 1 ]; then
    systemctl restart nginx-guardd.service
    systemctl restart nginx-guard-web.service
fi

printf '\nnginx-guard installation complete.\n'
printf 'Daemon account: %s\n' "$DAEMON_USER"
printf 'CLI account: %s (UID %s)\n' "$CLI_USER" "$CLI_UID"
printf 'WebUI account: %s (UID %s)\n' "$WEB_USER" "$WEB_UID"
printf 'Configuration: %s\n' "$CONFIG_FILE"
printf 'Daemon socket: %s\n' "$SOCKET_PATH"
printf 'Database: %s\n' "$DATABASE_PATH"
printf 'WebUI listener: 0.0.0.0:8080 (all IPv4 interfaces)\n'
printf 'Open the WebUI at http://<server-address>:8080/ from a reachable network.\n'
printf 'WARNING: WebUI traffic is plaintext HTTP. Restrict port 8080 to trusted networks or use a TLS-terminating reverse proxy; do not expose it directly to the public Internet.\n'
printf '\nBootstrap the first WebUI administrator using the reserved CLI identity:\n'
printf '  sudo -u %s %s/current/nginx-guard user bootstrap --username ADMIN --password-stdin\n' "$CLI_USER" "$BIN_DIR"
printf 'The password is read from standard input. The installer does not create credentials.\n'
