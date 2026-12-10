#!/usr/bin/env bash
set -euo pipefail

# Install rusty-springboard and enable its systemd service. Run as root, from a checkout.
#
#   ./deploy/setup.sh                 build from this checkout (needs cargo and a C++ compiler)
#   ./deploy/setup.sh BINARY          install a binary you already have, for example one copied
#                                     out of the container image:
#                                       docker create --name rs ghcr.io/sbomify/rusty-springboard:VERSION
#                                       docker cp rs:/usr/local/bin/rusty-springboard . && docker rm rs
#
# The service runs as a transient user (DynamicUser) with its state in /var/lib/rusty-springboard.

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root" >&2
    exit 1
fi
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ $# -ge 1 ]; then
    BINARY="$1"
else
    echo "==> Building rusty-springboard (release)"
    (cd "$ROOT" && cargo build --release --locked)
    BINARY="$ROOT/target/release/rusty-springboard"
fi
"$BINARY" --version >/dev/null
echo "==> Installing $("$BINARY" --version) to /usr/local/bin"
install -m 0755 "$BINARY" /usr/local/bin/rusty-springboard

if [ ! -f /etc/rusty-springboard/env ]; then
    echo "==> Creating /etc/rusty-springboard/env"
    install -d -m 0755 /etc/rusty-springboard
    install -m 0640 "$SCRIPT_DIR/env.example" /etc/rusty-springboard/env
fi

echo "==> Installing the systemd service"
install -m 0644 "$SCRIPT_DIR/rusty-springboard.service" /etc/systemd/system/rusty-springboard.service
systemctl daemon-reload
systemctl enable rusty-springboard

if [ ! -x /usr/local/bin/osv-scanner ]; then
    echo "==> No osv-scanner at /usr/local/bin/osv-scanner: vulnerability scans will report it as unavailable."
    echo "    Install osv-scanner v2 there (https://github.com/google/osv-scanner/releases) to turn them on."
fi

echo "==> Done. Set SPRINGBOARD_SERVER_ROOT_URL in /etc/rusty-springboard/env, then:"
echo "    systemctl restart rusty-springboard"
echo "    rusty-springboard health   # or: curl -fsS http://127.0.0.1:8000/healthz"
