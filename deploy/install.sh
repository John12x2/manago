#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BINARY_PATH=""

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/install.sh [--binary <path>]

Installs the LabDeck binary, systemd unit, and /etc/labdeck configuration directory.

Options:
  --binary <path>   Path to the compiled labdeck binary (auto-detects ./labdeck if omitted)
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --binary requires a non-empty file path." >&2
        exit 2
      fi
      BINARY_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -eq 0 ]; then
  :
else
  echo "Error: install.sh must be run as root (try: sudo $0 $*)." >&2
  exit 1
fi

if [ -z "$BINARY_PATH" ]; then
  if [ -f "./labdeck" ]; then
    BINARY_PATH="./labdeck"
  elif [ -f "${REPO_ROOT}/labdeck" ]; then
    BINARY_PATH="${REPO_ROOT}/labdeck"
  fi
fi

if [ -z "$BINARY_PATH" ] || [ ! -f "$BINARY_PATH" ]; then
  cat >&2 <<'EOF'
Error: LabDeck binary not found.

Build it first from the repository root:
  pnpm --dir web install --frozen-lockfile
  pnpm --dir web run build
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o labdeck ./cmd/labdeck

Then run:
  sudo ./deploy/install.sh --binary ./labdeck
EOF
  exit 1
fi

EXAMPLE_CONFIG=""
if [ -f "${REPO_ROOT}/config.example.yaml" ]; then
  EXAMPLE_CONFIG="${REPO_ROOT}/config.example.yaml"
elif [ -f "./config.example.yaml" ]; then
  EXAMPLE_CONFIG="./config.example.yaml"
else
  echo "Error: config.example.yaml not found in ${REPO_ROOT} or current directory." >&2
  exit 1
fi

SERVICE_FILE="${SCRIPT_DIR}/labdeck.service"
if [ ! -f "$SERVICE_FILE" ]; then
  echo "Error: systemd service template not found at ${SERVICE_FILE}." >&2
  exit 1
fi

if ! getent group labdeck >/dev/null 2>&1; then
  groupadd --system labdeck
fi

if ! id -u labdeck >/dev/null 2>&1; then
  useradd --system --gid labdeck --no-create-home --shell /usr/sbin/nologin labdeck
fi

install -m 0755 -o root -g root "$BINARY_PATH" /usr/local/bin/labdeck
install -d -m 0750 -o root -g labdeck /etc/labdeck

if [ ! -e /etc/labdeck/config.yaml ]; then
  cp "$EXAMPLE_CONFIG" /etc/labdeck/config.yaml
  chown labdeck:labdeck /etc/labdeck/config.yaml
  chmod 600 /etc/labdeck/config.yaml
  echo "Created /etc/labdeck/config.yaml from config.example.yaml (0600, owned by labdeck:labdeck)."
else
  echo "Preserving existing /etc/labdeck/config.yaml."
fi

install -m 0644 -o root -g root "$SERVICE_FILE" /etc/systemd/system/labdeck.service

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
fi

cat <<'EOF'

LabDeck installation complete.

Next steps:
  1. Generate an Argon2id password hash for the web UI admin user:
       /usr/local/bin/labdeck hash-password

  2. Edit /etc/labdeck/config.yaml with your Proxmox VE URL, token_id,
     token_secret, TLS settings (cert_fingerprint or ca_cert_path), and auth.password_hash.
     (Keep permissions at 0600 owned by labdeck:labdeck.)

  3. Verify read-only connectivity to Proxmox VE:
       sudo -u labdeck /usr/local/bin/labdeck -config /etc/labdeck/config.yaml -smoke-test

  4. Enable and start the systemd service:
       systemctl enable --now labdeck
       systemctl status labdeck
EOF
