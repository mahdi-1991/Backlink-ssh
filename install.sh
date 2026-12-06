#!/usr/bin/env bash
set -euo pipefail

# --- CONFIGURATION ---
GITHUB_USER="mahdi-1991"
GITHUB_REPO="Backlink-ssh"
BRANCH="main"
BASE_URL="https://raw.githubusercontent.com/${GITHUB_USER}/${GITHUB_REPO}/${BRANCH}"

INSTALL_DIR="/usr/local/backlink"
BIN_PATH="/usr/bin/backlink"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
PLAIN='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[!] Please run as root (sudo bash ...)${PLAIN}"
    exit 1
fi

install_packages() {
    local pkgs=("$@")
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && apt-get install -y -qq "${pkgs[@]}"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q "${pkgs[@]}"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q "${pkgs[@]}"
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache "${pkgs[@]}"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm "${pkgs[@]}"
    else
        echo -e "${RED}[!] Unsupported package manager. Install manually: ${pkgs[*]}${PLAIN}"
        exit 1
    fi
}

echo -e "${GREEN}=== Backlink-SSH v2.0 Installer ===${PLAIN}"

# 1. Install Dependencies
MISSING_PKGS=()
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=("python3")
command -v openssl >/dev/null 2>&1 || MISSING_PKGS+=("openssl")
command -v curl >/dev/null 2>&1 || MISSING_PKGS+=("curl")

if (( ${#MISSING_PKGS[@]} > 0 )); then
    echo -e "${YELLOW}[*] Installing dependencies: ${MISSING_PKGS[*]}...${PLAIN}"
    install_packages "${MISSING_PKGS[@]}"
fi

if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"; then
    echo -e "${RED}[!] Python 3.8+ is required.${PLAIN}"
    exit 1
fi

# 2. Download into staging directory and verify before installing
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT
mkdir -p "${STAGE_DIR}/backlink"

PY_FILES=(
    "app.py"
    "backlink/__init__.py"
    "backlink/protocol.py"
    "backlink/security.py"
    "backlink/storage.py"
    "backlink/server.py"
    "backlink/client.py"
    "backlink/cli.py"
)

echo "[*] Downloading Backlink-SSH modules..."
for rel_path in "${PY_FILES[@]}"; do
    curl -fsSL --retry 3 "${BASE_URL}/${rel_path}" -o "${STAGE_DIR}/${rel_path}"
    if [[ ! -s "${STAGE_DIR}/${rel_path}" ]]; then
        echo -e "${RED}[!] Failed to download ${rel_path}${PLAIN}"
        exit 1
    fi
done

curl -fsSL --retry 3 "${BASE_URL}/backlink.sh" -o "${STAGE_DIR}/backlink.sh"
if [[ ! -s "${STAGE_DIR}/backlink.sh" ]]; then
    echo -e "${RED}[!] Failed to download backlink.sh${PLAIN}"
    exit 1
fi

# Verify Python compilation before replacing live files
python3 -m py_compile "${STAGE_DIR}/app.py" "${STAGE_DIR}"/backlink/*.py

# 3. Install atomically while preserving existing keys/config in $INSTALL_DIR
mkdir -p "${INSTALL_DIR}/backlink"
chmod 700 "${INSTALL_DIR}"
cp "${STAGE_DIR}/app.py" "${INSTALL_DIR}/app.py"
cp "${STAGE_DIR}"/backlink/*.py "${INSTALL_DIR}/backlink/"
chmod 755 "${INSTALL_DIR}/app.py" "${INSTALL_DIR}/backlink"
chmod 644 "${INSTALL_DIR}"/backlink/*.py

install -m 755 "${STAGE_DIR}/backlink.sh" "${BIN_PATH}"

if id -u backlink >/dev/null 2>&1; then
    chown -R backlink:backlink "${INSTALL_DIR}" 2>/dev/null || chown -R backlink "${INSTALL_DIR}"
fi

# Restart service cleanly if upgrading an active installation
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet backlink; then
    echo -e "${YELLOW}[*] Restarting running backlink service...${PLAIN}"
    systemctl restart backlink
fi

echo -e "${GREEN}[+] Installed Successfully!${PLAIN}"
echo -e "Run ${YELLOW}backlink${PLAIN} to open the management panel."

# Launch panel only in interactive TTY sessions
if [[ -t 0 && -t 1 ]]; then
    exec "$BIN_PATH"
fi
