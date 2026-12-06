#!/usr/bin/env bash
set -uo pipefail

# --- COLORS ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

# --- PATHS ---
APP_DIR="/usr/local/backlink"
SERVICE_NAME="backlink"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
APP_SCRIPT="${APP_DIR}/app.py"
STATUS_FILE="${APP_DIR}/status.json"
SECRET_FILE="${APP_DIR}/secret.key"
JOIN_TOKEN_FILE="${APP_DIR}/join_token.txt"
PUBLIC_IP_FILE="${APP_DIR}/public_ip.txt"
SERVICE_USER="backlink"

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo -e "${RED}[!] Please run as root (e.g. sudo backlink).${PLAIN}"
        exit 1
    fi
}

require_systemd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        echo -e "${RED}[!] systemd (systemctl) is required for service management.${PLAIN}"
        exit 1
    fi
}

check_status() {
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}Running${PLAIN}"
    else
        echo -e "${RED}Stopped${PLAIN}"
    fi
}

check_enabled() {
    if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
        echo -e "${GREEN}Yes${PLAIN}"
    else
        echo -e "${RED}No${PLAIN}"
    fi
}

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
        echo -e "${RED}[!] Unsupported package manager. Please install: ${pkgs[*]}${PLAIN}"
        return 1
    fi
}

install_dependency() {
    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=("python3")
    command -v openssl >/dev/null 2>&1 || missing+=("openssl")

    if (( ${#missing[@]} > 0 )); then
        echo -e "${YELLOW}[*] Installing missing dependencies: ${missing[*]}...${PLAIN}"
        install_packages "${missing[@]}" || return 1
    fi

    if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"; then
        echo -e "${RED}[!] Python 3.8+ is required.${PLAIN}"
        return 1
    fi

    mkdir -p "$APP_DIR"
    chmod 700 "$APP_DIR"
}

ensure_service_user() {
    if id -u "$SERVICE_USER" >/dev/null 2>&1; then
        RUN_USER="$SERVICE_USER"
    elif command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null && RUN_USER="$SERVICE_USER" || RUN_USER="root"
    else
        RUN_USER="root"
    fi
    chown -R "${RUN_USER}:${RUN_USER}" "$APP_DIR" 2>/dev/null || chown -R "$RUN_USER" "$APP_DIR"
    chmod 700 "$APP_DIR"
}

validate_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 ))
}

validate_host() {
    local host="$1"
    [[ -n "$host" && "$host" =~ ^[A-Za-z0-9._:-]+$ ]]
}

write_systemd_unit() {
    local exec_cmd="$1"
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Backlink-SSH Encrypted Reverse Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
WorkingDirectory=${APP_DIR}
ExecStart=${exec_cmd}
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=${APP_DIR}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

configure_server() {
    local ctrl_port bind_choice bind_host pub_ip join_token python_bin
    python_bin="$(command -v python3)"

    read -r -p "Control Port [8000]: " ctrl_port
    ctrl_port="${ctrl_port:-8000}"
    if ! validate_port "$ctrl_port"; then
        echo -e "${RED}[!] Invalid control port.${PLAIN}"
        return 1
    fi

    echo "Tunnel Listen Address:"
    echo "  1. 127.0.0.1 (Recommended - access securely via SSH ProxyJump)"
    echo "  2. 0.0.0.0   (Public - expose assigned port directly on VPS IP)"
    read -r -p "Select [1-2, default 1]: " bind_choice
    bind_choice="${bind_choice:-1}"
    if [[ "$bind_choice" == "1" ]]; then
        bind_host="127.0.0.1"
    elif [[ "$bind_choice" == "2" ]]; then
        bind_host="0.0.0.0"
    else
        echo -e "${RED}[!] Invalid option.${PLAIN}"
        return 1
    fi

    local detected_ip=""
    detected_ip="$(curl -4 -fsS --max-time 3 https://api.ipify.org 2>/dev/null || true)"
    read -r -p "Public VPS IP/Domain [${detected_ip:-required for Join Token}]: " pub_ip
    pub_ip="${pub_ip:-$detected_ip}"
    if ! validate_host "$pub_ip"; then
        echo -e "${RED}[!] Invalid VPS IP/Domain.${PLAIN}"
        return 1
    fi
    printf '%s\n' "$pub_ip" > "$PUBLIC_IP_FILE"
    chmod 640 "$PUBLIC_IP_FILE"

    join_token="$("$python_bin" "$APP_SCRIPT" --app-dir "$APP_DIR" --control-port "$ctrl_port" --init-server-files "$pub_ip")" || {
        echo -e "${RED}[!] Failed to initialize server keys/certificate.${PLAIN}"
        return 1
    }

    ensure_service_user
    write_systemd_unit "${python_bin} ${APP_SCRIPT} --mode server --app-dir ${APP_DIR} --control-port ${ctrl_port} --bind ${bind_host} --secret-file ${SECRET_FILE}"

    echo -e "${GREEN}[+] Server configured successfully!${PLAIN}"
    echo -e "${YELLOW}=== CLIENT JOIN TOKEN (keep secret, paste on target machines) ===${PLAIN}"
    echo -e "${CYAN}${join_token}${PLAIN}"
    echo -e "${YELLOW}==================================================================${PLAIN}"
    if [[ "$bind_host" == "127.0.0.1" ]]; then
        echo -e "Firewall: allow TCP port ${CYAN}${ctrl_port}${PLAIN} on VPS."
    else
        echo -e "Firewall: allow TCP ports ${CYAN}${ctrl_port}${PLAIN} and ${CYAN}10000-60000${PLAIN} on VPS."
    fi
    return 0
}

configure_client() {
    local setup_method target_port python_bin exec_cmd
    python_bin="$(command -v python3)"

    echo "Client Setup Method:"
    echo "  1. Paste Join Token (Recommended - includes IP, Port, Secret, and TLS Pin)"
    echo "  2. Manual (VPS IP, Port, Secret, optional Pin)"
    read -r -p "Select [1-2, default 1]: " setup_method
    setup_method="${setup_method:-1}"

    read -r -p "Local SSH Target Port [22]: " target_port
    target_port="${target_port:-22}"
    if ! validate_port "$target_port"; then
        echo -e "${RED}[!] Invalid local target port.${PLAIN}"
        return 1
    fi

    if [[ "$setup_method" == "1" ]]; then
        local token
        read -r -p "Paste Join Token (bl1_...): " token
        if ! "$python_bin" -c "import sys; from backlink.security import decode_join_token; decode_join_token(sys.argv[1])" "$token" 2>/dev/null; then
            echo -e "${RED}[!] Invalid Join Token.${PLAIN}"
            return 1
        fi
        umask 077
        printf '%s\n' "$token" > "$JOIN_TOKEN_FILE"
        chmod 600 "$JOIN_TOKEN_FILE"
        exec_cmd="${python_bin} ${APP_SCRIPT} --mode client --app-dir ${APP_DIR} --join-token-file ${JOIN_TOKEN_FILE} --target-port ${target_port}"
    elif [[ "$setup_method" == "2" ]]; then
        local vps_ip ctrl_port secret pin
        read -r -p "Enter VPS IP/Domain: " vps_ip
        if ! validate_host "$vps_ip"; then
            echo -e "${RED}[!] Invalid VPS IP/Domain.${PLAIN}"
            return 1
        fi
        read -r -p "Control Port [8000]: " ctrl_port
        ctrl_port="${ctrl_port:-8000}"
        if ! validate_port "$ctrl_port"; then
            echo -e "${RED}[!] Invalid control port.${PLAIN}"
            return 1
        fi
        read -r -s -p "Shared Secret (>=16 chars): " secret
        echo ""
        if (( ${#secret} < 16 )); then
            echo -e "${RED}[!] Secret must be at least 16 characters.${PLAIN}"
            return 1
        fi
        read -r -p "Server TLS SHA-256 Pin (optional, recommended): " pin

        umask 077
        printf '%s\n' "$secret" > "$SECRET_FILE"
        chmod 600 "$SECRET_FILE"
        exec_cmd="${python_bin} ${APP_SCRIPT} --mode client --app-dir ${APP_DIR} --ip ${vps_ip} --control-port ${ctrl_port} --secret-file ${SECRET_FILE} --target-port ${target_port}"
        if [[ -n "$pin" ]]; then
            if ! "$python_bin" -c "import sys; from backlink.security import normalize_pin; normalize_pin(sys.argv[1])" "$pin" 2>/dev/null; then
                echo -e "${RED}[!] Invalid SHA-256 pin format.${PLAIN}"
                return 1
            fi
            exec_cmd+=" --pin ${pin}"
        fi
    else
        echo -e "${RED}[!] Invalid option.${PLAIN}"
        return 1
    fi

    ensure_service_user
    write_systemd_unit "$exec_cmd"
    echo -e "${GREEN}[+] Client configured successfully.${PLAIN}"
    return 0
}

configure_service() {
    echo -e "${CYAN}--- Backlink-SSH Setup Wizard ---${PLAIN}"
    echo "1. Server Mode (VPS)"
    echo "2. Client Mode (Target)"
    read -r -p "Select Mode [1-2]: " mode_opt

    case "$mode_opt" in
        1) configure_server ;;
        2) configure_client ;;
        *)
            echo -e "${RED}[!] Invalid option.${PLAIN}"
            return 1
            ;;
    esac
}

show_sessions() {
    echo -e "${CYAN}--- Active Session Details ---${PLAIN}"
    local svc_active="false"
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        svc_active="true"
    fi

    if [[ ! -f "$STATUS_FILE" ]]; then
        echo -e "${RED}[!] No status file found. Service active: ${svc_active}${PLAIN}"
        return
    fi

    python3 - "$STATUS_FILE" "$svc_active" "$PUBLIC_IP_FILE" << 'EOF'
import json
import os
import sys
import time

status_file, svc_active, pub_ip_file = sys.argv[1], sys.argv[2] == "true", sys.argv[3]
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"

try:
    with open(status_file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception as exc:
    print(f"{RED}Error reading status: {exc}{RESET}")
    sys.exit(0)

if not svc_active:
    print(f"{RED}[!] Service is currently STOPPED (showing last saved snapshot).{RESET}")

age = int(max(0, time.time() - float(data.get("timestamp", 0))))
mode = data.get("mode", "unknown")

if mode == "server":
    sessions = data.get("sessions", [])
    bind_host = data.get("bind_host", "127.0.0.1")
    ctrl_port = data.get("control_port", 8000)
    pin = data.get("cert_pin", "")
    pub_ip = "<VPS_IP>"
    if os.path.exists(pub_ip_file):
        with open(pub_ip_file, "r", encoding="utf-8") as pf:
            pub_ip = pf.read().strip() or pub_ip

    print(f"Mode: {GREEN}SERVER{RESET} | Control Port: {ctrl_port} | Bind: {bind_host} | Snapshot Age: {age}s")
    if pin:
        print(f"TLS Pin: {CYAN}{pin}{RESET}")
    print(f"Active Agents: {len(sessions)}")
    print("-" * 60)
    if not sessions:
        print("No agents connected.")
    for s in sessions:
        uid = s.get("uuid", "?")
        port = s.get("port", "?")
        ip = s.get("ip", "?")
        streams = s.get("streams", 0)
        print(f"UUID: {CYAN}{uid[:8]}...{RESET} | From: {ip} | Port: {GREEN}{port}{RESET} | Streams: {streams}")
        if bind_host == "127.0.0.1":
            print(f"  Local VPS : {CYAN}ssh <user>@127.0.0.1 -p {port}{RESET}")
            print(f"  ProxyJump : {CYAN}ssh -J root@{pub_ip} <user>@127.0.0.1 -p {port}{RESET}")
        else:
            print(f"  Direct SSH: {CYAN}ssh <user>@{pub_ip} -p {port}{RESET}")
        print("-" * 60)
elif mode == "client":
    print(f"Mode: {CYAN}CLIENT{RESET} | UUID: {data.get('uuid', '?')} | Snapshot Age: {age}s")
    if svc_active and data.get("connected"):
        vps = data.get("vps_ip")
        port = data.get("assigned_port")
        streams = data.get("active_streams", 0)
        print(f"Status: {GREEN}CONNECTED{RESET} | Active Streams: {streams}")
        print(f"Remote VPS: {vps}:{data.get('control_port')} | Assigned Port: {GREEN}{port}{RESET}")
        print("=" * 60)
        print(f"  Direct (if 0.0.0.0): {CYAN}ssh <user>@{vps} -p {port}{RESET}")
        print(f"  ProxyJump (127.0.0.1): {CYAN}ssh -J root@{vps} <user>@127.0.0.1 -p {port}{RESET}")
        print("=" * 60)
    else:
        err = data.get("last_error", "")
        print(f"Status: {RED}DISCONNECTED{RESET}")
        if err:
            print(f"Last Error: {YELLOW}{err}{RESET}")
EOF
}

show_join_token() {
    if [[ ! -f "$SECRET_FILE" || ! -f "$PUBLIC_IP_FILE" ]]; then
        echo -e "${RED}[!] Server is not initialized yet. Run option 1 (Server Mode) first.${PLAIN}"
        return
    fi
    local pub_ip ctrl_port token
    pub_ip="$(cat "$PUBLIC_IP_FILE")"
    ctrl_port="8000"
    if [[ -f "$SERVICE_FILE" ]]; then
        ctrl_port="$(grep -oE -- '--control-port [0-9]+' "$SERVICE_FILE" | awk '{print $2}' | head -n1 || true)"
        ctrl_port="${ctrl_port:-8000}"
    fi
    token="$(python3 "$APP_SCRIPT" --app-dir "$APP_DIR" --control-port "$ctrl_port" --init-server-files "$pub_ip")" || return
    echo -e "${YELLOW}=== CLIENT JOIN TOKEN ===${PLAIN}"
    echo -e "${CYAN}${token}${PLAIN}"
    echo -e "${YELLOW}=========================${PLAIN}"
}

start_tun() { systemctl start "$SERVICE_NAME" && echo -e "${GREEN}[+] Started.${PLAIN}"; }
stop_tun() { systemctl stop "$SERVICE_NAME" && echo -e "${YELLOW}[+] Stopped.${PLAIN}"; }
restart_tun() { systemctl restart "$SERVICE_NAME" && echo -e "${GREEN}[+] Restarted.${PLAIN}"; }

view_logs() {
    echo -e "${YELLOW}[*] Live Logs (Press Ctrl+C to return to menu)...${PLAIN}"
    trap ':' INT
    journalctl -u "$SERVICE_NAME" -n 50 -f
    trap - INT
}

uninstall_tun() {
    read -r -p "Are you sure you want to uninstall Backlink-SSH? (y/N): " confirm
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        systemctl stop "$SERVICE_NAME" 2>/dev/null || true
        systemctl disable "$SERVICE_NAME" 2>/dev/null || true
        rm -f "$SERVICE_FILE"
        rm -rf "$APP_DIR"
        rm -f /usr/bin/backlink
        systemctl daemon-reload
        if id -u "$SERVICE_USER" >/dev/null 2>&1; then
            userdel "$SERVICE_USER" 2>/dev/null || true
        fi
        echo -e "${GREEN}[+] Uninstalled completely.${PLAIN}"
        exit 0
    fi
}

pause_menu() {
    echo ""
    read -r -p "Press Enter to continue..." _
}

show_menu() {
    clear
    echo -e "${CYAN}Backlink-SSH Manager v2.0 (TLS + HMAC + Multiplexed)${PLAIN}"
    echo "--------------------------------------------------------"
    local status autostart
    status="$(check_status)"
    autostart="$(check_enabled)"
    echo -e "Service State: ${status} | Autostart: ${autostart}"
    echo "--------------------------------------------------------"
    echo -e "${GREEN}1.${PLAIN} Install / Reconfigure"
    echo -e "${GREEN}2.${PLAIN} Start Service"
    echo -e "${GREEN}3.${PLAIN} Stop Service"
    echo -e "${GREEN}4.${PLAIN} Restart Service"
    echo "--------------------------------------------------------"
    echo -e "${YELLOW}5.${PLAIN} Show Active Sessions & Ports"
    echo -e "${CYAN}6.${PLAIN} Show Client Join Token (Server)"
    echo -e "${GREEN}7.${PLAIN} View Live Logs"
    echo "--------------------------------------------------------"
    echo -e "${GREEN}8.${PLAIN} Enable Autostart"
    echo -e "${GREEN}9.${PLAIN} Disable Autostart"
    echo -e "${RED}0.${PLAIN} Uninstall & Exit"
    echo "--------------------------------------------------------"
    read -r -p "Select [0-9]: " choice
    case "$choice" in
        1)
            if install_dependency && configure_service; then
                systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
                restart_tun
            fi
            pause_menu
            ;;
        2) start_tun; pause_menu ;;
        3) stop_tun; pause_menu ;;
        4) restart_tun; pause_menu ;;
        5) show_sessions; pause_menu ;;
        6) show_join_token; pause_menu ;;
        7) view_logs ;;
        8) systemctl enable "$SERVICE_NAME" && echo -e "${GREEN}[+] Enabled.${PLAIN}"; pause_menu ;;
        9) systemctl disable "$SERVICE_NAME" && echo -e "${YELLOW}[+] Disabled.${PLAIN}"; pause_menu ;;
        0) uninstall_tun ;;
        *) echo -e "${RED}Invalid selection.${PLAIN}"; sleep 1 ;;
    esac
}

require_root
require_systemd
while true; do
    show_menu
done
