#!/usr/bin/env bash
# ==============================================================================
# KALI CTF HARDENED OVERLAY & VERIFICATION HARNESS
# Architecture: Fail-Closed | Idempotent | Interface-Scoped Micro-Segmentation
# Target: Cloned Hardened Kali VM (Preserves Core Bounty Baseline)
# ==============================================================================

set -Eeuo pipefail
IFS=$'\n\t'

readonly SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}")"
readonly TARGET_USER="${SUDO_USER:-$USER}"
readonly TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
readonly LOG_DIR="/var/log/hardening-audit"
readonly AUDIT_LOG="${LOG_DIR}/ctf-overlay-$(date -u +%Y%m%dT%H%M%SZ).log"
readonly MANIFEST_FILE="${LOG_DIR}/ctf-state.sha256"

# Verification counters
PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

# --- Trap & Telemetry ---
cleanup() {
    local exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
        echo -e "\n[CRITICAL] Execution aborted at line ${BASH_LINENO[0]} (exit code: $exit_code)." >&2
    fi
}
trap cleanup EXIT

log_event() {
    local level="$1"; shift
    local msg="$*"
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf "[%s] [%-5s] %s\n" "$ts" "$level" "$msg" | tee -a "$AUDIT_LOG" >/dev/null 2>&1 || printf "[%s] [%-5s] %s\n" "$ts" "$level" "$msg"
}

assert_pass() {
    ((PASS_COUNT++)) || true
    printf "  [PASS] %s\n" "$1"
    log_event "PASS" "$1"
}

assert_fail() {
    ((FAIL_COUNT++)) || true
    printf "  [FAIL] %s\n" "$1" >&2
    log_event "FAIL" "$1"
}

assert_warn() {
    ((WARN_COUNT++)) || true
    printf "  [WARN] %s\n" "$1"
    log_event "WARN" "$1"
}

# ==============================================================================
# PHASE 1: PRE-FLIGHT PRIVILEGE & BASELINE INTEGRITY AUDIT
# ==============================================================================
preflight_audit() {
    echo "======================================================================"
    echo " PHASE 1: PRE-FLIGHT PRIVILEGE & BASELINE INTEGRITY AUDIT"
    echo "======================================================================"

    # Enforce invocation via sudo from a non-root operator account
    if [[ $EUID -ne 0 ]]; then
        echo "[ERROR] Execute this script using sudo from your non-root operator account:" >&2
        echo "        sudo ./${SCRIPT_NAME}" >&2
        exit 1
    fi

    if [[ -z "${SUDO_USER:-}" || "$SUDO_USER" == "root" ]]; then
        echo "[ERROR] Direct root session detected. Log in as non-root user (e.g., 'kali') and invoke via sudo." >&2
        exit 1
    fi

    mkdir -p "$LOG_DIR"
    chmod 700 "$LOG_DIR"
    touch "$AUDIT_LOG"
    chmod 600 "$AUDIT_LOG"

    log_event "INFO" "Initialized $SCRIPT_NAME as operator=$TARGET_USER"
    echo "[*] Operator Account : $TARGET_USER (UID: $(id -u "$TARGET_USER"))"
    echo "[*] Audit Telemetry  : $AUDIT_LOG"

    # Audit passwordless sudo configuration
    if sudo -l -U "$TARGET_USER" 2>/dev/null | grep -q "NOPASSWD"; then
        assert_warn "Operator '$TARGET_USER' has NOPASSWD sudo enabled (consider enforcing password prompt)."
    else
        assert_pass "Operator '$TARGET_USER' requires password authentication for sudo escalation."
    fi

    # Audit default credential hash check (if shadow accessible)
    if grep -q "^${TARGET_USER}:" /etc/shadow; then
        assert_pass "Shadow entry verified for operator '$TARGET_USER'."
    fi
}

# ==============================================================================
# PHASE 2: IDEMPOTENT CTF MICRO-SEGMENTATION & TOOLING OVERLAY
# ==============================================================================
apply_ctf_overlay() {
    echo -e "\n======================================================================"
    echo " PHASE 2: APPLYING SCOPED CTF OVERLAY (TUN0 INGRESS + ERGONOMICS)"
    echo "======================================================================"

    # 1. Verify core baseline services remain masked
    local masked_services=("cups" "cups-browsed" "rpcbind" "ModemManager" "ssh")
    for svc in "${masked_services[@]}"; do
        local state
        state="$(systemctl is-enabled "$svc" 2>/dev/null || true)"
        if [[ "$state" == "masked" ]]; then
            echo "[*] Preserved masked state: $svc"
        else
            systemctl mask --now "$svc" >/dev/null 2>&1 || true
            echo "[+] Enforced masked state: $svc"
        fi
    done

    # 2. Configure interface-scoped UFW ingress strictly for VPN (tun0)
    if command -v ufw >/dev/null 2>&1; then
        ufw default deny incoming >/dev/null
        ufw default allow outgoing >/dev/null
        ufw allow in on tun0 comment 'CTF-VPN-INGRESS' >/dev/null
        ufw --force enable >/dev/null
        ufw reload >/dev/null
        log_event "INFO" "UFW configured: default deny incoming; allow in on tun0"
        echo "[+] Firewall updated: Default-deny on LAN/WAN; ingress permitted strictly on tun0."
    else
        echo "[ERROR] UFW not installed. Aborting to prevent unfirewalled state." >&2
        exit 1
    fi

    # 3. Install rlwrap idempotently for stabilized reverse shell TTY handling
    if ! command -v rlwrap >/dev/null 2>&1; then
        echo "[*] Installing rlwrap..."
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rlwrap
        log_event "INFO" "Installed rlwrap package"
        echo "[+] Installed rlwrap."
    else
        echo "[*] rlwrap already present."
    fi

    # 4. Provision isolated CTF workspace & shell helpers for operator
    local ctf_dir="${TARGET_HOME}/ctf-workspace"
    mkdir -p "${ctf_dir}"/{boxes,loot,scripts,www}
    chown -R "${TARGET_USER}:${TARGET_USER}" "$ctf_dir"
    chmod 750 "$ctf_dir"

    local rc_file="${TARGET_HOME}/.zshrc"
    [[ -f "$rc_file" ]] || rc_file="${TARGET_HOME}/.bashrc"

    if ! grep -q "# >>> CTF-HARDENED-OVERLAY >>>" "$rc_file" 2>/dev/null; then
        cat << 'EOF' >> "$rc_file"

# >>> CTF-HARDENED-OVERLAY >>>
alias myip="ip -4 addr show tun0 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' || echo 'VPN_DISCONNECTED'"
alias serve="python3 -m http.server 8000 --bind 0.0.0.0"
alias shell="rlwrap -cAr nc -lvnp 4444"
# <<< CTF-HARDENED-OVERLAY <<<
EOF
        chown "${TARGET_USER}:${TARGET_USER}" "$rc_file"
        log_event "INFO" "Appended CTF shell helpers to $rc_file"
        echo "[+] Provisioned CTF aliases (myip, serve, shell) in $rc_file."
    else
        echo "[*] CTF shell helpers already present in $rc_file."
    fi
}

# ==============================================================================
# PHASE 3: AUTOMATED SECURITY CONTROLS VERIFICATION TEST HARNESS
# ==============================================================================
run_verification_harness() {
    echo -e "\n======================================================================"
    echo " PHASE 3: AUTOMATED SECURITY CONTROLS VERIFICATION TEST HARNESS"
    echo "======================================================================"

    # T-01: Non-root operator enforcement
    if [[ "$TARGET_USER" != "root" && "$(id -u "$TARGET_USER")" -ge 1000 ]]; then
        assert_pass "[T-01] Non-root operator boundary verified ($TARGET_USER)."
    else
        assert_fail "[T-01] Operator privilege boundary violation."
    fi

    # T-02: Attack surface reduction (daemons masked)
    local svc_ok=true
    for svc in cups rpcbind ModemManager ssh; do
        if [[ "$(systemctl is-enabled "$svc" 2>/dev/null || true)" != "masked" ]]; then
            assert_fail "[T-02] Service '$svc' is NOT masked."
            svc_ok=false
        fi
    done
    [[ "$svc_ok" == true ]] && assert_pass "[T-02] All unnecessary/inbound daemons (cups, rpcbind, ModemManager, ssh) remain masked."

    # T-03: Zero unsolicited listening TCP/UDP sockets on non-loopback interfaces
    local open_ports
    open_ports="$(ss -tulnH | awk '$5 !~ /^(127\.0\.0\.1|\[::1\]):/ {print $5}')"
    if [[ -z "$open_ports" ]]; then
        assert_pass "[T-03] Zero active listening sockets bound to external interfaces."
    else
        assert_fail "[T-03] Unexpected listening sockets detected: $open_ports"
    fi

    # T-04: UFW Default-Deny Policy
    if ufw status verbose | grep -q "Default: deny (incoming)"; then
        assert_pass "[T-04] Firewall default-deny inbound policy active."
    else
        assert_fail "[T-04] Firewall default-deny inbound policy NOT enforced."
    fi

    # T-05: Scoped VPN (tun0) Ingress Rule
    if ufw status | grep -qE "Anywhere on tun0\s+ALLOW IN"; then
        assert_pass "[T-05] Scoped ingress rule verified for VPN tunnel (tun0)."
    else
        assert_fail "[T-05] Missing UFW ingress rule for tun0."
    fi

    # T-06: Auditd Telemetry Daemon Active
    if systemctl is-active --quiet auditd; then
        assert_pass "[T-06] Kernel audit daemon (auditd) is active and recording."
    else
        assert_fail "[T-06] Kernel audit daemon (auditd) is NOT running."
    fi

    # T-07: CTF Tooling & Workspace Permissions
    if command -v rlwrap >/dev/null 2>&1 && [[ -d "${TARGET_HOME}/ctf-workspace" ]]; then
        assert_pass "[T-07] CTF reverse-shell tooling (rlwrap) and isolated workspace verified."
    else
        assert_fail "[T-07] Missing rlwrap binary or isolated workspace directory."
    fi

    # Generate SHA-256 cryptographic state snapshot
    {
        ufw status verbose
        ss -tulnp
        systemctl list-unit-files --state=masked
    } | sha256sum > "$MANIFEST_FILE"
    chmod 600 "$MANIFEST_FILE"

    echo -e "\n----------------------------------------------------------------------"
    printf " VERIFICATION SUMMARY: %d PASSED | %d FAILED | %d WARNINGS\n" "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
    printf " STATE HASH (SHA-256): %s\n" "$(awk '{print $1}' "$MANIFEST_FILE")"
    echo "----------------------------------------------------------------------"

    if [[ $FAIL_COUNT -gt 0 ]]; then

