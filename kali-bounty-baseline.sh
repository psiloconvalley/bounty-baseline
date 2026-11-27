#!/usr/bin/env bash
# ==============================================================================
# Kali Linux Bug Bounty Baseline Hardening Engine & Test Harness
# Target Environment : VMware Workstation Endpoint (Guest)
# Standards          : CIS Kali/Debian, DoD STIG Aligned, Anti-Telemetry
# Usage:
#   sudo ./kali-bounty-baseline.sh                  # Interactive hardening
#   sudo ./kali-bounty-baseline.sh -y               # Non-interactive (Assume YES)
#   sudo ./kali-bounty-baseline.sh --dry-run        # Preview all mutations
#   sudo ./kali-bounty-baseline.sh --verify         # Audit posture
#   sudo ./kali-bounty-baseline.sh --test           # Run automated test harness
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

# --- Runtime Flags ---
DRY_RUN=false
VERIFY_ONLY=false
RUN_TESTS=false
NON_INTERACTIVE=false

for arg in "$@"; do
    case "$arg" in
        --dry-run)          DRY_RUN=true ;;
        --verify)           VERIFY_ONLY=true ;;
        --test)             RUN_TESTS=true ;;
        -y|--yes|--non-interactive) NON_INTERACTIVE=true ;;
        -h|--help)
            cat << 'EOF'
Kali Bug Bounty Baseline Hardening Tool

Usage: sudo ./kali-bounty-baseline.sh [OPTIONS]

Options:
  --dry-run           Simulate actions without writing files or mutating system state.
  --verify            Audit system against the hardening baseline and report compliance.
  --test              Execute the comprehensive internal test harness against active controls.
  -y, --yes           Non-interactive mode (assume YES to all intelligence prompts).
  -h, --help          Show this help menu.
EOF
            exit 0
            ;;
        *)
            echo "[-] Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

# --- Terminal Styling ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

LOG_FILE="/var/log/kali_baseline_$(date +%F_%H%M%S).log"

log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "${LOG_FILE:-/dev/null}"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "${LOG_FILE:-/dev/null}"; }
log_step()  { echo -e "${BLUE}[*]${NC} ${BOLD}$1${NC}" | tee -a "${LOG_FILE:-/dev/null}"; }
log_error() { echo -e "${RED}[-]${NC} $1" | tee -a "${LOG_FILE:-/dev/null}"; }

# --- Intelligence & User Prompts ---
prompt_user() {
    local prompt_text="$1"
    local default_choice="${2:-Y}" # Y or N

    if [[ "$NON_INTERACTIVE" == true ]]; then
        return 0
    fi

    local choice_str="[Y/n]"
    [[ "$default_choice" == "N" ]] && choice_str="[y/N]"

    while true; do
        echo -en "${YELLOW}[?]${NC} ${prompt_text} ${BOLD}${choice_str}${NC} " > /dev/tty
        read -r response < /dev/tty || response="$default_choice"
        response="${response:-$default_choice}"

        case "$response" in
            [Yy]* ) return 0 ;;
            [Nn]* ) return 1 ;;
            * ) echo "Please respond with 'y' or 'n'." > /dev/tty ;;
        esac
    done
}

# --- Execution & File Writers ---
run_cmd() {
    local desc="$1"
    shift
    if [[ "$DRY_RUN" == true ]]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} ${desc}: $*"
    else
        "$@"
    fi
}

write_file() {
    local target="$1"
    local content="$2"
    local permissions="${3:-0644}"
    local owner="${4:-root:root}"

    if [[ "$DRY_RUN" == true ]]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} Write -> ${target} (Perms: ${permissions}, Owner: ${owner})"
    else
        if [[ -f "$target" ]]; then
            cp -p "$target" "${BACKUP_DIR}/$(basename "$target").bak_$(date +%s)"
        fi
        mkdir -p "$(dirname "$target")"
        echo "$content" > "$target"
        chmod "$permissions" "$target"
        chown "$owner" "$target"
    fi
}

# ==============================================================================
# AUTOMATED TEST HARNESS & COMPLIANCE ENGINE
# ==============================================================================
run_test_suite() {
    echo -e "\n${CYAN}${BOLD}===================================================================${NC}"
    echo -e "${CYAN}${BOLD}       KALI BOUNTY BASELINE SECURITY CONTROLS TEST HARNESS         ${NC}"
    echo -e "${CYAN}${BOLD}===================================================================${NC}\n"

    local total_tests=0
    local passed_tests=0
    local failed_tests=0

    assert_test() {
        local test_id="$1"
        local description="$2"
        shift 2
        ((total_tests++))

        echo -en "${BLUE}[TEST ${test_id}]${NC} ${description} ... "
        if "$@" >/dev/null 2>&1; then
            echo -e "${GREEN}${BOLD}PASSED${NC}"
            ((passed_tests++))
        else
            echo -e "${RED}${BOLD}FAILED${NC}"
            ((failed_tests++))
        fi
    }

    # Group 1: Kernel Hardening Invariants
    assert_test "K-01" "ASLR is fully randomized (kernel.randomize_va_space == 2)" \
        test "$(sysctl -n kernel.randomize_va_space)" = "2"

    assert_test "K-02" "Kernel pointer leaks restricted (kernel.kptr_restrict == 2)" \
        test "$(sysctl -n kernel.kptr_restrict)" = "2"

    assert_test "K-03" "Kernel dmesg restricted to root (kernel.dmesg_restrict == 1)" \
        test "$(sysctl -n kernel.dmesg_restrict)" = "1"

    assert_test "K-04" "eBPF JIT compiler hardened (net.core.bpf_jit_harden == 2)" \
        test "$(sysctl -n net.core.bpf_jit_harden)" = "2"

    assert_test "K-05" "YAMA ptrace scope restricted (kernel.yama.ptrace_scope == 1)" \
        test "$(sysctl -n kernel.yama.ptrace_scope)" = "1"

    assert_test "K-06" "SUID core dumps disabled (fs.suid_dumpable == 0)" \
        test "$(sysctl -n fs.suid_dumpable)" = "0"

    # Group 2: Network & Anti-Leak Controls
    assert_test "N-01" "ICMP redirects rejected" \
        test "$(sysctl -n net.ipv4.conf.all.accept_redirects)" = "0"

    assert_test "N-02" "Loose/Strict Reverse Path Filtering active" \
        test "$(sysctl -n net.ipv4.conf.all.rp_filter)" != "0"

    assert_test "N-03" "UFW firewall service is active" \
        ufw status | grep -qw "active"

    assert_test "N-04" "UFW default incoming policy is set to DENY" \
        ufw status verbose | grep -q "deny (incoming)"

    assert_test "N-05" "Outbound NetBIOS (137/udp) is blocked" \
        ufw status verbose | grep -q "137/udp.*DENY OUT"

    assert_test "N-06" "Outbound LLMNR (5355/udp) is blocked" \
        ufw status verbose | grep -q "5355/udp.*DENY OUT"

    # Group 3: Daemon Attack Surface Reduction
    assert_test "D-01" "mDNS Avahi daemon is inactive" \
        ! systemctl is-active --quiet avahi-daemon

    assert_test "D-02" "mDNS Avahi daemon is masked" \
        systemctl is-enabled avahi-daemon 2>&1 | grep -qw "masked"

    assert_test "D-03" "CUPS printing daemon is inactive" \
        ! systemctl is-active --quiet cups

    assert_test "D-04" "SSH service is disabled from automatic boot" \
        ! systemctl is-enabled --quiet ssh

    # Group 4: File Permissions & Identity Isolation
    assert_test "F-01" "/etc/shadow permissions match 0600 or stricter" \
        stat -c "%a" /etc/shadow | grep -E -q '^(600|000)$'

    assert_test "F-02" "/etc/gshadow permissions match 0600 or stricter" \
        stat -c "%a" /etc/gshadow | grep -E -q '^(600|000)$'

    assert_test "F-03" "/root directory permissions match 0700" \
        test "$(stat -c "%a" /root)" = "700"

    assert_test "F-04" "Core dumps restricted in /etc/security/limits.d/" \
        grep -rq "hard core 0" /etc/security/limits.d/ /etc/security/limits.conf

    # Group 5: Local Auditd & Modprobe Boundaries
    assert_test "A-01" "Auditd daemon is enabled and running" \
        systemctl is-active --quiet auditd

    assert_test "A-02" "Identity files are monitored in loaded audit rules" \
        auditctl -l | grep -q "identity"

    assert_test "M-01" "USB mass storage is effectively blacklisted" \
        modprobe -n -v usb-storage | grep -E -q '(install /bin/true|install /bin/false)'

    echo -e "\n${CYAN}-------------------------------------------------------------------${NC}"
    echo -e "Test Results: ${GREEN}${passed_tests} Passed${NC}, ${RED}${failed_tests} Failed${NC}, Total Assertions: ${total_tests}"
    echo -e "${CYAN}-------------------------------------------------------------------${NC}\n"

    if [[ "$failed_tests" -eq 0 ]]; then
        echo -e "${GREEN}${BOLD}[SUCCESS] System baseline meets all verification criteria.${NC}"
        exit 0
    else
        echo -e "${RED}${BOLD}[FAILURE] System deviates from the expected security baseline.${NC}"
        exit 1
    fi
}

[[ "$RUN_TESTS" == true || "$VERIFY_ONLY" == true ]] && run_test_suite

# --- Pre-Flight Checks ---
if [[ $EUID -ne 0 ]]; then
    log_error "Execution requires root privileges: sudo $0"
    exit 1
fi

TARGET_USER="${SUDO_USER:-kali}"
if ! id "$TARGET_USER" >/dev/null 2>&1; then
    log_error "Target research user '${TARGET_USER}' does not exist on this endpoint."
    exit 1
fi

TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
TARGET_GROUP=$(id -gn "$TARGET_USER")
BACKUP_DIR="/root/baseline_backups_$(date +%F_%H%M%S)"

# ==============================================================================
# INTELLIGENT PRE-FLIGHT CHECKS & ENVIRONMENT DISCOVERY
# ==============================================================================
log_step "Pre-Flight: Discovering virtualization environment and active sessions..."

# 1. Hypervisor Detection
VIRT_TYPE=$(systemd-detect-virt || echo "unknown")
log_info "Detected virtualization layer: ${BOLD}${VIRT_TYPE}${NC}"
if [[ "$VIRT_TYPE" =~ ^(vmware|vmw)$ ]]; then
    log_info "VMware guest detected. Ensuring open-vm-tools compatibility..."
fi

# 2. Active Session Detection (Prevent locking out remote operators)
IS_SSH_SESSION=false
if [[ -n "${SSH_CLIENT:-}" || -n "${SSH_TTY:-}" || -n "${SSH_CONNECTION:-}" ]]; then
    IS_SSH_SESSION=true
    log_warn "ACTIVE SSH SESSION DETECTED!"
    log_warn "You are executing this hardening script over an active SSH terminal."
fi

# 3. Active Open Listeners
OPEN_PORTS=$(ss -tuln | grep -E 'LISTEN|UNCONN' || true)
if [[ -n "$OPEN_PORTS" ]]; then
    log_info "Current active local listening sockets:\n$OPEN_PORTS"
fi

# Initialize backup directory
if [[ "$DRY_RUN" == false ]]; then
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    log_info "Audit backup directory initialized at: $BACKUP_DIR"
fi

# ==============================================================================
# 1. PACKAGE HYGIENE & AUTOMATED UPGRADES
# ==============================================================================
log_step "1/7 Updating package indices and installing defense packages..."
export DEBIAN_FRONTEND=noninteractive

run_cmd "Update APT metadata" apt-get update -qq
run_cmd "Install core baseline packages" apt-get install -y -qq \
    ufw fail2ban unattended-upgrades apt-listchanges auditd audispd-plugins libpam-tmpdir needrestart >/dev/null

APT_AUTO_CONF='APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Download-Upgradeable-Packages "1";'
write_file "/etc/apt/apt.conf.d/20auto-upgrades" "$APT_AUTO_CONF" "0644"

# ==============================================================================
# 2. KERNEL & NETWORK STACK HARDENING
# ==============================================================================
log_step "2/7 Applying defensive sysctl kernel parameters..."

DISABLE_IPV6=true
if prompt_user "Disable IPv6 stack globally to prevent VPN/tunnel bypass leaks?" "Y"; then
    DISABLE_IPV6=true
else
    DISABLE_IPV6=false
    log_warn "Skipping IPv6 global disable. (Ensure VPN routing tables handle IPv6 securely!)"
fi

SYSCTL_CONF='# --- Network Anti-Spoofing & Leak Protection ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Disable ICMP & source routing
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# Reverse path filtering (Loose mode for VPN/multi-interface compatibility)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# --- Memory, Process & Execution Isolation ---
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2

# --- Filesystem Hardening & Core Dump Prevention ---
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2'

if [[ "$DISABLE_IPV6" == true ]]; then
    SYSCTL_CONF+='
# Complete IPv6 Stack Neutralization
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1'
fi

write_file "/etc/sysctl.d/99-bounty-hardening.conf" "$SYSCTL_CONF" "0644"
if [[ "$DRY_RUN" == false ]]; then
    sysctl --system >/dev/null 2>&1 || log_warn "Some sysctl keys could not be reloaded immediately (reboot recommended)."
fi

# ==============================================================================
# 3. ANTI-LEAKAGE CONTROLS & DAC PERMISSIONS
# ==============================================================================
log_step "3/7 Enforcing core dump suppression and sensitive file permissions..."

LIMITS_CONF='* hard core 0
* soft core 0
root hard core 0
root soft core 0'
write_file "/etc/security/limits.d/99-disable-core-dumps.conf" "$LIMITS_CONF" "0644"

COREDUMP_CONF='[Coredump]
Storage=none
ProcessSizeMax=0'
write_file "/etc/systemd/coredump.conf.d/disable.conf" "$COREDUMP_CONF" "0644"

if [[ "$DRY_RUN" == false ]]; then
    chmod 0600 /etc/shadow /etc/gshadow
    chmod 0644 /etc/passwd /etc/group
    chmod 0700 /root
    sed -i -E 's/^UMASK[[:space:]]+[0-9]+/UMASK\t\t027/' /etc/login.defs
fi

# ==============================================================================
# 4. FIREWALL & BROADCAST SILENCING (UFW)
# ==============================================================================
log_step "4/7 Configuring UFW and broadcast leak drop rules..."

if prompt_user "Reset and enforce strict UFW firewall policies (Default Deny Inbound)?" "Y"; then
    run_cmd "Reset existing firewall rules" ufw --force reset
    run_cmd "Set default incoming policy to deny" ufw default deny incoming
    run_cmd "Set default outgoing policy to allow" ufw default allow outgoing
    run_cmd "Set low logging rate" ufw logging low

    # Suppress discovery broadcasts from leaking to hypervisor bridge
    run_cmd "Drop outbound NetBIOS Name Service (137)" ufw deny out proto udp to any port 137
    run_cmd "Drop outbound NetBIOS Datagram (138)" ufw deny out proto udp to any port 138
    run_cmd "Drop outbound LLMNR (5355)" ufw deny out proto udp to any port 5355
    run_cmd "Drop outbound mDNS (5353)" ufw deny out proto udp to any port 5353

    # If operator is connected over SSH, prompt before cutting the wire
    if [[ "$IS_SSH_SESSION" == true ]]; then
        if prompt_user "You are on SSH. Allow SSH port 22 in UFW to maintain connection?" "Y"; then
            run_cmd "Allow SSH port 22" ufw allow in 22/tcp
        fi
    fi

    run_cmd "Enable UFW firewall" ufw --force enable
fi

# ==============================================================================
# 5. ATTACK SURFACE REDUCTION & DAEMON PURGING
# ==============================================================================
log_step "5/7 Masking unused listening daemons and blacklisting dangerous modules..."

UNWANTED_SERVICES=("avahi-daemon" "cups" "cups-browsed" "rpcbind" "bluetooth" "ModemManager")

for svc in "${UNWANTED_SERVICES[@]}"; do
    if systemctl list-unit-files | grep -qw "$svc"; then
        run_cmd "Disable service: $svc" systemctl disable --now "$svc"
        run_cmd "Mask service: $svc" systemctl mask "$svc"
    fi
done

SSH_HARDENING='PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
AllowAgentForwarding no
AllowTcpForwarding no'
write_file "/etc/ssh/sshd_config.d/99-bounty-hardening.conf" "$SSH_HARDENING" "0600"

if [[ "$IS_SSH_SESSION" == false ]]; then
    if prompt_user "Disable inbound SSH daemon completely?" "Y"; then
        run_cmd "Disable SSH daemon" systemctl disable --now ssh
    fi
else
    log_warn "Active SSH session in progress: Leaving SSH running. Config hardened at /etc/ssh/sshd_config.d/."
fi

MODPROBE_BLACKLIST='# Disable unneeded/vulnerable legacy network protocols
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
install n-hdlc /bin/true

# Prevent USB mass storage mounts inside VM
install usb-storage /bin/true

# Block unneeded legacy filesystems
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true'
write_file "/etc/modprobe.d/99-bounty-blacklist.conf" "$MODPROBE_BLACKLIST" "0644"

# ==============================================================================
# 6. LOCAL AUDIT TELEMETRY (AUDITD)
# ==============================================================================
log_step "6/7 Configuring local auditd security rules..."

AUDIT_RULES='# Delete existing rules and set buffer
-D
-b 8192
-f 1

# Identity & Authentication Tracking
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege_escalation
-w /etc/sudoers.d/ -p wa -k privilege_escalation

# Privilege Escalation Syscalls
-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -k priv_mutations
-a always,exit -F arch=b32 -S setuid,setgid,setreuid,setregid -k priv_mutations

# Network Configuration Integrity
-w /etc/network/ -p wa -k network_config
-w /etc/netplan/ -p wa -k network_config
-w /etc/resolv.conf -p wa -k network_dns
-w /etc/ufw/ -p wa -k ufw_firewall'

write_file "/etc/audit/rules.d/99-bounty-baseline.rules" "$AUDIT_RULES" "0640"

if [[ "$DRY_RUN" == false ]]; then
    augenrules --load >/dev/null 2>&1 || systemctl restart auditd || true
    systemctl enable auditd >/dev/null 2>&1 || true
fi

# ==============================================================================
# 7. ISOLATED WORKSPACE & SHELL OPSEC
# ==============================================================================
log_step "7/7 Setting up isolated workspace & shell hygiene for '${TARGET_USER}'..."

if [[ -n "$TARGET_HOME" && -d "$TARGET_HOME" ]]; then
    BOUNTY_ROOT="$TARGET_HOME/bounty"

    if [[ "$DRY_RUN" == true ]]; then
        echo -e "${YELLOW}[DRY-RUN]${NC} Provision workspace at: ${BOUNTY_ROOT}"
    else
        mkdir -p "$BOUNTY_ROOT"/{targets,recon,loot,reports,scripts,payloads}
        chmod 0700 "$BOUNTY_ROOT"
        find "$BOUNTY_ROOT" -type d -exec chmod 0700 {} +
        chown -R "${TARGET_USER}:${TARGET_GROUP}" "$BOUNTY_ROOT"

        for rc in ".bashrc" ".zshrc"; do
            USER_RC="${TARGET_HOME}/${rc}"
            if [[ -f "$USER_RC" && ! $(grep -q "BOUNTY_OPSEC_INITIALIZED" "$USER_RC") ]]; then
                cat << 'EOF' >> "$USER_RC"

# --- BOUNTY_OPSEC_INITIALIZED ---
export HISTCONTROL=ignorespace:ignoredups:erasedups
export HISTSIZE=10000
export HISTFILESIZE=20000
umask 077
alias rm='rm -I --preserve-root'
EOF
                chown "${TARGET_USER}:${TARGET_GROUP}" "$USER_RC"
            fi
        done
    fi
fi

# ==============================================================================
# POST-PROVISIONING VERIFICATION INVOCATION
# ==============================================================================
echo ""
log_info "Hardening baseline application complete."

if prompt_user "Execute automated verification test harness now?" "Y"; then
    run_test_suite
else
    echo -e "You can run the tests at any time using: ${CYAN}sudo $0 --test${NC}"
fi
