#!/usr/bin/env bash
# ==============================================================================
# Architecture : High-Assurance Endpoint Hardening & Verification Engine
# Target OS    : Kali Linux / Debian Testing-Derived Distributions
# Standard     : CIS Debian Benchmark (Adapted), Kernel Self-Protection Project
# ==============================================================================

set -euo pipefail
umask 027

# --- Global Constants & Runtime Flags ---
readonly SCRIPT_NAME="${0##*/}"
readonly TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
readonly LOG_FILE="/var/log/endpoint_hardening_${TIMESTAMP}.log"
readonly BACKUP_DIR="/root/hardening_backups_${TIMESTAMP}"

DRY_RUN=false
VERIFY_ONLY=false
NON_INTERACTIVE=false

# Terminal Color Styling
if [[ -t 1 ]]; then
    readonly C_RED=$'\033[0;31m'
    readonly C_GREEN=$'\033[0;32m'
    readonly C_YELLOW=$'\033[1;33m'
    readonly C_BLUE=$'\033[0;34m'
    readonly C_CYAN=$'\033[0;36m'
    readonly C_BOLD=$'\033[1m'
    readonly C_RESET=$'\033[0m'
else
    readonly C_RED=""
    readonly C_GREEN=""
    readonly C_YELLOW=""
    readonly C_BLUE=""
    readonly C_CYAN=""
    readonly C_BOLD=""
    readonly C_RESET=""
fi

# --- Logging Engine ---
log_info()  { printf "%b[+]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*" | tee -a "${LOG_FILE}"; }
log_warn()  { printf "%b[!]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" | tee -a "${LOG_FILE}"; }
log_step()  { printf "%b[*]%b %b%s%b\n" "${C_BLUE}" "${C_RESET}" "${C_BOLD}" "$*" "${C_RESET}" | tee -a "${LOG_FILE}"; }
log_error() { printf "%b[-]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2 | tee -a "${LOG_FILE}"; }
fail()      { log_error "$*"; exit 1; }

# --- Interactive Prompts ---
prompt_user() {
    local prompt_text="$1"
    local default_choice="${2:-Y}"

    if [[ "${NON_INTERACTIVE}" == true ]]; then
        [[ "${default_choice}" =~ ^[Yy]$ ]] && return 0 || return 1
    fi

    local choice_str="[Y/n]"
    [[ "${default_choice}" =~ ^[Nn]$ ]] && choice_str="[y/N]"

    while true; do
        printf "%b[?]%b %s %b%s%b " "${C_YELLOW}" "${C_RESET}" "${prompt_text}" "${C_BOLD}" "${choice_str}" "${C_RESET}" > /dev/tty
        local response
        if ! read -r response < /dev/tty; then
            response="${default_choice}"
        fi
        response="${response:-${default_choice}}"

        case "${response}" in
            [Yy]*) return 0 ;;
            [Nn]*) return 1 ;;
            *) printf "Invalid selection. Please enter 'y' or 'n'.\n" > /dev/tty ;;
        esac
    done
}

# --- Atomic File System Operations ---
atomic_write() {
    local target="$1"
    local content="$2"
    local perms="${3:-0644}"
    local owner="${4:-root:root}"

    if [[ "${DRY_RUN}" == true ]]; then
        log_info "[DRY-RUN] Staging write -> ${target} [Perms: ${perms}, Owner: ${owner}]"
        return 0
    fi

    if [[ -f "${target}" ]]; then
        local target_dir
        target_dir="$(dirname "${target}")"
        mkdir -p "${BACKUP_DIR}${target_dir}"
        cp -p "${target}" "${BACKUP_DIR}${target}"
    fi

    local temp_file
    temp_file="$(mktemp "${target}.tmp.XXXXXX")"

    printf "%s\n" "${content}" > "${temp_file}"
    chmod "${perms}" "${temp_file}"
    chown "${owner}" "${temp_file}"

    mv -f "${temp_file}" "${target}"
}

# --- Execution Boundary & Identity Verification Engine ---
verify_execution_context() {
    if [[ "$(id -u)" -ne 0 ]]; then
        fail "Execution halted: This defensive harness must be executed as root (e.g., via sudo)."
    fi

    if [[ -z "${SUDO_USER:-}" || "${SUDO_USER}" == "root" ]]; then
        fail "Execution halted: Direct root execution prohibited. Invoke via sudo from a standard non-root operator account."
    fi

    TARGET_USER="${SUDO_USER}"

    local user_entry
    if ! user_entry="$(getent passwd "${TARGET_USER}")"; then
        fail "Unable to resolve target identity [${TARGET_USER}] within system database."
    fi

    TARGET_UID="$(echo "${user_entry}" | cut -d: -f3)"
    TARGET_GID="$(echo "${user_entry}" | cut -d: -f4)"
    TARGET_HOME="$(echo "${user_entry}" | cut -d: -f6)"

    if [[ "${TARGET_UID}" -lt 1000 ]]; then
        fail "Security Violation: SUDO_USER [${TARGET_USER}] is a reserved system identity (UID ${TARGET_UID} < 1000)."
    fi

    if [[ ! -d "${TARGET_HOME}" ]]; then
        fail "Corrupted state: Home directory [${TARGET_HOME}] for user [${TARGET_USER}] does not exist."
    fi

    log_info "Security Context Validated: Operator=${TARGET_USER} (UID=${TARGET_UID}, GID=${TARGET_GID}) Home=${TARGET_HOME}"
}

# --- Assertion & Verification Harness ---
run_assertion_suite() {
    printf "\n%b===================================================================%b\n" "${C_CYAN}${C_BOLD}" "${C_RESET}"
    printf "%b       SECURITY CONTROLS SPECIFICATION AUDIT REPORT               %b\n" "${C_CYAN}${C_BOLD}" "${C_RESET}"
    printf "%b===================================================================%b\n" "${C_CYAN}${C_BOLD}" "${C_RESET}"

    local total_tests=0
    local passed_tests=0
    local failed_tests=0

    assert_control() {
        local test_id="$1"
        local description="$2"
        shift 2
        total_tests=$((total_tests + 1))

        printf "[%b%s%b] %-52s ... " "${C_BLUE}" "${test_id}" "${C_RESET}" "${description}"
        if eval "$@" >/dev/null 2>&1; then
            printf "%b[PASS]%b\n" "${C_GREEN}${C_BOLD}" "${C_RESET}"
            passed_tests=$((passed_tests + 1))
        else
            printf "%b[FAIL]%b\n" "${C_RED}${C_BOLD}" "${C_RESET}"
            failed_tests=$((failed_tests + 1))
        fi
    }

    # Kernel & Memory Boundaries
    assert_control "K-01" "ASLR is fully randomized" '[[ "$(sysctl -n kernel.randomize_va_space)" -eq 2 ]]'
    assert_control "K-02" "Kernel pointer leaks restricted" '[[ "$(sysctl -n kernel.kptr_restrict)" -eq 2 ]]'
    assert_control "K-03" "Kernel dmesg restricted to root" '[[ "$(sysctl -n kernel.dmesg_restrict)" -eq 1 ]]'
    assert_control "K-04" "eBPF JIT hardening enabled" '[[ "$(sysctl -n net.core.bpf_jit_harden)" -eq 2 ]]'
    assert_control "K-05" "YAMA ptrace scope restricted" '[[ "$(sysctl -n kernel.yama.ptrace_scope)" -ge 1 ]]'
    assert_control "K-06" "SUID core dumps fully disabled" '[[ "$(sysctl -n fs.suid_dumpable)" -eq 0 ]]'

    # Network Hardening
    assert_control "N-01" "ICMP redirects rejected" '[[ "$(sysctl -n net.ipv4.conf.all.accept_redirects)" -eq 0 ]]'
    assert_control "N-02" "Reverse path filtering active" '[[ "$(sysctl -n net.ipv4.conf.all.rp_filter)" -ge 1 ]]'
    assert_control "N-03" "UFW state active" 'ufw status | grep -qw "active"'
    assert_control "N-04" "UFW incoming policy set to DROP/DENY" 'ufw status verbose | grep -q "deny (incoming)"'

    # File System & DAC
    assert_control "F-01" "Shadow file DAC permissions match 0600" '[[ "$(stat -c "%a" /etc/shadow)" =~ ^(600|000)$ ]]'
    assert_control "F-02" "Root home directory DAC isolated" '[[ "$(stat -c "%a" /root)" == "700" ]]'
    assert_control "F-03" "Limits.d core dumps disabled" 'grep -rq "hard core 0" /etc/security/limits.d/'
    assert_control "F-04" "Shared memory (/dev/shm) mounted noexec" 'mount | grep -E "\s/dev/shm\s" | grep -q "noexec"'

    # Audit & Subsystems
    assert_control "A-01" "Auditd daemon active and running" 'systemctl is-active --quiet auditd'
    assert_control "A-02" "Security audit baseline loaded" 'auditctl -l | grep -qw "identity"'

    # Authentication & Bootloader
    assert_control "S-01" "Raw root account is locked" 'passwd -S root | grep -qw "L"'
    assert_control "S-02" "Boot allocator defense set in GRUB" 'grep -q "init_on_alloc=1" /etc/default/grub'

    printf "\n%bControl Assertions: %d Total | %b%d Passed%b | %b%d Failed%b\n\n" \
        "${C_BOLD}" "${total_tests}" "${C_GREEN}" "${passed_tests}" "${C_RESET}" "${C_RED}" "${failed_tests}" "${C_RESET}"

    [[ "${failed_tests}" -eq 0 ]] || return 1
}

# --- Command Line Interface ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --verify) VERIFY_ONLY=true; shift ;;
        -y|--yes|--non-interactive) NON_INTERACTIVE=true; shift ;;
        -h|--help)
            cat << EOF
Usage: sudo ./${SCRIPT_NAME} [OPTIONS]

Defensive Systems Engineering Baseline Harness.
Options:
  --dry-run              Simulate configuration mutations without touching disk.
  --verify               Run compliance assertion test suite and exit.
  -y, --non-interactive  Run in automated mode assuming safe defaults.
  -h, --help             Display system manual.
EOF
            exit 0
            ;;
        *) fail "Unrecognized parameter: $1" ;;
    esac
done

# --- Runtime Execution Entrypoint ---
verify_execution_context

if [[ "${VERIFY_ONLY}" == true ]]; then
    run_assertion_suite
    exit 0
fi

[[ "${DRY_RUN}" == false ]] && mkdir -p -m 0700 "${BACKUP_DIR}"

# ==============================================================================
# PHASE 1: KERNEL SELF-PROTECTION (KSPP) & SYSCTL HARDENING
# ==============================================================================
log_step "Phase 1/8: Enforcing Kernel Self-Protection (KSPP) Baseline..."

SYSCTL_PAYLOAD='# Network Anti-Spoofing & Broadcast Protections
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1

# Process, Memory & Boundary Controls
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2

# Filesystem Protections
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2'

if prompt_user "Disable global external IPv6 stack?" "Y"; then
    SYSCTL_PAYLOAD+=$'\n# Scoped IPv6 Stack Disablement\nnet.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1'
fi

SYSCTL_TARGET="/etc/sysctl.d/99-endpoint-hardening.conf"
atomic_write "${SYSCTL_TARGET}" "${SYSCTL_PAYLOAD}"

if [[ "${DRY_RUN}" == false ]]; then
    sysctl --system >/dev/null 2>&1 || sysctl -p "${SYSCTL_TARGET}" >/dev/null 2>&1
    for rp in /proc/sys/net/ipv4/conf/*/rp_filter; do
        [[ -f "${rp}" ]] && echo 1 > "${rp}" 2>/dev/null || true
    done
fi

# ==============================================================================
# PHASE 2: MEMORY DUMP & DAC SYSTEM PERMISSIONS
# ==============================================================================
log_step "Phase 2/8: Restricting Memory Dumps & Enforcing Strict DAC Permissions..."

atomic_write "/etc/security/limits.d/99-disable-core-dumps.conf" \
'* hard core 0
* soft core 0
root hard core 0
root soft core 0'

mkdir -p /etc/systemd/coredump.conf.d
atomic_write "/etc/systemd/coredump.conf.d/disable.conf" \
'[Coredump]
Storage=none
ProcessSizeMax=0'

if [[ "${DRY_RUN}" == false ]]; then
    chmod 0600 /etc/shadow /etc/gshadow
    chmod 0644 /etc/passwd /etc/group
    chmod 0700 /root
    sed -i -E 's/^UMASK[[:space:]]+[0-9]+/UMASK\t\t027/' /etc/login.defs
fi

# ==============================================================================
# PHASE 3: HOST FIREWALL (UFW) BOUNDARY & PROTOCOL SILENCING
# ==============================================================================
log_step "Phase 3/8: Enforcing Host Firewall Policy & Protocol Silencing..."

if prompt_user "Enforce Host Firewall Policy (UFW Drop-In)?" "Y"; then
    if ! command -v ufw >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq && apt-get install -y -qq ufw >/dev/null
    fi

    if [[ "${DRY_RUN}" == false ]]; then
        ufw --force reset >/dev/null 2>&1
        ufw default deny incoming >/dev/null 2>&1
        ufw default allow outgoing >/dev/null 2>&1

        # Drop link-local protocol discovery (OPSEC network silence)
        ufw deny out proto udp to any port 137 >/dev/null 2>&1
        ufw deny out proto udp to any port 138 >/dev/null 2>&1
        ufw deny out proto udp to any port 5355 >/dev/null 2>&1
        ufw deny out proto udp to any port 5353 >/dev/null 2>&1

        # Preserve remote management channel if under SSH session
        if [[ -n "${SSH_CLIENT:-}" || -n "${SSH_TTY:-}" || -n "${SSH_CONNECTION:-}" ]]; then
            log_warn "Active SSH session identified. Opening port 22/tcp to prevent connection drop."
            ufw allow in 22/tcp >/dev/null 2>&1
        fi

        ufw --force enable >/dev/null 2>&1
    fi
fi

# ==============================================================================
# PHASE 4: AUDIT LOGGING (AUDITD) TELEMETRY
# ==============================================================================
log_step "Phase 4/8: Configuring Kernel Security Auditing Engine..."

if ! command -v auditd >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq auditd >/dev/null
fi

atomic_write "/etc/audit/rules.d/99-defensive-baseline.rules" \
'-D
-b 8192
-f 1
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege_escalation
-w /etc/sudoers.d/ -p wa -k privilege_escalation
-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -k priv_mutations
-a always,exit -F arch=b32 -S setuid,setgid,setreuid,setregid -k priv_mutations' "0640"

if [[ "${DRY_RUN}" == false ]]; then
    command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1 || true
    systemctl restart auditd 2>/dev/null || true
fi

# ==============================================================================
# PHASE 5: WORKSPACE ISOLATION & PRIVILEGE BOUNDARY AUDIT
# ==============================================================================
log_step "Phase 5/8: Auditing Sudoers Backdoors & Isolating Research Workspace..."

SUDOERS_KALI="/etc/sudoers.d/kali-grant-root"
if [[ -f "${SUDOERS_KALI}" ]]; then
    log_warn "Permissive privilege escalation backdoor identified: ${SUDOERS_KALI}"
    if prompt_user "Revoke NOPASSWD unrestricted execution for default accounts?" "Y"; then
        atomic_write "${SUDOERS_KALI}" "${TARGET_USER} ALL=(ALL:ALL) ALL" "0440"
    fi
fi

RESEARCH_ROOT="${TARGET_HOME}/research_workspace"
if [[ "${DRY_RUN}" == false ]]; then
    mkdir -p "${RESEARCH_ROOT}"/{targets,evidence,loot,reports,scripts}
    chmod 0700 "${RESEARCH_ROOT}"
    chown -R "${TARGET_UID}:${TARGET_GID}" "${RESEARCH_ROOT}"
fi

# ==============================================================================
# PHASE 6: VOLATILE STORAGE & MOUNT ISOLATION (/dev/shm)
# ==============================================================================
log_step "Phase 6/8: Hardening Shared Memory (/dev/shm) Mount Options..."

if ! grep -q "shm.*noexec" /etc/fstab; then
    if prompt_user "Enforce noexec/nosuid mount options on /dev/shm?" "Y"; then
        if [[ "${DRY_RUN}" == false ]]; then
            echo "tmpfs /dev/shm tmpfs defaults,noexec,nodev,nosuid 0 0" >> /etc/fstab
            mount -o remount,noexec,nodev,nosuid /dev/shm 2>/dev/null || true
        fi
    fi
fi

# ==============================================================================
# PHASE 7: BOOT-TIME KERNEL ALLOCATOR HARDENING (GRUB)
# ==============================================================================
log_step "Phase 7/8: Applying Kernel Boot-Time Allocator Defense (GRUB)..."

GRUB_DEF_FILE="/etc/default/grub"
if [[ -f "${GRUB_DEF_FILE}" ]] && command -v update-grub >/dev/null 2>&1; then
    KSPP_BOOT_PARAMS="init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 slab_nomerge pti=on vsyscall=none"
    if ! grep -q "init_on_alloc=1" "${GRUB_DEF_FILE}"; then
        if prompt_user "Inject KSPP memory-clearing parameters into GRUB bootloader?" "Y"; then
            if [[ "${DRY_RUN}" == false ]]; then
                sed -i -E "s/GRUB_CMDLINE_LINUX_DEFAULT=\"([^\"]*)\"/GRUB_CMDLINE_LINUX_DEFAULT=\"\1 ${KSPP_BOOT_PARAMS}\"/" "${GRUB_DEF_FILE}"
                update-grub >/dev/null 2>&1 || true
                log_info "Bootloader memory allocator defense configured (Applies on next reboot)."
            fi
        fi
    fi
fi

# ==============================================================================
# PHASE 8: AUTHENTICATION ROBUSTNESS (LOCK ROOT & PAM)
# ==============================================================================
log_step "Phase 8/8: Enforcing Account Protection & Locking Raw Root Password..."

if [[ "${DRY_RUN}" == false ]]; then
    passwd -l root >/dev/null 2>&1 || true

    PAM_FAILLOCK_CONF="/etc/security/faillock.conf"
    if [[ -d "/etc/security" ]]; then
        atomic_write "${PAM_FAILLOCK_CONF}" \
'dir = /var/run/faillock
audit
silent
deny = 5
fail_interval = 900
unlock_time = 900' "0644"
    fi
fi

# ==============================================================================
# EXECUTION FINISHED: VERIFICATION SUITE
# ==============================================================================
log_info "Hardening sequence complete. Executing verification assertions..."
run_assertion_suite
