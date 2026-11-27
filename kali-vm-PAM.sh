#!/usr/bin/env bash
# ==============================================================================
# Kali VM Lock Screen & PAM Desync Resolver (VMware Workstation Guest)
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[-] Must run as root: sudo $0" >&2
    exit 1
fi

TARGET_USER="${SUDO_USER:-kali}"

echo "[*] 1. Resetting any active PAM account lockouts..."
faillock --user "$TARGET_USER" --reset 2>/dev/null || true

echo "[*] 2. Adjusting PAM lockout thresholds (Preventing instant lockouts)..."
# Set lockout threshold to 10 attempts and unlock time to 2 minutes
if [[ -f /etc/security/faillock.conf ]]; then
    sed -i 's/^deny =.*/deny = 10/' /etc/security/faillock.conf || echo "deny = 10" >> /etc/security/faillock.conf
    sed -i 's/^unlock_time =.*/unlock_time = 120/' /etc/security/faillock.conf || echo "unlock_time = 120" >> /etc/security/faillock.conf
fi

echo "[*] 3. Disabling buggy guest screensaver (Host handles physical lock)..."
# Prevent xfce4-screensaver from hanging on VM wake
apt-get remove -y -qq xfce4-screensaver light-locker 2>/dev/null || true

# Turn off DPMS display sleep inside the guest session
sudo -u "$TARGET_USER" xfconf-query -c xfce4-session -p /startup/screensaver/type -s "" 2>/dev/null || true
sudo -u "$TARGET_USER" xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/blank-on-ac -s 0 2>/dev/null || true
sudo -u "$TARGET_USER" xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/dpms-on-ac-sleep -s 0 2>/dev/null || true
sudo -u "$TARGET_USER" xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/dpms-on-ac-off -s 0 2>/dev/null || true

echo ""
echo "[+] Done! Lock screen desync and PAM lockouts resolved."
echo "    - You will no longer be locked out by a hanging guest screensaver."
echo "    - Your host OS lock screen continues to protect the physical machine."
