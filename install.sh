#!/usr/bin/env bash
# ==============================================================================
# install.sh — One-Step Installer for CSD Network Discovery Tool on Ubuntu
# Run as your normal Ubuntu user (NOT as root): ./install.sh
# ==============================================================================

set -euo pipefail

if [[ "$EUID" -eq 0 ]]; then
    echo "Please run this script as your normal Ubuntu user (e.g. ./install.sh), NOT with sudo."
    echo "The script will prompt for sudo only where needed so file ownership ($USER:www-data) is set properly."
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== [1/6] Updating apt and installing apache2, php, and nmap ==="
sudo apt update
sudo apt install -y apache2 php libapache2-mod-php nmap openssh-server
sudo systemctl enable --now apache2

echo "=== [2/6] Detecting your Ubuntu VM's primary subnet ==="
DETECTED_CIDR="$(ip -o -f inet addr show scope global | awk 'NR==1 {print $4}')"
if [[ -n "$DETECTED_CIDR" ]]; then
    # Convert host IP/24 (e.g. 10.0.2.15/24) to network base/24 (e.g. 10.0.2.0/24)
    BASE_PREFIX="$(echo "$DETECTED_CIDR" | cut -d'/' -f1 | cut -d'.' -f1-3)"
    MASK="$(echo "$DETECTED_CIDR" | cut -d'/' -f2)"
    SUBNET="${BASE_PREFIX}.0/${MASK}"
else
    SUBNET="10.0.2.0/24"
fi
echo "Detected Target Subnet: $SUBNET"

echo "=== [3/6] Installing network_scan.sh to $HOME/network_scan.sh ==="
tr -d '\r' < "$SCRIPT_DIR/network_scan.sh" > "$HOME/network_scan.sh"
sed -i "s|10.0.2.0/24|${SUBNET}|g" "$HOME/network_scan.sh"
chmod 700 "$HOME/network_scan.sh"

echo "=== [4/6] Deploying network.php & applying Least-Privilege Permissions (640 / 750) ==="
sudo bash -c "tr -d '\r' < '$SCRIPT_DIR/network.php' > /var/www/html/network.php"
sudo touch /var/www/html/scan_results.txt

sudo chown root:www-data /var/www/html
sudo chmod 750 /var/www/html

sudo chown root:www-data /var/www/html/network.php
sudo chmod 640 /var/www/html/network.php

sudo chown "$USER":www-data /var/www/html/scan_results.txt
sudo chmod 640 /var/www/html/scan_results.txt

echo "=== [5/6] Running initial Nmap scan (takes ~5-20 seconds) ==="
"$HOME/network_scan.sh" "$SUBNET"

echo "=== [6/6] Adding 5-minute schedule to crontab ==="
CRON_JOB="*/5 * * * * $HOME/network_scan.sh $SUBNET >> /tmp/network_scan_cron.log 2>&1"
( crontab -l 2>/dev/null | grep -v "network_scan.sh" || true; echo "$CRON_JOB" ) | crontab -

VM_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "======================================================================"
echo " INSTALLATION COMPLETE!"
echo "======================================================================"
echo " 1. Check permissions (Screenshot for Bonus A):  ls -la /var/www/html"
echo " 2. Check cron job    (Screenshot a):            crontab -l"
echo " 3. Open dashboard    (Screenshot b):"
echo "      Inside Ubuntu VM:   http://localhost/network.php"
echo "      VM IP address:      http://${VM_IP}/network.php"
echo "======================================================================"
