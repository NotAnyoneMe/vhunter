#!/data/data/com.termux/files/usr/bin/bash
#
# VHunter - Termux setup script
# Maintainer: Hasan (@MLBOR)
# Based on HostHunter by Andreas Georgiou (@superhedgy)
#
# Run with:  bash termux_setup.sh

set -e

echo "[*] Updating Termux packages..."
pkg update -y && pkg upgrade -y

echo "[*] Installing system dependencies..."
# rust + clang + make + openssl-dev are needed to build the 'cryptography' package on Termux
pkg install -y python rust clang make openssl binutils libffi

echo "[*] Installing Python dependencies..."
# NOTE: do NOT run 'pip install --upgrade pip' on Termux - pip is managed
# as a Termux system package, and self-upgrading it is blocked/forbidden
# to avoid breaking that package. Termux's bundled pip is fine as-is.
pip install -r requirements.txt

echo ""
echo "[+] Setup complete."
echo "[+] Run it with:  python3 vhunter.py <targets.txt>"
echo "[+] Or:           python3 vhunter.py -t 8.8.8.8 -o vhosts.csv"