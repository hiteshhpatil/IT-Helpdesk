#!/usr/bin/env bash
# Read-only Linux diagnostic snapshot for the IT Helpdesk project.
set -u

echo "===== SYSTEM ====="
uname -a
echo
echo "===== DISK USAGE ====="
df -h
echo
echo "===== MEMORY ====="
free -h
echo
echo "===== IP ADDRESSES ====="
ip addr
echo
echo "===== ROUTES ====="
ip route
echo
echo "===== LISTENING SOCKETS ====="
ss -tuln
echo
echo "===== TOP PROCESSES ====="
ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -n 12
echo
echo "===== RECENT SYSTEM ERRORS ====="
journalctl -p err -n 20 --no-pager 2>/dev/null || echo "journalctl unavailable or permission restricted"
