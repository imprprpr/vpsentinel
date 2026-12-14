#!/usr/bin/env bash
# Micro-VPS (1GB RAM / 1-2 vCPU) Kernel, Network, Memory & Service Optimization
# Usage: sudo bash scripts/optimize-low-mem-vps.sh [--disable-cloud-agent]
set -euo pipefail

DISABLE_CLOUD_AGENT=false
if [ "${1:-}" = "--disable-cloud-agent" ]; then
  DISABLE_CLOUD_AGENT=true
fi

IFACE=$(ip -o -4 route show to default | awk '{print $5; exit}')
IFACE=${IFACE:-ens3}

echo "[1/6] Ensuring 2GB Swapfile..."
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "[2/6] Enabling zram (512MiB zstd, priority 100) if supported..."
if modprobe zram 2>/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd-zram-generator >/dev/null 2>&1 || true
  cat <<'EOF' > /etc/systemd/zram-generator.conf
[zram0]
zram-size = 512
compression-algorithm = zstd
swap-priority = 100
EOF
  systemctl daemon-reload
  systemctl restart systemd-zram-setup@zram0.service 2>/dev/null || true
fi

echo "[3/6] Applying BBR + live fq qdisc + 1GB-safe TCP/UDP buffer tuning..."
cat <<'EOF' > /etc/sysctl.d/99-tcp-bbr-tuning.conf
fs.file-max = 1000000
vm.swappiness = 10
vm.vfs_cache_pressure = 50
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 65536
net.core.wmem_default = 65536
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 100000
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_max_tw_buckets = 50000
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
EOF
sysctl --system >/dev/null
tc qdisc replace dev "$IFACE" root fq || true

cat <<EOF > /etc/systemd/system/ens3-fq.service
[Unit]
Description=Ensure fq qdisc on ${IFACE} for BBR
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/sbin/tc qdisc replace dev ${IFACE} root fq
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF

echo "[4/6] Disabling non-essential bloat daemons & capping journald..."
BLOAT_SERVICES=(
  fwupd.service ModemManager.service udisks2.service
  multipathd.service multipathd.socket rpcbind.service rpcbind.socket
  unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer motd-news.timer
)
if [ "$DISABLE_CLOUD_AGENT" = "true" ]; then
  BLOAT_SERVICES+=(
    snap.oracle-cloud-agent.oracle-cloud-agent.service
    snap.oracle-cloud-agent.oracle-cloud-agent-updater.service
    snapd.service snapd.socket snapd.seeded.service
  )
fi
for svc in "${BLOAT_SERVICES[@]}"; do
  systemctl disable --now "$svc" 2>/dev/null || true
done
chmod -x /etc/update-motd.d/91-release-upgrade /etc/update-motd.d/90-updates-available 2>/dev/null || true

mkdir -p /etc/systemd/journald.conf.d
cat <<'EOF' > /etc/systemd/journald.conf.d/size.conf
[Journal]
SystemMaxUse=30M
RuntimeMaxUse=15M
MaxRetentionSec=7day
EOF
systemctl restart systemd-journald
journalctl --vacuum-size=20M >/dev/null 2>&1 || true

echo "[5/6] Configuring 0-memory kernel SSH brute-force rate limiting..."
if ! iptables -C INPUT -p tcp --dport 22 -m state --state NEW -m hashlimit --hashlimit-above 10/min --hashlimit-burst 15 --hashlimit-mode srcip --hashlimit-name ssh_limit -j DROP 2>/dev/null; then
  SSH_LINE=$(iptables -L INPUT -n --line-numbers | awk '$7=="dpt:22" {print $1; exit}')
  if [ -n "${SSH_LINE:-}" ]; then
    iptables -I INPUT "$SSH_LINE" -p tcp --dport 22 -m state --state NEW -m hashlimit --hashlimit-above 10/min --hashlimit-burst 15 --hashlimit-mode srcip --hashlimit-name ssh_limit -j DROP
    mkdir -p /etc/iptables && iptables-save > /etc/iptables/rules.v4
  fi
fi

echo "[6/6] Applying CPU/memory priority overrides for x-ui and vpsentinel..."
if systemctl list-unit-files | grep -q '^x-ui\.service'; then
  mkdir -p /etc/systemd/system/x-ui.service.d
  cat <<'EOF' > /etc/systemd/system/x-ui.service.d/override.conf
[Service]
Nice=-10
LimitNOFILE=1048576
Environment="GOMEMLIMIT=220MiB"
Environment="GOGC=75"
EOF
fi

if systemctl list-unit-files | grep -q '^vpsentinel\.service'; then
  mkdir -p /etc/systemd/system/vpsentinel.service.d
  cat <<'EOF' > /etc/systemd/system/vpsentinel.service.d/override.conf
[Service]
Nice=5
MemoryHigh=180M
MemoryMax=280M
EOF
fi

systemctl daemon-reload
systemctl enable ens3-fq.service
systemctl restart x-ui 2>/dev/null || true
systemctl restart vpsentinel 2>/dev/null || true

echo "Optimization complete."
free -h
tc qdisc show dev "$IFACE"
