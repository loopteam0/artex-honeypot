#!/usr/bin/env bash
# Set up artex-honeypot on a fresh Ubuntu/Debian server and expose it to the
# internet. Run as root from the repository directory.
#
#   Stage 1:  sudo ./deploy/setup.sh
#             Installs Docker and the firewall, moves your real sshd to
#             ADMIN_SSH_PORT (22 stays open too, so this session survives),
#             starts the honeypot with its fake SSH on 2222.
#
#   Then, from your own machine, in a NEW terminal:
#             ssh -p <ADMIN_SSH_PORT> you@server       # must work!
#
#   Stage 2:  sudo ./deploy/setup.sh --take-22
#             Stops the real sshd listening on 22 and gives 22 to the honeypot.
#
# Settings (env vars, or edit .env afterwards and run `docker compose up -d`):
#   ADMIN_SSH_PORT       your real SSH port             (default 22022)
#   HONEYPOT_WEBHOOK     Slack-style alert webhook URL  (default none)
#   HONEYPOT_PUBLIC_URL  e.g. https://portal.example.org (default: derived)
#   HONEYPOT_BRAND       portal name                    (default Meridian Ops Portal)
#   HONEYPOT_LURE=1      enable the counter-intelligence lure
#   HONEYPOT_BURN=1      enable token burn
set -euo pipefail

ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-22022}"
cd "$(dirname "$0")/.."
REPO="$PWD"

log() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31merror: %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
[[ -f docker-compose.yml ]] || die "run from the artex-honeypot repository"
[[ "$ADMIN_SSH_PORT" =~ ^[0-9]+$ && "$ADMIN_SSH_PORT" != 22 && "$ADMIN_SSH_PORT" != 2222 ]] \
  || die "ADMIN_SSH_PORT must be a number other than 22 and 2222"

sshd_drop_in=/etc/ssh/sshd_config.d/00-admin-port.conf

restart_sshd() {
  # Ubuntu 22.10+ uses socket activation: systemd itself holds the port and
  # ignores later Port changes. is-enabled is unreliable for it (generated
  # units), so stop and mask it whenever the unit exists.
  sshd -t || die "sshd config invalid; not restarting"
  if systemctl cat ssh.socket >/dev/null 2>&1; then
    systemctl stop ssh.socket || true
    systemctl mask ssh.socket >/dev/null
    systemctl daemon-reload
  fi
  systemctl enable ssh.service >/dev/null 2>&1 || true
  systemctl restart ssh 2>/dev/null || systemctl restart sshd
}

# wait_port <port> <want: up|down>: wait up to 15s for a listener state.
wait_port() {
  for _ in $(seq 30); do
    if ss -ltn "sport = :$1" | grep -q LISTEN; then [[ $2 == up ]] && return 0
    else [[ $2 == down ]] && return 0; fi
    sleep 0.5
  done
  return 1
}

firewall_egress() {
  # The container may not open connections out, except DNS + HTTPS when a
  # webhook is configured (alerts). Replies to inbound traffic are allowed.
  local chain=HONEYPOT-EGRESS
  iptables -N "$chain" 2>/dev/null || iptables -F "$chain"
  iptables -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  if grep -q '^HONEYPOT_WEBHOOK=.\+' .env; then
    iptables -A "$chain" -p udp --dport 53 -j RETURN
    iptables -A "$chain" -p tcp --dport 53 -j RETURN
    iptables -A "$chain" -p tcp --dport 443 -j RETURN
  fi
  iptables -A "$chain" -j DROP
  iptables -C DOCKER-USER -i br-honeynet ! -o br-honeynet -j "$chain" 2>/dev/null \
    || iptables -I DOCKER-USER -i br-honeynet ! -o br-honeynet -j "$chain"
  # Survive reboots.
  cat >/etc/systemd/system/honeypot-egress.service <<EOF
[Unit]
Description=artex-honeypot egress firewall
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
ExecStart=$REPO/deploy/setup.sh --egress-only
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable honeypot-egress.service >/dev/null
}

if [[ "${1:-}" == "--egress-only" ]]; then
  firewall_egress
  exit 0
fi

if [[ "${1:-}" == "--take-22" ]]; then
  [[ -f "$sshd_drop_in" ]] || die "run stage 1 first"
  ADMIN_SSH_PORT="$(awk '/^Port/{print $2; exit}' "$sshd_drop_in")"
  log "Removing port 22 from the real sshd (admin SSH stays on $ADMIN_SSH_PORT)"
  printf 'Port %s\n' "$ADMIN_SSH_PORT" >"$sshd_drop_in"
  # Make sure no other Port line keeps 22.
  sed -i 's/^\s*Port\s\+22\s*$/# &  (moved by artex-honeypot setup)/' /etc/ssh/sshd_config
  restart_sshd
  if ! wait_port "$ADMIN_SSH_PORT" up || ! wait_port 22 down; then
    # Roll back: never leave the host without a reachable sshd.
    printf 'Port 22\nPort %s\n' "$ADMIN_SSH_PORT" >"$sshd_drop_in"
    restart_sshd
    die "sshd did not move cleanly to $ADMIN_SSH_PORT; rolled back, 22 still open"
  fi
  ufw delete allow 22/tcp >/dev/null 2>&1 || true
  sed -i 's/^HP_SSH_PORT=.*/HP_SSH_PORT=22/' .env
  docker compose up -d
  log "Done. Fake SSH is on 22; your SSH is on $ADMIN_SSH_PORT."
  exit 0
fi

log "Installing Docker and firewall"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl ufw iptables >/dev/null
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker

log "Moving real sshd to port $ADMIN_SSH_PORT (22 stays open until --take-22)"
printf 'Port 22\nPort %s\n' "$ADMIN_SSH_PORT" >"$sshd_drop_in"
restart_sshd
wait_port "$ADMIN_SSH_PORT" up || die "sshd is not listening on $ADMIN_SSH_PORT"

log "Host firewall: only SSH reaches the host itself"
# Docker-published honeypot ports bypass ufw by design; ufw guards the host.
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow "$ADMIN_SSH_PORT"/tcp >/dev/null
ufw allow 22/tcp >/dev/null
ufw --force enable >/dev/null

log "Writing .env"
if [[ ! -f .env ]]; then
  cat >.env <<EOF
HP_SSH_PORT=2222
HONEYPOT_BRAND=${HONEYPOT_BRAND:-Meridian Ops Portal}
HONEYPOT_WEBHOOK=${HONEYPOT_WEBHOOK:-}
HONEYPOT_PUBLIC_URL=${HONEYPOT_PUBLIC_URL:-}
HONEYPOT_LURE=${HONEYPOT_LURE:-}
HONEYPOT_BURN=${HONEYPOT_BURN:-}
EOF
  chmod 600 .env
fi

log "Starting the honeypot"
mkdir -p data
chown 65532:65532 data
chmod 700 data
docker compose up -d --build

log "Blocking the container's outbound connections"
firewall_egress

ip="$(curl -fsS4 --max-time 5 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
cat <<EOF

$(printf '\033[1;32m')Stage 1 done.$(printf '\033[0m')

  Portal:  http://$ip/   https://$ip/   (self-signed certificate)
  Fake:    FTP $ip:21, Redis $ip:6381, SSH $ip:2222 (moves to 22 in stage 2)
  Report:  cd $REPO && docker compose exec honeypot /artex-honeypot report -data /data

NEXT, from your own machine in a NEW terminal (keep this one open):

    ssh -p $ADMIN_SSH_PORT <user>@$ip

Only if that works, give port 22 to the honeypot:

    sudo $REPO/deploy/setup.sh --take-22

Check your cloud provider's firewall / security group also allows
TCP 80, 443, 21, 22, 6381 and $ADMIN_SSH_PORT inbound.
EOF
