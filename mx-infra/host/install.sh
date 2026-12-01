#!/bin/bash
# Cloud-init invokes this file from the verified source checkout on AL2023 ARM64.
set -euo pipefail
cd /opt/nightmail
H=/opt/nightmail/mx-infra/host
C=/etc/nightmail-mx
dnf -y install docker unbound unbound-anchor bind-utils iptables chrony
# The monitored reference is the link-local Amazon Time Sync Service.
cat >/etc/chrony.conf <<'CHRONY'
server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4
driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
CHRONY
systemctl enable chronyd
systemctl restart chronyd
systemctl enable --now docker amazon-ssm-agent
install -d -m 0750 -g 65532 "$C/tls"
install -d -m 0755 "$C/rspamd"
install -d -m 0700 /var/lib/nightmail-mx
install -d -m 0755 /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
journalctl --flush

# Host-network nonroot gateway binds 25, not any of the privileged ports below it.
echo 'net.ipv4.ip_unprivileged_port_start = 25' >/etc/sysctl.d/90-nightmail-mx.conf
sysctl -p /etc/sysctl.d/90-nightmail-mx.conf
printf 'nameserver 127.0.0.1\noptions edns0\n' >"$C/resolv.conf"
# Start from the validator's compiled-in root anchor and maintain it with RFC 5011.
install -d -o unbound -g unbound /var/lib/unbound
runuser -u unbound -- unbound-anchor -a /var/lib/unbound/root.key || test "$?" -eq 1
test -s /var/lib/unbound/root.key

# Local content checks only. No controller, signing, external submission, Redis, fuzzy servers, or remote maps.
for mod in antivirus asn aws_s3 bayes_expiry bimi clickhouse contextal dcc dkim_signing elastic external_relay \
  external_services fuzzy_check gpt greylist history_redis http_headers known_senders metadata_exporter \
  metric_exporter multimap mx_check neural neural_autolearn p0f phishing ratelimit rbl replies reputation \
  rspamd_update spamassassin spamtrap surbl url_redirector; do
  echo 'enabled = false;' >"$C/rspamd/$mod.conf"
done
for worker in proxy controller fuzzy; do echo 'enabled = false;' >"$C/rspamd/worker-$worker.inc"; done
cat > "$C/rspamd/worker-normal.inc" <<'RSPAMD'
bind_socket = "0.0.0.0:11333";
allow_file_and_shm_inputs = false;
RSPAMD
cat > "$C/rspamd/options.inc" <<'RSPAMD'
filters = "chartable,dkim,regexp";
max_message = 67108864;
dns { nameserver = ["172.29.84.1:53"]; }
explicit_modules = ["settings"];
local_addrs = [];
RSPAMD
echo 'level = "warning";' >"$C/rspamd/logging.inc"
touch "$C/no-bayes.conf"

install -m 0644 "$H"/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mx-log-ship.service mx-network.service mx-resolver.service
REV=$(git rev-parse HEAD)
image=$(cat "$C/image")
if [[ -n "$image" ]]; then
  registry=${image%%/*}
  auth=$(mktemp -d /run/mx-image-auth.XXXXXX)
  trap 'rm -rf -- "$auth"' EXIT
  aws ecr get-login-password --region us-east-2 | docker --config "$auth" login --username AWS --password-stdin "$registry"
  docker --config "$auth" pull --platform linux/arm64 "$image"
else
  ! grep -qx 'MAILGW_MX_HOSTNAME=inbound.mx.nightmail.dev' "$C/gateway.env" || exit 1
  DOCKER_BUILDKIT=0 docker build --label "org.opencontainers.image.revision=$REV" -t "nightmail-mailgw:$REV" gateway
fi
systemctl enable --now mx-scanner@clamd.service mx-scanner@rspamd.service
# The owner installs TLS after provisioning. Let the supervised gateway retry independently of bootstrap.
systemctl enable --now --no-block mx-gateway.service
