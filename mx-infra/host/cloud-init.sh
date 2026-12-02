#!/bin/bash
set -euo pipefail
cat >/usr/local/sbin/install-nightmail-mx <<'INSTALL'
#!/bin/bash
set -euo pipefail
dnf install -y git
install -d /opt/nightmail
cd /opt/nightmail
git init -q
git fetch --depth=1 https://github.com/anomalyco/nightmail.git @REVISION@
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = @REVISION@
install -d -m 0750 /etc/nightmail-mx
printf %s @ENV64@ | base64 -d > /etc/nightmail-mx/gateway.env
printf '%s\n' '@GATEWAY_IMAGE@' > /etc/nightmail-mx/image
printf '%s\n' '@SIGNING_MODE@' > /etc/nightmail-mx/signing-mode
printf '%s\n' '@PARAMETER@' > /etc/nightmail-mx/parameter
printf '%s\n' '@LOG_URL@' > /etc/nightmail-mx/log-url
bash mx-infra/host/install.sh
touch /var/lib/nightmail-mx/installed
INSTALL
chmod 0755 /usr/local/sbin/install-nightmail-mx
cat >/etc/systemd/system/mx-bootstrap.service <<'UNIT'
[Unit]
Description=Install pinned MX host release
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/lib/nightmail-mx/installed
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/install-nightmail-mx
Restart=on-failure
RestartSec=30
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now --no-block mx-bootstrap.service
