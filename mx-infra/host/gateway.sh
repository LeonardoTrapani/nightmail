#!/bin/bash
set -euo pipefail
C=/etc/nightmail-mx
for scanner in mx-clamd mx-rspamd; do
  test "$(docker inspect -f '{{.HostConfig.NetworkMode}} {{.State.Running}}' "$scanner")" = 'mx-scanners true'
  pid=$(docker inspect -f '{{.State.Pid}}' "$scanner")
  test "$pid" -gt 1
  test "$(readlink /proc/self/ns/net)" != "$(readlink "/proc/$pid/ns/net")"
  nsenter -t "$pid" -n /usr/bin/python3 -I /opt/nightmail/mx-infra/host/probe.py
done
test -s "$C/tls/cert.pem"
test -s "$C/tls/key.pem"
# Fail closed until the owner has installed this entry's key and matching, unexpired chain.
host=$(sed -n 's/^MAILGW_MX_HOSTNAME=//p' "$C/gateway.env")
openssl x509 -in "$C/tls/cert.pem" -checkend 0 -noout
openssl verify -verify_hostname "$host" -untrusted "$C/tls/cert.pem" "$C/tls/cert.pem"
umask 077
token=$(aws ssm get-parameter --region us-east-2 --name "$(cat "$C/parameter")" --with-decryption --query Parameter.Value --output text && printf .)
# Preserve the parameter bytes; command substitution would otherwise remove trailing newlines from the seed.
token=${token%$'\n.'}
file_env=MAILGW_MX_API_TOKEN_FILE=/run/mx-token
if [[ -f "$C/signing-mode" ]]; then
  case "$(cat "$C/signing-mode")" in
    ed25519) [[ "$token" =~ ^[0-9a-f]{64}$ ]] || exit 1; file_env=MAILGW_MX_SIGNING_KEY_FILE=/run/mx-token ;;
    hmac) ;;
    *) exit 1 ;;
  esac
fi
[[ "$token" =~ ^[[:graph:]]{32,}$ ]]
printf '%s' "$token" >/run/mx-gateway/token
chown 0:65532 /run/mx-gateway/token
chmod 0440 /run/mx-gateway/token
unset token
ip=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')
test -n "$ip"
rev=$(git -C /opt/nightmail rev-parse HEAD)
image=$(cat "$C/image")
if [[ -n "$image" ]]; then
  # Inspect the exact registry digest on every start; never launch a mutable tag.
  test "$(docker image inspect -f '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "linux/arm64 $rev"
else
  test "$host" != inbound.mx.nightmail.dev
  image="nightmail-mailgw:$rev"
fi
exec docker run --rm --ulimit nofile=32768:32768 --name mx-gateway --network host --log-driver journald --cap-drop ALL \
  --security-opt no-new-privileges --env-file "$C/gateway.env" --user 65532:65532 \
  --mount type=bind,src=/run/mx-gateway/token,dst=/run/mx-token,readonly -e "$file_env" \
  -e MAILGW_MODE=mx -e MAILGW_BIND="$ip" -e MAILGW_MX_PORT=25 -e MAILGW_HEALTH_BIND="$ip" -e MAILGW_HEALTH_PORT=8080 \
  -e MAILGW_MX_SCAN_SLOTS=4 -e MAILGW_MX_CLAMD_ADDR=127.0.0.1:3310 -e MAILGW_MX_RSPAMD_URL=http://127.0.0.1:11333 \
  -e MAILGW_CERT=/tls/cert.pem -e MAILGW_KEY=/tls/key.pem -v "$C/tls:/tls:ro" -v "$C/resolv.conf:/etc/resolv.conf:ro" \
  --pull=never "$image"
