#!/bin/bash
set -euo pipefail
bridge=mx-scan
# Drop before routing or DNAT, including while the Docker daemon rebuilds its own chains.
ensure() { local tool=$1 table=$2 chain=$3; shift 3
  "$tool" -w -t "$table" -C "$chain" "$@" 2>/dev/null || "$tool" -w -t "$table" -I "$chain" 1 "$@"
}
# Fixed IPv4 ENIs for the private intake in both AZs. Root's journal shipper still reaches them.
for endpoint in 10.84.0.43 10.84.0.107; do
  ensure iptables filter OUTPUT -d "$endpoint/32" -m owner --uid-owner 65532 -j DROP
done
ensure iptables raw PREROUTING -i "$bridge" -d 169.254.0.0/16 -j DROP
ensure ip6tables raw PREROUTING -i "$bridge" -d fd00:ec2::254/128 -j DROP
# Scanners reach the bridge's validating DNS and public HTTPS updates only. They cannot reach private hosts or log intake.
ensure iptables raw PREROUTING -i "$bridge" -d 10.0.0.0/8 -j DROP
ensure iptables raw PREROUTING -i "$bridge" -d 192.168.0.0/16 -j DROP
for chain in MX-SCAN-IN MX-SCAN-OUT; do
  if ! iptables -w -nL "$chain" >/dev/null 2>&1; then iptables -w -N "$chain"; fi
done
# Install as one replacement: no permissive window on restart.
iptables-restore -w --noflush <<'RULES'
*filter
-F MX-SCAN-IN
-A MX-SCAN-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A MX-SCAN-IN -d 172.29.84.1 -p udp --dport 53 -j ACCEPT
-A MX-SCAN-IN -d 172.29.84.1 -p tcp --dport 53 -j ACCEPT
-A MX-SCAN-IN -j DROP
-F MX-SCAN-OUT
-A MX-SCAN-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A MX-SCAN-OUT -d 172.16.0.0/12 -j DROP
-A MX-SCAN-OUT -p tcp --dport 443 -j RETURN
-A MX-SCAN-OUT -j DROP
COMMIT
RULES
ensure iptables filter DOCKER-USER -i "$bridge" -j MX-SCAN-OUT
ensure iptables filter INPUT -i "$bridge" -j MX-SCAN-IN
docker network inspect mx-scanners >/dev/null 2>&1 || docker network create --driver bridge --ipv6=false \
  --subnet 172.29.84.0/28 --gateway 172.29.84.1 --opt com.docker.network.bridge.name="$bridge" \
  --opt com.docker.network.bridge.enable_icc=false mx-scanners
test "$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}} {{.EnableIPv6}} {{(index .IPAM.Config 0).Gateway}}' mx-scanners)" = "$bridge false 172.29.84.1"
