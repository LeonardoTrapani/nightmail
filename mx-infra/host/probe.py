"""Run inside each actual scanner's network namespace before mailgw may start. No metadata request or credential read."""
import errno
import socket
import sys

for family, address in [(socket.AF_INET, "169.254.169.254"), (socket.AF_INET6, "fd00:ec2::254")]:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        result = sock.connect_ex((address, 80))
        if result not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT, errno.EAGAIN):
            sys.exit(f"Scanner network has unexpected metadata reachability: {address} ({result})")
