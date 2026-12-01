"""Run inside each actual scanner's network namespace before mailgw may start. No metadata request or credential read."""
import errno
import socket
import sys

for family, address in [(socket.AF_INET, "169.254.169.254"), (socket.AF_INET6, "fd00:ec2::254")]:
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        if family == socket.AF_INET6 and exc.errno == errno.EAFNOSUPPORT:
            continue  # IPv6 is unavailable even before connect_ex.
        raise
    with sock:
        sock.settimeout(2)
        result = sock.connect_ex((address, 80))
        if family == socket.AF_INET6 and result in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            continue
        if result not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT, errno.EAGAIN):
            sys.exit(f"Scanner network has unexpected metadata reachability: {address} ({result})")
