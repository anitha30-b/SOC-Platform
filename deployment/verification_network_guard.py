"""Python socket guard for isolated local verification, loaded as sitecustomize.

Tests can use loopback services. Non-local Python socket operations are denied.
This is a test guard, not an OS sandbox for arbitrary native binaries.
"""
import ipaddress
import sys


def _loopback(address):
    if isinstance(address, tuple):
        address = address[0] if address else None
    if isinstance(address, bytes):
        address = address.decode('ascii', errors='replace')
    if isinstance(address, str) and address.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(address).is_loopback
    except (ValueError, TypeError):
        return False


def _guard(event, args):
    if event in {'socket.connect', 'socket.bind'}:
        address = args[1] if len(args) > 1 else None
        # Filesystem Unix sockets do not perform remote network access.
        if isinstance(address, (str, bytes)) and address.startswith(b'/' if isinstance(address, bytes) else '/'):
            return
        if not _loopback(address):
            raise RuntimeError('Isolated verification blocked a non-loopback Python socket operation.')
    elif event in {'socket.getaddrinfo', 'socket.gethostbyname', 'socket.gethostbyaddr'}:
        if not args or not _loopback(args[0]):
            raise RuntimeError('Isolated verification blocked external hostname resolution.')
    elif event == 'socket.getnameinfo':
        if not args or not _loopback(args[0]):
            raise RuntimeError('Isolated verification blocked external hostname resolution.')
    elif event == 'socket.sendto':
        if len(args) < 2 or not _loopback(args[-1]):
            raise RuntimeError('Isolated verification blocked a non-loopback Python datagram.')


sys.addaudithook(_guard)
