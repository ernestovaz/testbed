import ipaddress
import os


def check_runtime_dns(text):
    servers = []
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if fields and fields[0] == 'nameserver':
            if len(fields) != 2:
                raise RuntimeError('invalid nameserver')
            servers.append(ipaddress.ip_address(fields[1]))
        if fields and fields[0] in ('search', 'domain') and fields[1:] not in ([], ['.']):
            raise RuntimeError('unexpected DNS search')
    if not servers or any(not address.is_loopback for address in servers):
        raise RuntimeError('DNS is not loopback-only')

def netcheck():
    interfaces = []
    for name in os.listdir('/sys/class/net'):
        path = '/sys/class/net/' + name + '/flags'
        if os.path.isfile(path) and int(open(path).read(), 16) & 1:
            interfaces.append(name)
    if interfaces != ['lo']:
        raise RuntimeError('unexpected UP interfaces: ' + repr(interfaces))
    routes = open('/proc/net/route').read().splitlines()[1:]
    if routes:
        raise RuntimeError('IPv4 routes: ' + repr(routes))
    for line in open('/proc/net/ipv6_route'):
        fields = line.split()
        flags = int(fields[8], 16)
        if flags & 1 and not flags & 0x200:
            destination = ipaddress.IPv6Address(int(fields[0], 16))
            if fields[9] != 'lo' or not destination.is_loopback or int(fields[1], 16) != 128:
                raise RuntimeError('usable non-loopback IPv6 route: ' + line)
    for line in open('/proc/net/if_inet6'):
        fields = line.split()
        if fields[5] != 'lo' or not ipaddress.IPv6Address(int(fields[0], 16)).is_loopback:
            raise RuntimeError('non-loopback IPv6 address: ' + line)
    check_runtime_dns(open('/etc/resolv.conf').read())
    if any(k.lower().endswith('_proxy') and v for k, v in os.environ.items()):
        raise RuntimeError('proxy environment')
    return os.readlink('/proc/self/ns/net')
