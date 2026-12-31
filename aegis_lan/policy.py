"""Pure address-set planner. Explicit deny ranges never overlap trusted addresses."""
from ipaddress import ip_address, ip_network, IPv4Address, IPv6Address
from urllib.parse import urlsplit
from hashlib import sha256
import json

MODES=("CLOSED_BOOK","RESTRICTED_INTERNET","OPEN_INTERNET","MONITOR")
DEFAULTS={"closed-book":"CLOSED_BOOK","restricted-internet":"RESTRICTED_INTERNET","open-internet":"OPEN_INTERNET"}
LOCAL=("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","224.0.0.0/4","240.0.0.0/4",
       "0.0.0.0/8","fc00::/7","fe80::/10","ff00::/8")
LOOP=("127.0.0.0/8","::1/128","0.0.0.0/32","::/128")

def host(value):
    if not isinstance(value,str) or '%' in value: raise ValueError("Use a literal IPv4 or IPv6 host address.")
    ip=ip_address(value.strip())
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or getattr(ip,"ipv4_mapped",None) or (ip.version==4 and int(ip)==2**32-1):
        raise ValueError("Use an ordinary unicast host address, not a special, scoped or mapped address.")
    return str(ip)

def trusted_hosts(values):
    if not isinstance(values,list) or len(values)>16: raise ValueError("Enter at most 16 trusted host IP addresses.")
    return sorted(set(host(x) for x in values))

def teacher_host(url):
    u=urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:
        raise ValueError("Use the configured HTTPS teacher URL with a literal IP address.")
    ip=ip_address(u.hostname)
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or getattr(ip,"ipv4_mapped",None) or '%' in u.hostname:
        raise ValueError("Teacher address must be a stable unicast IP.")
    if u.port is not None and not 1<=u.port<=65535:raise ValueError("Invalid server port.")
    return str(ip)

def interval(value):
    s=str(value).strip()
    if "-" in s:
        a,b=map(ip_address,s.split("-",1))
        if a.version!=b.version or int(a)>int(b):raise ValueError("Invalid address range")
        return (a.version,int(a),int(b))
    n=ip_network(s,strict=False)
    return n.version,int(n.network_address),int(n.broadcast_address)

def merge(xs):
    out=[]
    for ver,start,end in sorted(xs):
        if out and out[-1][0]==ver and start<=out[-1][2]+1:
            v,a,b=out[-1];out[-1]=(v,a,max(b,end))
        else:out.append((ver,start,end))
    return out

def difference(base, exceptions):
    out=[]
    for ver,start,end in merge(base):
        cursor=start
        for v,a,b in merge(exceptions):
            if v!=ver or b<cursor or a>end:continue
            if a>cursor:out.append((ver,cursor,min(end,a-1)))
            cursor=max(cursor,b+1)
            if cursor>end:break
        if cursor<=end:out.append((ver,cursor,end))
    return out

def render_range(r):
    ver,a,b=r; cls=IPv4Address if ver==4 else IPv6Address
    return str(cls(a)) if a==b else str(cls(a))+"-"+str(cls(b))

def plan(mode,teacher,extra,local_networks):
    if mode not in MODES:raise ValueError("Invalid LAN mode")
    teacher=str(ip_address(teacher));extra=trusted_hosts(extra)
    if mode=="MONITOR":return []
    if mode=="CLOSED_BOOK" and extra:raise ValueError("Closed-book mode allows only teacher and loopback. Use restricted mode for other trusted IPs.")
    if mode=="OPEN_INTERNET":
        if not isinstance(local_networks,list) or len(local_networks)>256:raise ValueError("Invalid or oversized local route inventory")
        networks=[]
        for item in local_networks:
            n=ip_network(item,strict=False)
            if n.prefixlen==0:continue
            networks.append(str(n))
        base=[interval(x) for x in (*LOCAL,*networks)]
    else:base=[interval("0.0.0.0/0"),interval("::/0")]
    ranges=difference(base,[interval(x) for x in (*LOOP,teacher,*extra)])
    if not ranges or len(ranges)>300:raise ValueError("Policy has unsupported number of deny ranges.")
    return [render_range(x) for x in ranges]

def allowed_by_plan(remote,deny):
    try:
        a=ip_address(remote.split("%")[0])
        if getattr(a,"ipv4_mapped",None):a=a.ipv4_mapped
        return not any(v==a.version and start<=int(a)<=end for v,start,end in map(interval,deny))
    except ValueError:return False

def digest(obj):
    return sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()
