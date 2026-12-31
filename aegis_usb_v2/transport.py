"""Connect to an operator-selected IP while verifying the configured TLS identity.

Neither a route override nor a changed interface changes the expected certificate.
No redirects or HTTP proxies are used for explicit routes.
"""
import http.client
import io
import socket
import ssl
from ipaddress import ip_address
from urllib.parse import urlsplit
from urllib.error import HTTPError

LEGACY_IDENTITY = "192.168.112.1"
LOCAL_ROUTE = "127.0.0.1"

def route_ip(value):
    if not isinstance(value,str) or "%" in value:
        raise ValueError("Connect IP must be a literal, unscoped IP address.")
    ip=ip_address(value)
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or getattr(ip,"ipv4_mapped",None) or (ip.version==4 and int(ip)==2**32-1):
        raise ValueError("Connect IP must be a unicast or loopback address.")
    return str(ip)

def server_parts(url):
    u=urlsplit(url)
    if (u.scheme!="https" or not u.hostname or u.username is not None or u.password is not None
            or u.path not in ("","/") or u.query or u.fragment or "%" in u.hostname):
        raise ValueError("Use an HTTPS teacher URL containing only its certificate identity and optional port.")
    if u.port is not None and not 1<=u.port<=65535:
        raise ValueError("Invalid server port.")
    return u.hostname, u.port or 443

def server_url(host,port):
    # IPv6 literal support on the client; the existing teacher HTTP listener is IPv4.
    return f"https://{('['+host+']') if ':' in host else host}:{port}"

class RoutedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self,identity,port,connect_ip,context,timeout=4):
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Full certificate and hostname verification is required.")
        super().__init__(identity,port,context=context,timeout=timeout)
        self.route=route_ip(connect_ip)
        self.tls_context=context

    def connect(self):
        raw=socket.create_connection((self.route,self.port),self.timeout)
        try:
            # identity is derived ONLY from the configured URL, never from discovery
            # or the transport address. Wrap before transmitting HTTP or credentials.
            self.sock=self.tls_context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

def routed_post(url,connect_ip,context,path,body):
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("Absolute API path required.")
    identity,port=server_parts(url)
    conn=RoutedHTTPSConnection(identity,port,connect_ip,context)
    try:
        conn.request("POST",path,body=body,headers={"Content-Type":"application/json"})
        with conn.getresponse() as resp:
            if resp.status!=200:
                # Do not follow a redirect to a new certificate identity or IP.
                raise HTTPError(url.rstrip("/")+path,resp.status,resp.reason,resp.headers,io.BytesIO(resp.read(8192)))
            data=resp.read(2_000_001)
            if len(data)>2_000_000:
                raise ValueError("Teacher response too large.")
            return data
    finally:
        conn.close()
