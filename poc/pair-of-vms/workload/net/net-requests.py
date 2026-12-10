# PROTOTYPE (egress broker): requests with the environment ignored, plus urllib and getpeername.
import socket
import ssl
import sys
import urllib.request

import requests

url = sys.argv[1]
session = requests.Session()
session.trust_env = False
try:
    response = session.get(url, timeout=20)
    print(f"python requests: {response.status_code} {len(response.content)} bytes (verify={requests.utils.DEFAULT_CA_BUNDLE_PATH})")
except Exception as error:
    print(f"python requests: error: {type(error).__name__}: {error}")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(url, timeout=20) as response:
        print(f"python urllib: {response.status} {len(response.read())} bytes")
except Exception as error:
    print(f"python urllib: error: {error}")
host = url.split("/")[2]
addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
print(f"python getaddrinfo {host}: {' '.join(addresses)}")
with socket.create_connection((host, 443), timeout=20) as raw:
    print(f"python getpeername: {raw.getpeername()[:2]} sockname: {raw.getsockname()[:2]}")
    with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
        print(f"python ssl: {tls.version()} issuer={dict(x[0] for x in tls.getpeercert()['issuer']).get('commonName')}")
