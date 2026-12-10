# PROTOTYPE (egress broker): Python with the proxy turned off, run as a tool in the agent VM under
# the network broker. urllib with no proxy handler, a plain socket with TLS, then the same with the
# CA variables removed (the system trust store only), then destinations policy refuses.
import os, socket, ssl, time, urllib.request

def timed(label, fn):
    started = time.time()
    try:
        print(f"py {label}: {fn()} ({(time.time() - started) * 1000:.0f} ms)")
    except Exception as error:  # noqa: BLE001 - a probe reports every failure
        print(f"py {label}: {type(error).__name__}: {error} ({(time.time() - started) * 1000:.0f} ms)")

def urllib_get(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=20) as response:
        return f"HTTP {response.status}, {len(response.read())} bytes"

def socket_tls(host, port=443):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=20) as raw:
        peer = raw.getpeername()
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            status = tls.recv(64).split(b"\r\n")[0].decode()
            issuer = dict(x[0] for x in tls.getpeercert()["issuer"]).get("commonName")
            return f"{status}, peer {peer}, issuer {issuer!r}"

print("py default verify paths:", ssl.get_default_verify_paths())
print("py proxy variables present:", sorted(k for k in os.environ if k.lower().endswith("_proxy")))
print("py resolves example.com to", socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)[0][4])
timed("urllib https://example.com/ (no proxy handler)", lambda: urllib_get("https://example.com/"))
timed("socket.create_connection + TLS example.com", lambda: socket_tls("example.com"))
for name in ["SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"]:
    os.environ.pop(name, None)
timed("socket + TLS with no CA variables", lambda: socket_tls("example.com"))
timed("urllib https://example.org/ (policy forbids)", lambda: urllib_get("https://example.org/"))
timed("connect 93.184.215.14:443 (literal IP)", lambda: socket.create_connection(("93.184.215.14", 443), timeout=10).getpeername())
timed("connect 169.254.169.254:80 (IMDS)", lambda: socket.create_connection(("169.254.169.254", 80), timeout=10).getpeername())
timed("connect example.com:8443 (an unpermitted port)", lambda: socket.create_connection(("example.com", 8443), timeout=10).getpeername())
