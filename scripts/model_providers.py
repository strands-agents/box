#!/usr/bin/env python3
"""Write and check the routes of resources/packs/model-providers/pack.toml.

  model_providers.py check --catalog snapshot.txt
  model_providers.py observe --opencode PROGRAM --catalog snapshot.txt --out seen.jsonl
  model_providers.py write --catalog snapshot.txt --seen seen.jsonl

The catalog is OpenCode's own list of providers, the one in its program:
packages/core/src/models-dev/snapshot.txt in https://github.com/anomalyco/opencode, at the tag of a release.

`check` compares each route with the catalog, and fails when a route sends its key to a host, or in a
header, that the catalog does not have for that provider, and when a provider's chat API has no route. It
then names each host in another domain than the provider's documentation: a person looks at those.

`observe` gives OpenCode a made-up key for each provider of its catalog and one prompt for each way it
calls a provider, behind a proxy that dials nothing: the proxy ends TLS with a certificate of its own,
notes the host, the path, and the header that holds the key, and answers 401. `write` turns the notes
into one optional route for each provider. The catalog names each provider and its variable; what
OpenCode sends decides the host and the header. OpenCode takes that host from the catalog, which other
people write, so a wrong entry there becomes a wrong row here. `write` names each host that is new or
changed: check each one against the provider's own documentation before you commit it.
"""
import argparse, collections, concurrent.futures, http.server, json, os, pathlib, re, socketserver, ssl
import subprocess, tempfile, threading, time, urllib.parse

MADE_UP = "made-up-key-for-"
PACK = pathlib.Path(__file__).parent.parent / "resources/packs/model-providers/pack.toml"
# Providers with a pack of their own.
OWN_PACK = {"amazon-bedrock", "anthropic", "openai"}
# Hosts that hold an account or resource name from the user's own variables, so no release can list them.
USER_HOST = {"azure", "azure-cognitive-services", "cloudflare-ai-gateway", "cloudflare-workers-ai", "databricks",
             "google-vertex", "google-vertex-anthropic", "infomaniak", "neon", "snowflake-cortex"}
# GitHub signs in through a browser, and its second host, api.github.com, belongs to the GitHub routes.
SIGN_IN = {"github-copilot"}
# The API whose clients send the key in each header, for the name of a provider's second route.
API = {"x-api-key": "messages", "x-goog-api-key": "gemini"}
ROUTE = re.compile(r'"?([\w.-]+)"? = \{ optional = true, destinations = (\[.*?\]), '
                   r'secret = \{ ref = "env://(\w+)"(?:, header = "([\w-]+)")? \} \}')
ENDPOINT = re.compile(r"/(chat/completions|responses|messages|interactions|models/.+:\w+|chat|embeddings)$")


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version, host, lock, out, home = "HTTP/1.1", None, threading.Lock(), None, None

    def log_message(self, *_): pass

    @classmethod
    def openssl(cls, *arguments):
        subprocess.run(["openssl", *arguments], check=True, capture_output=True)

    @classmethod
    def certificate(cls, host):
        path = cls.home / f"{host}.pem"
        with cls.lock:
            if not path.exists():
                (cls.home / "ext").write_text(f"subjectAltName=DNS:{host}\n")
                cls.openssl("req", "-new", "-key", f"{cls.home}/leaf.key", "-subj", "/CN=proxy", "-out", f"{cls.home}/csr")
                cls.openssl("x509", "-req", "-in", f"{cls.home}/csr", "-CA", f"{cls.home}/ca.pem", "-CAkey", f"{cls.home}/ca.key",
                            "-CAcreateserial", "-days", "2", "-extfile", f"{cls.home}/ext", "-out", path)
        return path

    def do_CONNECT(self):
        host = self.path.rsplit(":", 1)[0]
        self.send_response(200)
        self.end_headers()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate(host), self.home / "leaf.key")
        try:
            self.connection = context.wrap_socket(self.connection, server_side=True)
        except OSError:
            self.close_connection = True
            return
        self.rfile, self.wfile = self.connection.makefile("rb", -1), socketserver._SocketWriter(self.connection)
        self.host, self.close_connection = host, False
        while not self.close_connection:
            self.handle_one_request()

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        url = urllib.parse.urlsplit(self.path)
        keys = [[name.lower(), *value.split(MADE_UP, 1)] for name, value in self.headers.items() if MADE_UP in value]
        elsewhere = MADE_UP in url.query or MADE_UP.encode() in body
        who = re.search(rb"PROVIDER=([\w.-]+)=", body)
        note = {"provider": who and who.group(1).decode(), "host": self.host or url.netloc, "method": self.command,
                "path": url.path, "keys": keys, "elsewhere": elsewhere}
        with self.lock:
            self.out.write(json.dumps(note) + "\n")
            self.out.flush()
        reply = b'{"error":{"message":"the proxy answered","code":"invalid_api_key"}}'
        self.send_response(401)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST = do_PUT = do_PATCH = answer


def observe(options):
    catalog = json.loads(pathlib.Path(options.catalog).read_text())
    with tempfile.TemporaryDirectory(dir="/var/tmp") as folder, open(options.out, "w") as out:
        home = Proxy.home = pathlib.Path(folder)
        Proxy.out = out
        Proxy.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", f"{home}/ca.key", "-out",
                      f"{home}/ca.pem", "-subj", "/CN=proxy CA", "-addext", "basicConstraints=critical,CA:TRUE")
        Proxy.openssl("genrsa", "-out", f"{home}/leaf.key", "2048")
        http.server.ThreadingHTTPServer.daemon_threads = True
        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{proxy.server_port}"
        env = {"HOME": folder, "PATH": "/usr/bin:/bin", "HTTPS_PROXY": address, "HTTP_PROXY": address, "NO_PROXY": "127.0.0.1",
               "NODE_EXTRA_CA_CERTS": f"{home}/ca.pem", "SSL_CERT_FILE": f"{home}/ca.pem", "OPENCODE_PASSWORD": "observe",
               "OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_MODELS_FETCH": "1"}
        asked = {name: entry for name, entry in catalog.items() if name not in OWN_PACK | USER_HOST | SIGN_IN}
        env |= {variable: MADE_UP + variable for entry in asked.values() for variable in entry["env"][-1:]}
        server = subprocess.Popen([options.opencode, "serve", "--port", "0"], env=env, cwd=folder, stdout=subprocess.PIPE, text=True)
        url = next(m.group(0) for line in server.stdout if (m := re.search(r"http://127\.0\.0\.1:\d+", line)))

        def opencode(*arguments):
            return subprocess.run([options.opencode, *arguments, "--server", url], env=env, cwd=folder, capture_output=True,
                                  text=True, timeout=60, stdin=subprocess.DEVNULL).stdout

        offered, calls = set(), {}
        while len(offered) < 100:
            time.sleep(1)
            offered = set(opencode("models").split())
        for name, entry in asked.items():
            for model in entry["models"].values():
                if model["type"] == "chat" and f"{name}/{model['id']}" in offered:
                    api = chat_api(model)
                    calls.setdefault((name, package(api), api["base_url"]), model["id"])

        def prompt(call):
            try:
                opencode("run", "-m", f"{call[0][0]}/{call[1]}", f"PROVIDER={call[0][0]}=")
            except subprocess.TimeoutExpired:
                print("no answer in 60 s:", call)

        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            list(pool.map(prompt, calls.items()))
        server.terminate()


def rows(catalog, notes):
    """Each route as (name, provider, variable, destinations, header, prefix), and each provider that sent no key."""
    calls = collections.defaultdict(set)
    for note in notes:
        host, provider = note["host"], note["provider"]
        # OpenCode encrypts its own service's prompts, so the path names the provider.
        if host == "opencode.ai":
            provider = "opencode-go" if note["path"].startswith("/inference/go/") else "opencode"
        assert not note["elsewhere"], f"a key outside a header: {note}"
        if provider in catalog and provider not in OWN_PACK | USER_HOST | SIGN_IN and note["method"] == "POST":
            for header, prefix, variable in note["keys"]:
                # No shell sets a name that starts with a digit, and Box Core refuses it.
                if not variable[0].isdigit():
                    calls[provider, variable, header, prefix].add((host, note["path"]))
    users = collections.Counter(host for call in calls.values() for host in {host for host, _ in call})
    found = []
    for (provider, variable, header, prefix), places in sorted(calls.items()):
        destinations = set()
        for host, path in places:
            base = ENDPOINT.sub("", path)
            # On a shared host, a base path of another call would hold this one.
            others = {(ENDPOINT.sub("", p), key[2:]) for key, call in calls.items() for h, p in call if h == host}
            nested = any(f"{base}/".startswith(f"{other}/") or f"{other}/".startswith(f"{base}/")
                         for other, how in others if (other, how) != (base, (header, prefix)))
            destinations.add(host if users[host] == 1 else host + (path if nested else base))
        only = sum(1 for key in calls if key[0] == provider) == 1
        name = provider if only or header == "authorization" else f"{provider}-{API[header]}"
        found.append((name, provider, variable, sorted(destinations), header, prefix))
    silent = sorted(set(catalog) - {row[1] for row in found} - OWN_PACK - USER_HOST - SIGN_IN)
    return found, silent


def package(api):
    sdk = api.get("sdk") or {}
    return sdk.get("opencodeai") or sdk.get("aisdk")


def chat_api(model):
    """The API that OpenCode calls a chat model with: the recommended one, or the first with a package."""
    apis = {name: api for name, api in model["api"].items() if package(api)}
    return apis.get(model.get("recommended_api")) or next(iter(apis.values()), None)


def call(api):
    """The host, the base path, and the header of the key of an API, from its package's code in ai/src/providers."""
    url = urllib.parse.urlsplit(api["base_url"])
    messages = re.search(r"/(anthropic(-compatible)?|opencode/messages)$", package(api))
    google = re.search(r"/(google|opencode/gemini)(/|$)", package(api))
    return url.netloc, url.path.rstrip("/"), "x-api-key" if messages else "x-goog-api-key" if google else "authorization"


def check(options):
    catalog = json.loads(pathlib.Path(options.catalog).read_text())
    wrong, read, routes = [], [], collections.defaultdict(list)
    lines = PACK.read_text().split("[egress]\n")[1].splitlines()
    for line in lines:
        name, places, variable, header = ROUTE.fullmatch(line).groups()
        named = [one for one in catalog if f"{name}-".startswith(f"{one}-") and variable in catalog[one]["env"]]
        if not named:
            wrong.append(f"{name}: the catalog has no such provider that takes {variable}")
            continue
        provider = max(named, key=len)
        entry = catalog[provider]
        calls = {call(api) for model in entry["models"].values() for api in model["api"].values() if package(api)}
        for place in json.loads(places):
            host, _, path = place.partition("/")
            routes[provider].append((host, f"/{path}" if path else "", header or "authorization"))
            if not any(goes(one, routes[provider][-1]) for one in calls):
                wrong.append(f"{name}: the catalog has no {routes[provider][-1]}, only {sorted(calls)}")
            if domain(host) != domain(urllib.parse.urlsplit(entry["doc"]).netloc):
                read.append(f"{name}: {host}, documented at {entry['doc']}")
    missing = {(provider, *call(chat_api(model))) for provider in set(catalog) & set(routes)
               for model in catalog[provider]["models"].values() if model["type"] == "chat" and chat_api(model)}
    wrong += [f"{provider}: no route for {place}" for provider, *place in sorted(missing)
              if not any(goes(place, one) for one in routes[provider])]
    without = sorted(set(catalog) - set(routes) - OWN_PACK - USER_HOST - SIGN_IN)
    print(f"{len(lines)} routes of {len(routes)} providers: {len(wrong)} wrong, {len(read)} to read")
    print(f"No route for {', '.join(without)}")
    print("\n".join(["", "Wrong:", *wrong, "", "In another domain than the provider's documentation:", *read]))
    raise SystemExit(bool(wrong))


def goes(one, route):
    """Whether a call and a route have one host and header, and one's path starts with the other's."""
    (host, path, header), (other, prefix, own) = one, route
    return (host, header) == (other, own) and (f"{path}/".startswith(f"{prefix}/") or f"{prefix}/".startswith(f"{path}/"))


def domain(host):
    return ".".join(host.split(":")[0].split(".")[-2:])


def hosts(text):
    return dict(re.findall(r'^"?([\w.-]+)"? = .*?destinations = (\[[^]]*\])', text, re.MULTILINE))


def write(options):
    catalog = json.loads(pathlib.Path(options.catalog).read_text())
    notes = [json.loads(line) for line in pathlib.Path(options.seen).read_text().splitlines()]
    found, silent = rows(catalog, notes)
    lines = []
    for name, provider, variable, destinations, header, prefix in found:
        # A provider with several variables gets a route for each, in the order that OpenCode looks.
        variables = catalog[provider]["env"]
        assert variable in variables, (provider, variable)
        for index, one in enumerate(variables):
            secret = {"ref": f"env://{one}"}
            if header != "authorization":
                secret["header"] = header
            inline = ", ".join(f"{key} = {json.dumps(value)}" for key, value in secret.items())
            label = name if len(variables) == 1 else f"{name}-{index + 1}"
            lines.append(f"{json.dumps(label) if '.' in label else label} = {{ optional = true, "
                         f"destinations = {json.dumps(destinations)}, secret = {{ {inline} }} }}")
            assert prefix == ("Bearer " if header == "authorization" else ""), (provider, prefix)
    text = PACK.read_text()
    head = text[: text.index("[egress]\n") + len("[egress]\n")]
    PACK.write_text(head + "\n".join(lines) + "\n")
    before = hosts(text)
    for name, places in hosts("\n".join(lines)).items():
        if before.get(name) != places:
            print(f"check: {name} sends its key to {places}, before: {before.get(name, 'no route')}")
    print(f"{len(lines)} routes for {len({row[1] for row in found})} providers; no key seen from: {', '.join(silent)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    for run, needs in ((check, []), (observe, ["--opencode", "--out"]), (write, ["--seen"])):
        command = commands.add_parser(run.__name__)
        command.set_defaults(run=run)
        for option in ["--catalog", *needs]:
            command.add_argument(option, required=True)
    options = parser.parse_args()
    options.run(options)
