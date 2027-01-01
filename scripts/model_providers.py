#!/usr/bin/env python3
"""Write the routes of resources/packs/model-providers/pack.toml from OpenCode's own list of providers.

  model_providers.py snapshot.txt

The list is packages/core/src/models-dev/snapshot.txt in https://github.com/anomalyco/opencode, at the tag
of a release. It names each provider's variables, the address of each API, and the package that calls it,
and the package decides the header of the key. So a run with a release's list that changes nothing in the
pack shows that each route sends its key where that release does.

Other people write the list, and a wrong entry there becomes a wrong route here. The script names each
route whose host is new or changed, and each host in another domain than the provider's documentation:
check those by hand before you commit them.
"""
import collections, json, pathlib, re, sys, urllib.parse

PACK = pathlib.Path(__file__).parent.parent / "resources/packs/model-providers/pack.toml"
LEFT_OUT = {
    # a pack of their own
    "amazon-bedrock", "anthropic", "openai",
    # an account or resource name of the user is part of the host
    "azure", "azure-cognitive-services", "cloudflare-ai-gateway", "cloudflare-workers-ai", "databricks",
    "google-vertex", "google-vertex-anthropic", "infomaniak", "neon", "snowflake-cortex",
    # a sign-in in a browser
    "github-copilot", "openai-chatgpt", "openai-codex",
    # a server on the user's own machine
    "atomic-chat", "lmstudio", "lynkr", "privatemode-ai",
}
ENDPOINT = {"chat-completions": "/chat/completions", "responses": "/responses", "messages": "/messages"}
BEARER = "authorization"
# The end of the name of a provider's second route, by the header of its key.
SECOND = {"x-api-key": "messages", "x-goog-api-key": "gemini"}


def key_header(package):
    """The header of the key, from the package's code in packages/ai/src/providers."""
    if re.search(r"/(anthropic(-compatible)?|opencode/messages)$", package):
        return "x-api-key"
    return "x-goog-api-key" if re.search(r"/(google|opencode/gemini)(/|$)", package) else BEARER


def calls(provider):
    """The host, base path, endpoint and header of each API that OpenCode calls a chat model with."""
    for model in provider["models"].values():
        # OpenCode installs any other package at its first use
        apis = {name: api for name, api in model["api"].items() if (api.get("sdk") or {}).get("opencodeai")}
        name = model["recommended_api"] if model.get("recommended_api") in apis else next(iter(apis), None)
        if name and model["type"] == "chat" and model.get("status") != "deprecated":
            url = urllib.parse.urlsplit(apis[name]["base_url"])
            yield url.netloc, url.path.rstrip("/"), ENDPOINT.get(name, ""), key_header(apis[name]["sdk"]["opencodeai"])


def routes(catalog):
    """Each route as its name, its provider, its variable, its destinations and its header."""
    places, users = collections.defaultdict(set), collections.defaultdict(set)
    for name, provider in catalog.items():
        # no shell sets a name that starts with a digit
        if name not in LEFT_OUT and not provider["env"][0][0].isdigit():
            for host, base, endpoint, header in calls(provider):
                places[name, header].add((host, base, endpoint))
                users[host].add((name, base, header))
    for (name, header), called in sorted(places.items()):
        destinations = set()
        for host, base, endpoint in called:
            # on a shared host the base path tells two keys apart, or the endpoint where one base holds the other
            shared = len({(user, how) for user, _, how in users[host]}) > 1
            nested = any(f"{base}/".startswith(f"{other}/") or f"{other}/".startswith(f"{base}/")
                         for _, other, how in users[host] if (other, how) != (base, header))
            destinations.add(host + (base if shared else "") + (endpoint if nested else ""))
        only = sum(user == name for user, _ in places) == 1
        label = name if only or header == BEARER else f"{name}-{SECOND[header]}"
        variables = catalog[name]["env"]
        for index, variable in enumerate(variables, 1):
            yield label if len(variables) == 1 else f"{label}-{index}", name, variable, sorted(destinations), header


def line(label, name, variable, destinations, header):
    secret = f'ref = "env://{variable}"' + ("" if header == BEARER else f', header = "{header}"')
    return (f"{json.dumps(label) if '.' in label else label} = {{ optional = true, login = {json.dumps(name)}, "
            f"destinations = {json.dumps(destinations)}, secret = {{ {secret} }} }}\n")


def domain(host):
    return ".".join(host.split("/")[0].split(".")[-2:])


def main(snapshot):
    catalog = json.loads(pathlib.Path(snapshot).read_text())
    head, _, before = PACK.read_text().partition("[egress]\n")
    known, lines, routed = set(before.splitlines(keepends=True)), [], set()
    for label, name, variable, destinations, header in routes(catalog):
        routed.add(name)
        lines.append(line(label, name, variable, destinations, header))
        documented = domain(urllib.parse.urlsplit(catalog[name]["doc"]).netloc)
        if lines[-1] not in known:
            print("new or changed:", lines[-1], end="")
        if any(domain(host) != documented for host in destinations):
            print(f"another domain: {label} sends its key to {destinations}, documented at {catalog[name]['doc']}")
    PACK.write_text(f"{head}[egress]\n{''.join(lines)}")
    print(f"{len(lines)} routes for {len(routed)} providers; none for {sorted(set(catalog) - LEFT_OUT - routed)}")


if __name__ == "__main__":
    main(sys.argv[1])
