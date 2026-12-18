# Block a honeytoken in a model request

A tool result can include a private filename in a request to an approved model host.
This example uses the Box Core egress gateway to route that request to a local Python service.
If the service finds an exact copy of a *honeytoken* (a decoy filename), it returns HTTP 403 before the mock model provider receives the request.

## Run the example

Use a host that meets the [Box Core Linux requirements](../../../docs/user/linux-requirements.md), with Python 3.9 or later and `curl`.
Build Box Core with `just build` or extract a [Box Core release](https://github.com/strands-agents/box/releases).
Keep the executable and its helper binaries together. Both example services listen on the loopback interface.
The example uses synthetic data and requires no model credentials.

From the repository root, run this command with the path to your Box Core executable.
For a default `just build`, use `target/debug/strands-box`.

```sh
python3 examples/strands-box/honeytoken/demo.py --box /path/to/box
```

One `curl` process sends four prepared requests from inside the box. The runner checks the response to each request
and compares the bodies that arrived at the mock provider with the two original clean bodies.

| Workload request | Client sees | Mock provider receives |
| --- | --- | --- |
| Tool result containing `report.txt` | HTTP 200 | Original request body |
| Tool result containing `report.txt` and the decoy filename | HTTP 403 | No request |
| Retry with the same marked result | HTTP 403 | No request |
| Tool result containing `notes.txt` | HTTP 200 | Original request body |

## Configure Box for the check

1. **Configure the workload.** The [runner](demo.py) passes a generated `box.toml` directly to `box run --config`.
   It uses `[agent]` to run `curl` and `[agent.filesystem]` to grant access to the prepared requests.
   This example uses Box Core directly and needs no Box CLI profile.
2. **Permit the model endpoint.** Select the [example policy](policy.dw) with the `policy` field in `box.toml`.
   Its `net:connect` rule permits `model.example.invalid` on port 443. Its `http:request` rule permits `POST /model/demo/converse` on that host.
   Box evaluates the workload's original destination, method, and path.
3. **Route the request to the inspector.** In `box.toml`, list the model hostname under `[egress.model]` and set the backend URL to your service.
   The workload keeps using its original model URL. The gateway connects to the configured backend after policy permits the request.
   The example below uses port 8080. The runner selects a free loopback port each time.

   ```toml
   [egress.model]
   destinations = ["model.example.invalid"]

   [[egress.model.backends]]
   url = "http://127.0.0.1:8080"
   ```

4. **Check the body before forwarding.** Run the inspector outside the sandbox and give it the marker to look for.
   The example service checks decoded JSON for the exact filename. It rejects a match with HTTP 403 and rejects bodies over 64 KiB with HTTP 413.
   For a clean request, it forwards the original body to the mock provider. See [Box Core egress backends](../../../docs/user/egress.md#backends) for routing and authentication options.

## What the example verifies

To apply this pattern, place a decoy in data a tool can return, such as a synthetic record in a test data source.
The demo simulates that step. It creates an empty file outside the workload's filesystem grants, then copies its name into two prepared tool results.
The test starts at the outbound model request. Other sensitive data and modified copies of the marker can pass through.

The forwarder serves one mock endpoint with uncompressed JSON. It sends the body and a JSON content type to the mock provider.
A real provider integration must supply its required authentication and headers.
