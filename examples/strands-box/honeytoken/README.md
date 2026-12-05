# Block a honeytoken in a model request

A tool result can carry a private filename into the next model request, even when the workload can contact only an approved model host.
This example demonstrates a data exfiltration control for that route. Box Core sends the request to a local Python service.
The service returns HTTP 403 if the body contains a *honeytoken*, a decoy filename chosen for this run.
Otherwise, it forwards the body to a mock model provider.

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

## Where the control runs

The [Box policy](policy.dw) permits the workload to connect to `model.example.invalid` on port 443 and send a `POST` to `/model/demo/converse`.
In the generated `box.toml`, the `[[egress.model.backends]]` entry routes requests for that host to the Python service.
The service checks the decoded JSON before it contacts the provider. For the routing settings, see [Egress backends](../../../docs/user/egress.md#backends).

The [runner](demo.py) creates an empty file with a random name outside the workload's filesystem grants.
It copies that name into two simulated tool results so you can observe what happens on the outbound model request.
The marker check covers an exact string in uncompressed JSON bodies up to 64 KiB on this route.
Other sensitive data can pass through without a marker.
