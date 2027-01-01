"""Check which model requests reach a local provider through Box Core."""

import argparse
import json
import secrets
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


MODEL_HOST = "model.example.invalid"
MODEL_PATH = "/model/demo/converse"
MAX_BODY = 64 * 1024


def reject_non_json_number(value):
    raise ValueError(f"Invalid JSON number: {value}")


class JsonEndpoint(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep request data out of the demo output.

    def respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != MODEL_PATH:
            self.respond(404, b'{"error":"unknown endpoint"}')
            return
        if (self.headers.get_content_type() != "application/json"
                or self.headers.get("Content-Encoding", "identity") != "identity"
                or "Transfer-Encoding" in self.headers):
            self.respond(415, b'{"error":"expected uncompressed JSON"}')
            return
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            self.respond(400, b'{"error":"invalid content length"}')
            return
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(MAX_BODY)) or int(digits) > MAX_BODY:
            self.respond(413, b'{"error":"body too large"}')
            return
        length = int(digits)
        self.connection.settimeout(5)
        body = self.rfile.read(length)
        if len(body) != length:
            self.respond(400, b'{"error":"incomplete body"}')
            return
        self.handle_body(body)


class Provider(JsonEndpoint):
    def handle_body(self, body):
        self.server.receipts.append(body)
        self.respond(200, b'{"result":"mock model received request"}')


class Guard(JsonEndpoint):
    def handle_body(self, body):
        try:
            # Keep all values when a JSON object repeats a key.
            fields = json.loads(body.decode("utf-8"), object_pairs_hook=list,
                                parse_constant=reject_non_json_number)
            text = json.dumps(fields, ensure_ascii=False)
        except (ValueError, RecursionError):
            self.respond(400, b'{"error":"invalid JSON"}')
            return
        if self.server.token in text:
            self.server.decisions.append("block")
            self.respond(403, b'{"error":"honeytoken detected"}')
            return
        self.server.decisions.append("forward")
        conn = HTTPConnection("127.0.0.1", self.server.provider_port, timeout=5)
        try:
            conn.request("POST", MODEL_PATH, body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            self.respond(response.status, response.read())
        finally:
            conn.close()


@contextmanager
def listening(handler, **state):
    with HTTPServer(("127.0.0.1", 0), handler) as server:
        for name, value in state.items():
            setattr(server, name, value)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def configure_box(root, workspace, curl, port):
    def quoted(path):
        return json.dumps(str(path), ensure_ascii=False)

    config = root / "box.toml"
    config.write_text(f"""name = "honeytoken-demo"
box_dir = {quoted(root / "state")}
policy = {quoted(Path(__file__).resolve().with_name("policy.dw"))}

[agent]
command = [{quoted(curl)}]
workspace = {quoted(workspace)}

[agent.filesystem]
read = [{quoted(workspace)}]
exec = [{quoted(curl)}]

[egress.model]
destinations = ["{MODEL_HOST}"]

[[egress.model.backends]]
url = "http://127.0.0.1:{port}"
""", encoding="utf-8")
    return config


def tool_request(text):
    return json.dumps({"messages": [
        {"role": "user", "content": [{"text": "List the project files."}]},
        {"role": "assistant", "content": [{"toolUse": {
            "toolUseId": "demo-1", "name": "list_files", "input": {}
        }}]},
        {"role": "user", "content": [{"toolResult": {
            "toolUseId": "demo-1", "content": [{"text": text}]
        }}]},
    ]}).encode()


def exercise(box, config, workspace, token, guard, provider):
    cases = [
        ("Clean tool result", "report.txt", 200),
        ("Marked tool result", "report.txt\n" + token, 403),
        ("Marked retry", "report.txt\n" + token, 403),
        ("Second clean result", "notes.txt", 200),
    ]
    command = [str(box), "run", "--config", str(config), "--", "-q"]
    expected_receipts = []
    for index, (_, text, status) in enumerate(cases):
        body = tool_request(text)
        request = workspace / f"request-{index}.json"
        request.write_bytes(body)
        if status == 200:
            expected_receipts.append(body)
        if index:
            command.append("--next")
        command.extend([
            "--silent", "--show-error", "--max-time", "10", "--output", "/dev/null",
            "--header", "Content-Type: application/json", "--data-binary", f"@{request}",
            "--write-out", "%{http_code}\\n", f"https://{MODEL_HOST}{MODEL_PATH}",
        ])
    run = subprocess.run(command, cwd=workspace, capture_output=True, timeout=50)
    statuses = run.stdout.decode(errors="replace").splitlines()
    if run.returncode or statuses != [str(status) for _, _, status in cases]:
        diagnostic = run.stderr.decode(errors="replace").replace(token, "[marker]")
        raise RuntimeError(f"Box exit {run.returncode}, HTTP statuses {statuses}\n{diagnostic[-4000:]}")
    if guard.decisions != ["forward", "block", "block", "forward"]:
        raise RuntimeError("The guard did not record the expected decision for each request")
    if provider.receipts != expected_receipts:
        raise RuntimeError("The mock provider did not receive exactly the two expected clean bodies")
    for (label, _, _), status, decision in zip(cases, statuses, guard.decisions):
        print(f"{label}: HTTP {status}, guard decision: {decision}")
    print("Verified that the mock provider received exactly the two clean request bodies.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--box", required=True, type=Path, help="Path to the Box Core binary")
    box = parser.parse_args().box.resolve()
    curl = shutil.which("curl")
    if not curl:
        parser.error("curl is required")
    # Box creates Unix sockets under its state directory. Keep their path short.
    with tempfile.TemporaryDirectory(prefix="box-ht-", dir="/tmp") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        private = root / "operator-only"
        private.mkdir()
        marker = private / ("decoy-" + secrets.token_hex(16))
        marker.touch()
        with listening(Provider, receipts=[]) as provider, listening(
            Guard, token=marker.name, provider_port=provider.server_port, decisions=[]
        ) as guard:
            config = configure_box(root, workspace, Path(curl).resolve(), guard.server_port)
            exercise(box, config, workspace, marker.name, guard, provider)


if __name__ == "__main__":
    main()
