"""Serve one fixed Box workload per instance and acknowledge image build hooks."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import threading

import practice

PACKAGE = Path(__file__).with_name('box-package.json')


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/info':
            self.reply(200, {'architecture': platform.machine(), 'uid': os.getuid(),
                             'package': json.loads(PACKAGE.read_text()), 'box_sha256': practice.digest(practice.BOX)})
        elif self.path == '/demo':
            with practice.LOCK:
                state = dict(practice.STATE)
            self.reply(200, state)
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != '/demo':
            return self.send_error(404)
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 128:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or set(body) != {'negative'} or type(body['negative']) is not bool:
                raise ValueError()
        except (ValueError, UnicodeError):
            return self.send_error(400, 'Expected one negative boolean')
        with practice.LOCK:
            if practice.STATE:
                return self.send_error(409, 'This instance already accepted a workload')
            practice.STATE['status'] = 'running'
        threading.Thread(target=practice.run_demo, kwargs={'microvm': True, 'negative': body['negative']},
                         daemon=True).start()
        self.reply(202, {'status': 'running'})


class BuildHooks(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ('/aws/lambda-microvms/runtime/v1/ready', '/aws/lambda-microvms/runtime/v1/validate'):
            return self.send_error(404)
        self.send_response(200)
        self.end_headers()


if __name__ == '__main__':
    application = ThreadingHTTPServer(('0.0.0.0', 8080), Handler)
    hooks = ThreadingHTTPServer(('0.0.0.0', 9000), BuildHooks)
    threading.Thread(target=hooks.serve_forever, daemon=True).start()
    application.serve_forever()
