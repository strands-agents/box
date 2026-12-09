"""Apply one leased maintainer request to the Box repository."""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener


REPO = 'https://api.github.com/repos/strands-agents/box'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def github(path, payload=None):
    request = Request(REPO + path, data=json.dumps(payload).encode() if payload is not None else None,
                      headers={'Authorization': 'Bearer ' + os.environ['GITHUB_TOKEN'],
                               'Accept': 'application/vnd.github+json', 'Content-Type': 'application/json',
                               'User-Agent': 'box-maintainer-requests'})
    with build_opener(NoRedirect()).open(request, timeout=12) as response:
        return json.load(response)


def apply(request, api):
    number, value = request.get('number'), request.get('value')
    action = request.get('action')
    if type(number) is not int or not 0 < number < 10**9 or action not in ('label', 'comment'):
        return 'invalid'
    if not isinstance(value, str) or not value.strip():
        return 'invalid'
    if action == 'comment':
        login = request.get('requester_login')
        if not isinstance(login, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,38}', login):
            # Keep the request retryable if the broker cannot supply attribution.
            raise RuntimeError('The broker returned a comment without a valid GitHub login')
    path = f'/issues/{number}'
    item = api(path)
    if action == 'label':
        if len(value) > 50 or '\n' in value or '\r' in value or 'pull_request' in item:
            return 'invalid'
        label = api('/labels/' + quote(value, safe=''))['name']
        if not any(entry['name'] == label for entry in item['labels']):
            api(path + '/labels', {'labels': [label]})
    else:
        if len(value) > 4000 or 'pull_request' not in item:
            return 'invalid'
        marker = f"<!-- box-maintainer-request:{request['request_id']} -->"
        page = 1
        while True:
            comments = api(f'{path}/comments?per_page=100&page={page}')
            if any((c.get('user') or {}).get('login') == 'github-actions[bot]'
                   and (c.get('body') or '').endswith(marker) for c in comments):
                return 'applied'
            if len(comments) < 100:
                break
            page += 1
        api(path + '/comments', {'body': f'Requested by @{login} via Slack.\n\n{value}\n\n{marker}'})
    return 'applied'


def broker(event):
    with tempfile.TemporaryDirectory() as directory:
        response = Path(directory) / 'response.json'
        result = subprocess.run(['aws', 'lambda', 'invoke', '--function-name', os.environ['BOX_WRITE_BROKER'],
                                 '--cli-binary-format', 'raw-in-base64-out', '--payload', json.dumps(event),
                                 '--output', 'json', str(response)], capture_output=True)
        if result.returncode or json.loads(result.stdout).get('FunctionError'):
            raise RuntimeError('The maintainer request broker failed')
        return json.loads(response.read_text())


def main():
    for _ in range(10):
        request = broker({'op': 'claim'})['request']
        if request is None:
            break
        if not isinstance(request, dict):
            raise RuntimeError('The broker returned an invalid claim')
        key, lease = request.get('request_id'), request.get('lease')
        if not (isinstance(key, str) and re.fullmatch('[0-9a-f]{64}', key)
                and isinstance(lease, str) and re.fullmatch('[0-9a-f]{32}', lease)):
            raise RuntimeError('The broker returned an invalid claim')
        try:
            outcome = apply(request, github)
        except HTTPError as exc:
            # A transferred, missing, or gone target no longer identifies a writable Box item.
            # A 422 can signal spam protection. Let the lease expire so the request can retry.
            if exc.code not in {301, 404, 410}:
                raise RuntimeError(f'GitHub returned HTTP {exc.code}') from None
            outcome = 'invalid'
        broker({'op': 'finish', 'request_id': key, 'lease': lease, 'outcome': outcome})
    print('Finished processing maintainer requests.')


if __name__ == '__main__':
    main()
