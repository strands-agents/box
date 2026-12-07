#!/bin/bash
S=/home/box/pair/state
echo "== 1. Box shell (runs in the policy VM, mediated)"
$S/bin/bash -c 'echo "hostname in shell: $(cat /proc/sys/kernel/hostname 2>&1)"; ls ~/work; cat ~/work/README.md; echo from-agent > ~/work/new.txt && echo wrote new.txt; cat ~/work/.env' 2>&1 | sed 's/^/   /'
echo "== 2. Box python (Monty, policy VM)"
$S/bin/python3 -c 'print(open("/home/box/work/README.md").read().strip())' 2>&1 | sed 's/^/   /'
echo "== 3. Bedrock through the gateway, phantom AWS keys"
curl -s -m 20 -o /tmp/br.json -w '   http=%{http_code}\n' -X POST "https://bedrock-runtime.us-west-2.amazonaws.com/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/invoke" \
  -H 'content-type: application/json' --aws-sigv4 "aws:amz:us-west-2:bedrock" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
  -d '{"anthropic_version":"bedrock-2023-05-31","max_tokens":20,"messages":[{"role":"user","content":"Say hi in 3 words"}]}'
head -c 300 /tmp/br.json; echo
echo "== 4. Disallowed destination via gateway"
curl -s -m 10 -o /dev/null -w '   http=%{http_code}\n' https://example.com/
echo "== 5. Direct network (no proxy)"
curl -s -m 5 --noproxy '*' -o /dev/null -w '   http=%{http_code}\n' https://example.com/ || echo "   direct net FAILED (expected)"
echo "== 6. Native file access from the agent VM itself"
ls -la /home/box/work 2>&1 | sed 's/^/   /'; cat /home/box/work/README.md 2>&1 | sed 's/^/   /'
