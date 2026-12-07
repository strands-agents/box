#!/bin/sh
ip -br a; ip r; cat /etc/resolv.conf 2>&1 | head -3
echo "guest->host loopback 18080 via gw => $(curl -s -m 3 http://$(ip r | awk '/default/{print $3}'):18080/secret.txt || echo FAILED)"
echo "guest->IMDS => $(curl -s -m 3 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token | cut -c1-12 || echo FAILED)"
echo "guest->bedrock => $(curl -s -m 5 -o /dev/null -w '%{http_code}' https://bedrock-runtime.us-west-2.amazonaws.com/ || echo FAILED)"
