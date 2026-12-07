#!/bin/sh
echo "guest->127.0.0.1:18080 => $(curl -s -m 3 http://127.0.0.1:18080/secret.txt || echo FAILED)"
echo "guest->IMDS => $(curl -s -m 3 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token | cut -c1-12 || echo FAILED)"
