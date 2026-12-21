# Build the Lambda MicroVM test image

From the repository root, use the [scripted shipment build](../../agentcore-runtime/README.md) to prepare Linux ARM64 Box and its two helpers on Amazon Linux 2023. You can reuse an existing build directory that contains `binary-manifest.json` and `box-core/`. The packager checks all three executables against the build manifest and includes the [fixed workload](../../eks/app/practice.py) from this checkout. The HTTP service accepts one request per instance to select the success or failure case.

```sh
BUILD=examples/cloud-deployments/agentcore-runtime
python "$BUILD/prepare.py" --framework scripted  # Run once in a fresh checkout.
STAGING=$(mktemp -d)
python examples/cloud-deployments/integration/lambda-image/package.py "$BUILD" "$STAGING/source.zip" > "$STAGING/box.json"
BOX_REVISION=$(jq -r .revision "$STAGING/box.json")
BOX_BINARY_SHA256=$(jq -r .binary_sha256 "$STAGING/box.json")
```

Use an AWS CLI version that provides `lambda-microvms`, plus `jq` and `sha256sum`. In your test account, select an existing same-Region S3 bucket (`BUILD_BUCKET`), an unused image name (`IMAGE_NAME`), a build role (`BUILD_ROLE_ARN`), and an execution role (`ROLE_ARN`). Both roles must trust `lambda.amazonaws.com` to assume and tag the session. The build role needs `s3:GetObject` on the source archive. The fixed workload needs no AWS API permissions. The caller needs `s3:PutObject`, `lambda:CreateMicrovmImage`, `lambda:GetMicrovmImageVersion`, and `iam:PassRole` for the build role.

```sh
export AWS_PROFILE="$PROFILE" AWS_REGION="$LAMBDA_REGION"
test "$(aws sts get-caller-identity --query Account --output text)" = "$ACCOUNT" || exit 1
KEY="box-integration/$(sha256sum "$STAGING/source.zip" | cut -d' ' -f1)/source.zip"
aws s3api put-object --expected-bucket-owner "$ACCOUNT" --bucket "$BUILD_BUCKET" --key "$KEY" --body "$STAGING/source.zip"
aws lambda-microvms create-microvm-image --name "$IMAGE_NAME" \
  --base-image-arn "arn:aws:lambda:$LAMBDA_REGION:aws:microvm-image:al2023-1" --base-image-version 2 \
  --build-role-arn "$BUILD_ROLE_ARN" --code-artifact "uri=s3://$BUILD_BUCKET/$KEY" \
  --egress-network-connectors "arn:aws:lambda:$LAMBDA_REGION:aws:network-connector:aws-network-connector:INTERNET_EGRESS" \
  --resources minimumMemoryInMiB=4096 --cpu-configurations architecture=ARM_64 --additional-os-capabilities ALL \
  --hooks '{"port":9000,"microvmImageHooks":{"ready":"ENABLED","validate":"ENABLED"}}' \
  --output json > "$STAGING/image.json"
IMAGE_ARN=$(jq -er .imageArn "$STAGING/image.json")
VERSION=$(jq -er .imageVersion "$STAGING/image.json")
aws lambda-microvms get-microvm-image-version --image-identifier "$IMAGE_ARN" --image-version "$VERSION" \
  --query '[state,stateReason]' --output json
```

Repeat the last read until the service reports `SUCCESSFUL`. If it reports `FAILED`, keep the reason and stop. The image uses the root operator and the `ALL` OS capabilities profile. The build uses internet access to install OS packages. No model call is part of the workload. The [integration command](../README.md#lambda-microvm) creates and terminates two instances. The image version, source archive, bucket, and roles are shared inputs. Their owner controls retention and cost.
