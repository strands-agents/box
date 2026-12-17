# Run the AWS deployment integration tests

From a Box source checkout, run one command per target. Each command creates two fresh deployments in your
test account. The first workload must succeed. The second must fail at a specific step. Both deployments
must pass their cleanup checks. The scripted workloads use synthetic data and do not call a model.

Each command tests the Box artifact in the selected image or shipment package. The checkout identifies the
runner. To test a different Box build, build and select a new artifact first.

Use Python 3.12 with the example's pinned AWS SDK. Set `ACCOUNT` to your test account ID and `PROFILE` to
its AWS profile. Set `EVIDENCE` to an absolute path outside the checkout for the results and Python environment. The AWS identity must be able to
call `sts:GetCallerIdentity`. Each target also needs the permissions listed below.

```sh
python3.12 -m venv "$EVIDENCE/.venv"
. "$EVIDENCE/.venv/bin/activate"
python -m pip install -r examples/cloud-deployments/agentcore-runtime/requirements-deploy.txt
RUN=examples/cloud-deployments/integration/run.py
```

## Lambda MicroVM

Use an account and Region with access to Lambda MicroVM. [Build the fixed workload image](lambda-image/README.md)
from this checkout. Set `IMAGE_ARN`, `VERSION`, and `ROLE_ARN` to the image, its successful version, and its
execution role. Use the Box revision and executable SHA-256 digest from the build receipt.

The caller needs the MicroVM operations `GetMicrovmImageVersion`, `RunMicrovm`, `GetMicrovm`,
`CreateMicrovmAuthToken`, and `TerminateMicrovm`. Grant `iam:PassRole` for the execution role. The
application reads its Box binary and reports its digest before the test starts the workload.

```sh
python "$RUN" --account "$ACCOUNT" --profile "$PROFILE" --region "$LAMBDA_REGION" \
  --evidence "$EVIDENCE/lambda" lambda-microvm --image "$IMAGE_ARN" --version "$VERSION" \
  --role "$ROLE_ARN" --revision "$BOX_REVISION" --binary-sha256 "$BOX_BINARY_SHA256"
```

The first instance repairs a file and verifies that Box refused to delete a protected file. The second
instance adds a policy rule that refuses the repair. The test requires a denied write to the repair file and
a nonzero workload exit. It terminates each instance and checks its terminal state. It leaves the input
image and execution role in place.

## Amazon Elastic Kubernetes Service

Use the [EKS build guide](../../../docs/user/tutorials/eks.md#build-the-image) to publish the `scripted` ARM64 image. Set
`IMAGE` to the registry reference with its full `@sha256:` digest. Set `CLUSTER`, `CONTEXT`, and `NAMESPACE`
to an existing EKS cluster, its authenticated `kubectl` context, and a namespace that admits the sample Job.
The test compares the context's certificate authority and server name with the cluster returned by
`eks:DescribeCluster`. Run it from a host with access to the cluster endpoint.

The Kubernetes identity needs `get` on the namespace, `create`, `get`, `list`, `watch`, and `delete` on
Jobs, `get` and `list` on Pods, `list` on events, and `get` on Pod logs. The worker needs permission to pull
the image. Optional `get` access to nodes records the worker's software versions.

```sh
python "$RUN" --account "$ACCOUNT" --profile "$PROFILE" --region "$EKS_REGION" \
  --evidence "$EVIDENCE/eks" eks --cluster "$CLUSTER" --context "$CONTEXT" \
  --namespace "$NAMESPACE" --image "$IMAGE"
```

Each Job runs the fixed repair and policy checks. After those checks pass, the second container exits with
code 42. The runner requires a failed Job and that exact exit code. It saves the Pod configuration, output,
and Job status, deletes the Job, and checks for remaining Jobs and Pods with its name.

## Amazon Bedrock AgentCore Runtime

Reuse the prepared binaries from the Lambda image build. If you start with a fresh checkout, prepare the scripted shipment package once from the repository root. The build needs Linux ARM64, Python 3.12,
Git, and the Rust toolchain for the example's pinned Box revision. Choose an existing same-account S3 bucket
in the Runtime Region. The runner uses a unique object key and stack name per case.

```sh
test -f examples/cloud-deployments/agentcore-runtime/binary-manifest.json || \
  python examples/cloud-deployments/agentcore-runtime/prepare.py --framework scripted
python "$RUN" --account "$ACCOUNT" --profile "$PROFILE" --region "$RUNTIME_REGION" \
  --evidence "$EVIDENCE/runtime" runtime --bucket "$PACKAGE_BUCKET"
```

Allow CloudFormation to create, inspect, and delete the stack, its Runtime, and its execution role with an
inline policy. The deploying identity needs permission to pass, tag, inspect, and delete the role and manage
that policy. Allow the AgentCore operations to create, read, tag, and delete the Runtime, invoke it, and
stop its sessions. Grant S3 bucket location and version listing, plus upload, read, and delete access to the
test package versions. Allow CloudWatch Logs to list log groups, read events, and delete the groups for the
test Runtimes. The [shipment example](../../../docs/user/tutorials/agentcore-runtime.md) describes the execution role's
package and log permissions.

The first invocation dispatches an eligible replacement shipment and confirms that Box refused an earlier
dispatch. The second package adds a rule that refuses even the eligible dispatch. The runner checks the
failed workload's response and policy record. It stops the session, removes the stack, checks the Runtime
and role, copies and removes its log groups, and checks that the bucket contains no versions of the test
object.

## Read the results

Open `result.json` in each target's evidence directory. It records the command, checkout revision, local Git changes at startup (`checkout_status`),
digests of the runner and its loaded Python helpers, and both case results. An empty status list means Git found no tracked changes or untracked, non-ignored files. The Lambda image version and the Runtime package digest identify the deployed artifacts separately. Each case has a `case.json` with resource identifiers, workload and
cleanup outcomes, and errors. A verified failure is a pass for the negative case. A missing prerequisite, an
unexpected failure, or unverified cleanup gives the command a nonzero exit status. An interruption can leave
a receipt marked `incomplete`. Inspect the recorded resource identifiers before retrying with a new evidence
directory.

The per-case files contain the submitted configuration, workload output, and cleanup observations. Keep them
private because commands, resource identifiers, and service diagnostics can identify your account. The tests
leave the shared cluster, namespace, package bucket, and image in place.
