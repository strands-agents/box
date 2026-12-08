# Cloud deployment profiles

Use these profiles to prepare Box for AgentCore Runtime managed code, customer containers, or Lambda MicroVM.
Each profile lists what the cloud environment must provide and what to check after deployment.

## Install and configure Box

The service profiles below describe ARM64 deployments. Select an ARM64 runtime, container, or MicroVM
and check that `uname -m` reports `aarch64`.
[Download Box Core](./getting-started.md#step-1-download-box), keeping the main executable and both helpers from the same build together.
Check the [Linux requirements](./linux-requirements.md) for required libraries, permissions to create the sandbox, and architecture selection.

Use the [configuration reference](./config.md) to configure Box.

[Native filesystem policy](./native-filesystem-policy.md) is macOS-only. A Linux build refuses a `box.toml` that enables it.

<a id="shared-requirements"></a>
## Shared requirements

Use the shared [Linux requirements](./linux-requirements.md) for libraries, namespaces, mounts,
workload restrictions, private storage, and application dependencies.
Check them inside the deployed service using the Linux user account that starts Box.
The service supplies the kernel and controls which system calls and namespace and mount operations Box can use.
If you use a container, its image supplies the libraries.
If setup fails, use the [permission troubleshooting table](./linux-requirements.md#operating-system-and-container-permissions).

<details>
<summary>How Box uses Linux capabilities during startup</summary>

Box uses temporary Linux capabilities while it constructs namespaces and mounts.
`CAP_SYS_ADMIN` applies inside the new user namespace. It does not imply administrative access to the surrounding operating system.
Box uses `CAP_SETPCAP` to remove setup capabilities before workload execution.
The localhost relay uses `CAP_NET_ADMIN` to enable its private loopback interface.
These operations do not constitute a general container `cap-add` recipe.

</details>

<a id="runtime-managed-code"></a>
## AgentCore Runtime managed code

[Amazon Bedrock AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agents-tools-runtime.html) supplies the language runtime.
Your deployment archive supplies the application, Box executables, policy, and workload dependencies.

| Configuration | Operator action |
| --- | --- |
| Service runtime | Select the service runtime and language version for your application. Check namespace setup inside that runtime. |
| Operator identity | Start Box under the service identity. Record its user ID, group ID, and effective capabilities. |
| Application endpoints | Start the HTTP application on port `8080`, with `GET /ping` and `POST /invocations`. |
| Payload | Extract bundled files into a private temporary directory. Check executable permissions and payload hashes. |
| Task state | Give each task its own workspace and Box state. Check the session filesystem settings before assuming state survives another invocation. |
| Dependencies | Inventory the service-controlled libraries. Bundle application dependencies that the service does not supply. |

<a id="runtime-container"></a>
## AgentCore Runtime customer container

Your ARM64 image supplies the application and its dependencies. AgentCore Runtime supplies the kernel and outer execution restrictions.
Check the deployed image inside the service; a local container run cannot establish those restrictions.

| Configuration | Operator action |
| --- | --- |
| Image | Use a base image compatible with the Box executables and application. Record the immutable image digest. |
| Operator identity | Create a non-root application account and select it with the image's `USER` instruction. Check namespace setup under that identity. |
| Application endpoints | Configure the entry point to start the HTTP application on port `8080`, with `GET /ping` and `POST /invocations`. |
| Files | Keep application files separate from private temporary task data. Give the operator access to its state and workspaces. |
| Dependencies | Install the application's interpreters, libraries, certificates, and tool dependencies. Avoid treating probe-only packages as Box requirements. |

<a id="lambda-microvm"></a>
## Lambda MicroVM

A [Lambda MicroVM](https://docs.aws.amazon.com/lambda/latest/dg/microvms-images.html) deployment supplies an application image and lifecycle hooks.
Configure each listener to match the service settings and check the hooks inside the running MicroVM.

| Configuration | Operator action |
| --- | --- |
| Managed base | Record the managed base and its version separately from the application image digest. |
| Architecture | Select ARM64 for the MicroVM, application, and Box executables. |
| Identity and capabilities | Check namespace and mount setup under the selected user and capability profile. |
| Application | Configure the application listener and lifecycle-hook listener separately, for example on ports `8080` and `9000`. |
| Lifecycle hooks | Handle ready, validate, run, resume, suspend, and terminate transitions. Track the active task across them. |
| Files and capacity | Use separate private task directories, for example beneath `/work`. Measure memory and storage for the actual workload. |

Running as root with `additionalOsCapabilities: ["ALL"]` is a broad configuration choice, not a minimum-privilege recommendation.
It does not replace Box's workload restrictions. Test any narrower profile independently.
Do not infer that a successful startup proves task cleanup or restoration works.

<a id="deployment-checks"></a>
## Check the deployment

Keep results for each Box build, service configuration, image, and workload separate.
Record their revisions and dependency versions in the deployment's test evidence.

1. Check startup under the actual service identity and capability profile.
2. Run the application and its tools inside Box.
3. Check permitted operations and required refusals, including filesystem and network access.
4. Check normal completion, cancellation, timeout, and forced termination separately.
5. Check for surviving task processes, continued writes, and retained task directories after each termination case.
6. After restoration, check process identity, new model and tool operations, and cleanup when the restored task ends.

A completed run can fail these checks. Normal completion does not establish cancellation or timeout behavior.
Deleting task directories does not prove that task processes stopped.
Repeat the checks when Box, the service runtime, the image, or the workload changes.

## Run the deployment integration tests

From a Box source checkout, run one command per target. Each command creates two fresh deployments in your
test account. The first workload must succeed. The second must fail at a specific step. Both deployments
must pass their cleanup checks. The scripted workloads use synthetic data and do not call a model.

Use Python 3.12 with the example's pinned AWS SDK. Set `ACCOUNT` to your test account ID and `PROFILE` to
its AWS profile. Set `EVIDENCE` to a new local directory for the results. The AWS identity must be able to
call `sts:GetCallerIdentity`. Each target also needs the permissions listed below.

```sh
python3.12 -m venv .venv-box-deploy
. .venv-box-deploy/bin/activate
python -m pip install -r examples/cloud-deployments/agentcore-runtime/requirements-deploy.txt
RUN=examples/cloud-deployments/integration/run.py
```

### Lambda MicroVM

Use an account and Region with access to Lambda MicroVM. Supply an existing ARM64 image version that serves
the [fixed Lambda
example](https://github.com/strands-agents/box/tree/a7297c8d2a45c91c9a653b91f313348d56b9cfa5/examples/lambda-microvm)
on port 8080. Its build receipt supplies the full Box source revision and the SHA-256 digest of the
**executable**. The [image build
instructions](https://github.com/strands-agents/box/blob/a7297c8d2a45c91c9a653b91f313348d56b9cfa5/docs/user/tutorials/lambda-microvm.md)
cover preparing that shared image. Set `IMAGE_ARN`, `VERSION`, and `ROLE_ARN` to the image, version, and
execution role in your account.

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

### Amazon Elastic Kubernetes Service

Use the [EKS build guide](./tutorials/eks.md#build-the-image) to publish the `scripted` ARM64 image. Set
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

### Amazon Bedrock AgentCore Runtime

Prepare the scripted shipment package from the repository root. The build needs Linux ARM64, Python 3.12,
Git, and the Rust toolchain for the example's pinned Box revision. Choose an existing same-account S3 bucket
in the Runtime Region. The runner uses a unique object key and stack name per case.

```sh
python examples/cloud-deployments/agentcore-runtime/prepare.py --framework scripted
python "$RUN" --account "$ACCOUNT" --profile "$PROFILE" --region "$RUNTIME_REGION" \
  --evidence "$EVIDENCE/runtime" runtime --bucket "$PACKAGE_BUCKET"
```

Allow CloudFormation to create, inspect, and delete the stack, its Runtime, and its execution role with an
inline policy. The deploying identity needs permission to pass, tag, inspect, and delete the role and manage
that policy. Allow the AgentCore operations to create, read, tag, and delete the Runtime, invoke it, and
stop its sessions. Grant S3 bucket location and version listing, plus upload, read, and delete access to the
test package versions. Allow CloudWatch Logs to list log groups, read events, and delete the groups for the
test Runtimes. The [shipment example](./tutorials/agentcore-runtime.md) describes the execution role's
package and log permissions.

The first invocation dispatches an eligible replacement shipment and confirms that Box refused an earlier
dispatch. The second package adds a rule that refuses even the eligible dispatch. The runner checks the
failed workload's response and policy record. It stops the session, removes the stack, checks the Runtime
and role, copies and removes its log groups, and checks that the bucket contains no versions of the test
object.

### Read the results

Open `result.json` in each target's evidence directory. It records the command, checkout revision, test
script digests, and both case results. Each case has a `case.json` with resource identifiers, workload and
cleanup outcomes, and errors. A verified failure is a pass for the negative case. A missing prerequisite, an
unexpected failure, or unverified cleanup gives the command a nonzero exit status. An interruption can leave
a receipt marked `incomplete`. Inspect the recorded resource identifiers before retrying with a new evidence
directory.

The per-case files contain the submitted configuration, workload output, and cleanup observations. Keep them
private because commands, resource identifiers, and service diagnostics can identify your account. The tests
leave the shared cluster, namespace, package bucket, and image in place.

## Terms

| Term | Definition | Notes |
| --- | --- | --- |
| Namespace | A Linux mechanism that gives processes a separate view of selected resources. | Examples include process IDs, mounts, and network interfaces. |
| Capability | A Linux privilege for a specific class of operations. | Its namespace scope matters. |
| Seccomp | A Linux mechanism that filters system calls. | Workload restrictions use filter mode. |
| `no_new_privs` | A Linux process setting that prevents execution from granting new privileges. | Process status reports it as `NoNewPrivs`. |
| Lifecycle hook | Application code that a service calls during an execution transition. | Examples include resume and terminate. |
| Qualification | Tests required to accept a candidate on a specified target. | A completed test run can fail qualification. |
