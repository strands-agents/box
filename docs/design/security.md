# Security model and shared responsibility

Strands Box restricts the processes that run in a box, called the workload. Its security depends on
Box's enforcement, the operator's access choices, and the surrounding operating system, or OS.
The operator is the person who configures and runs Box.
This page explains what Box enforces, where its protection ends, and who owns each part.

Box assumes [the workload is hostile](decisions.md#the-agent-is-hostile), including when it runs
an agent that follows malicious instructions.
Box aims to protect the operator's files, credentials, and connected systems by restricting
that workload's access. It does not protect the workload's contents from the surrounding OS.
The decision on [the direction of protection](decisions.md#box-protects-the-machine-not-the-box) explains this limit.

## What Box enforces and where protection ends

Box builds and applies sandbox grants that restrict a process's direct access.
Its trusted process, which runs outside every sandbox, handles requests on the workload's
behalf. Policy is the operator's rules for access on those request paths.

![The agent runs inside containment, while Box's request handlers and policy engine run outside it. Direct file access uses OS grants. Requests through Box use policy.](images/security-enforcement.svg)

Strands Shell and Monty are Box's shell and Python interpreters. The diagram shows the agent's
main access paths on macOS. Tools and local MCP servers have separate sandboxes, described below.
The [editable diagram](images/security-enforcement.drawio) preserves the shapes and connections.

### Processes and files

On supported macOS and Linux systems, Box applies the sandbox before the configured program starts.
[Failed setup prevents startup](decisions.md#every-failed-or-unsupported-apply-refuses-the-workload),
so the program cannot start under weaker restrictions. Child processes
[inherit the restrictions](decisions.md#children-inherit-the-boundary).
The [containment guide](containment.md#what-a-box-guarantees) scopes these guarantees and explains
the platform dependencies.

Suppose the agent opens `notes.txt` in a directory it can read. By default, the OS checks its
sandbox grants. That read produces no policy event. If the agent asks Strands Shell to read the
same file, the trusted interpreter checks policy. Policy can refuse the Shell request even when the
agent can open the file directly. It can also authorize Shell to read beyond the agent's grants.

The experimental `native-filesystem-policy` setting in `box.toml` adds policy checks to selected
native file operations. It requires explicit enablement and supports separate selections for the
agent, tools, and local servers. For `notes.txt`, the selected process can need policy permission
to open the file. Later reads through that open handle can proceed without another check. Selecting an unavailable mechanism prevents startup. See the
[platform prerequisites and operation coverage](../user/native-filesystem-policy.md).

| Access or failure | Who enforces it and what happens |
|---|---|
| Configured paths and channels | Box builds OS grants from the configuration. An operator can grant additional file paths and loopback ports. A direct connection to a granted port does not acquire gateway policy checks. |
| Writable executable | Box warns at startup when a write grant reaches a workload executable. A build may compile and run a test binary in the same directory. The grant also lets the workload replace the binary before its next execution. Box still protects its own files. The [containment lifecycle tests](../../crates/containment/tests/lifecycle.rs) check both warning and refusal. See the [write and execute decision](decisions.md#write-plus-execute-warns-and-does-not-refuse). |
| Inherited handles | The launcher closes unrelated open file descriptors before the workload runs. Standard input, output, and error can remain connected to the caller. Separate [Linux](../../crates/containment/tests/inherited_handles_linux.rs) and [macOS](../../crates/containment/tests/inherited_handles_macos.rs) tests check which handles reach the workload. |
| Process information | Linux gives the workload its own process namespace and corresponding `/proc` view. The macOS sandbox allows self-inspection and limited information about direct children. These controls do not guarantee that workloads sharing files cannot observe one another. See [platform differences](platform-differences.md). |
| Policy trial | In log-only mode the policy engine can allow a request after recording that a rule forbade it or that no rule permitted it. An absent policy or an evaluation failure still denies the request. Failure to apply containment still prevents launch. The [policy tests](../../crates/policy/tests/log_only_mode.rs) compare both modes. See the [log-only decision](decisions.md#log-only-mode-turns-only-a-recorded-policy-denial-into-an-allow). |

### Outbound network access

The egress gateway checks policy before it forwards connections and web requests.
An allowed destination can receive data the workload can read. Such
[allowed actions can still cause harm](limitations.md#allowed-actions-can-still-cause-harm).
Permission to contact a service does not establish that the data is safe to disclose.

A tool or local server with a declared [native egress exception](decisions.md#native-egress-is-an-operator-declared-leaf-escape)
can connect without gateway checks, credential injection, or gateway traffic records.
[Cloud metadata protection depends on policy](decisions.md#the-ssrf-and-metadata-floor-is-compiled-beneath-policy).
The egress gateway has no built-in metadata block.
The [egress guide](egress.md#cloud-instance-metadata) describes the required restrictions.

### Remote MCP tool restrictions

For a remote Model Context Protocol (MCP) server, Box applies MCP policy to requests whose
host matches a declared hostname or IP address in `box.toml`. The server's `[mcp.<name>]` table supplies its
policy name. This [destination matching](../user/mcp.md#remote-destination-matching) does not
identify every address that can reach the same application.

A request to an unmatched hostname or IP address still needs network and HTTP permission.
If those permissions allow another address for the same application, a workload can call it
through that address without the configured server's MCP tool restrictions. A tool restriction
therefore does not guarantee that the application cannot perform the same operation through
another permitted route.

The operator must restrict alternative routes when the task requires all access to an application
to use its MCP tool restrictions. Declare each intended hostname or IP address under the same server and limit
network and HTTP access to those destinations. The [MCP policy guide](../user/mcp-policy.md#scope-of-remote-server-rules)
explains this configuration. Box still owns enforcement of the applicable network, HTTP, and MCP
rules. A matching request that bypasses an applicable MCP rule indicates an enforcement defect.

*Figure: Both addresses reach the same example server, and network and HTTP policy permit both.
Only `localhost` is declared for MCP policy, so its tool restriction does not apply to requests
sent to `127.0.0.1`.*

![An agent sends a delete_repo tool call through Box's network and HTTP checks, which permit it.
Box then matches the destination. The declared localhost route receives a tool-policy denial.
The undeclared 127.0.0.1 route receives no MCP tool check and reaches the same example server,
where the tool executes.](images/mcp-destination-matching.png)

The [editable diagram](images/mcp-destination-matching.drawio) shows the same request paths.

### Credential values and credential use

For credentials sourced from environment variables, Box gives contained processes
[placeholder credentials](decisions.md#the-workload-holds-a-phantom-and-the-gateway-holds-the-secret)
and keeps the real values in its trusted process. The gateway inserts them into permitted requests.
The agent, each tool, and each local MCP server share credential routes. A tool's or local MCP
server's sandbox contains a program that Box starts. These processes can use the same credentials
through permitted requests because [the box is the credential boundary](decisions.md#the-box-is-the-credential-boundary).

Hiding the value does not prevent credential use. It also does not protect credential files that
the operator exposes through direct grants or policy. See [broad interpreter access](policy.md#where-policy-sits).
The [egress guide](egress.md#how-credentials-are-added) explains the route and injection rules.

### Policy history and audit coverage

Policy history covers requests that reach the policy engine. With native filesystem policy disabled, a direct file operation raises no
policy decision, so a later rule cannot use that history to detect the read.
Policy history is not a complete audit record. It provides no evidence of tampering.
An operation can finish without a recorded outcome if Box stops before recording it. See [history limits](policy.md#durable-history).
The operator must assess whether the available records meet the deployment's audit needs.

### Tool servers, workload output, and code executed elsewhere

Box starts each configured local standard-input/output tool server in its own sandbox. A remote
server runs under its provider’s controls. For an interactive workload, Box passes terminal output
through unchanged. The terminal or other consumer must treat those bytes as hostile and decide how
to display them. See the [output decision](decisions.md#box-does-not-filter-workload-output).

Box can control a request to a remote service, but it cannot contain that service or control
its actions after an allowed request. The operator decides whether to trust it with the data
sent to [remote servers](containment.md#remote-mcp-servers).
The sandbox also does not govern [code the workload writes for later execution outside Box](decisions.md#containment-does-not-govern-authored-code).

## Box owns enforcement

Box owns correct enforcement of direct restrictions and policy on requests through its trusted process.

The [box's trusted process can itself be wrong](decisions.md#some-channels-never-reach-enforcement).
Its position outside every sandbox lets it perform permitted operations, but leaves its own defects
outside that protection.
Disclosing this dependency does not exclude a bypass in that process from security reporting.

## The operator owns access choices

The operator selects the workload, its direct access, and the policy for requests through Box.
These choices include network exceptions and which programs may use the box's credentials.
The operator must assess the combined access through direct grants and requests to Box.

An allowed action can still cause harm. The operator owns whether that access fits the task,
and the protection and recovery of data exposed by it. The
[limitations page](limitations.md#how-access-choices-change-the-risk) describes the consequences
of broad grants and other access choices. The
[user security page](../user/security.md) explains which configuration controls to review.

## The operator and platform own the environment

Box relies on the surrounding OS to enforce process restrictions. The operator owns the
security of a local system, including its accounts, installation, configuration, and updates.
A compromised OS can defeat those restrictions. [Kernel exploits are outside Box's scope](tenets.md#non-goals).

For a hosted deployment, responsibility for the surrounding environment follows the guarantees
that the selected platform documents. [Tenant isolation is the platform's responsibility](tenets.md#non-goals).
Box's sandboxes cannot establish that guarantee for a platform.

![In an illustrative hosted deployment, the platform separates tenant environments. Each environment contains trusted Box code outside the agent's sandbox and the sandboxes for tools and local MCP servers.](images/security-platform.svg)

This example assumes the platform provides isolation between tenant environments. It does not
specify a deployment technology or extend Box's guarantees. The
[editable diagram](images/security-platform.drawio) shows the same arrangement for both tenants.

The operator must obtain required resource controls from the surrounding environment. The
[limitations page](limitations.md#protections-box-doesnt-provide) states the other protections
to assess for that deployment.

## Identify the control that failed

Suppose the workload reads a file. If its direct grant allows that read, the result follows the
operator's access choice. If Box permits a read outside that grant without another authorized
path, the result indicates an enforcement defect.

For requests through the box's trusted process, distinguish the policy from its enforcement. A broad policy permit
can authorize an unwanted operation. An implementation that bypasses the applicable policy is
a Box defect.

The [Security Policy](../../SECURITY.md#reporting-security-issues) gives vulnerability reporting
instructions, including a private channel for suspected enforcement bypasses.
