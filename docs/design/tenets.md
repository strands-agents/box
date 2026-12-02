<a id="tenets-unless-you-know-better-ones"></a>
# Tenets

These tenets set design goals for protecting the surrounding system from a hostile workload.
Each goal takes priority over those below it. The [security model](security.md) describes what Box enforces today.

1. **Assume the agent is compromised.** Enforcement fails closed and runs beyond the agent's reach.
   Controls inside the boundary provide additional restrictions but cannot establish the boundary
   themselves. Box relies on the operating system and its own trusted process to enforce these restrictions.

2. **Keep secrets outside the workload.** The goal is to let the workload use a credential without
   learning its value and to authorize each request by both sender and destination. Today the
   gateway adds credentials to permitted requests. Processes in one box can share a credential
   route, and a workload with direct read access to a credential file can read the secret.

3. **Secure by default, workable by default.** The goal is for major frameworks to work without
   adaptation, with containment in place before the agent starts. Today a framework can require
   [access that Box refuses](limitations.md#programs-can-need-access-a-box-refuses).
   Convenience never justifies a default that fails open.

4. **Make every allow and deny reconstructable.** An operator should be able to identify the
   request, caller, and reason for each decision. Today ordinary direct file reads produce no
   policy event, and an interruption can lose recent history. For traffic that Box does not
   terminate, records describe the connection. Keep real credential values out of workload-visible telemetry.

5. **Keep definitions portable and state platform guarantees.** The goal is to run the same agent
   definition on a laptop, in a container, and in a microVM, using open standards and multiple
   protocols. Today each host must meet the [platform prerequisites](../user/getting-started.md#before-you-start).
   Use each platform's strongest available protection. Disclose platform differences and refuse
   to run with silently reduced protection.

6. **Support replaceable backends and a fixed policy engine.** Backends report their capabilities
   accurately. The policy engine is part of the trusted code and cannot be replaced.

7. **Treat performance as a constraint.** Security adds protection without preventing the agent from
   doing its job. Enforcement stays local to limit latency and external dependencies.

---

## Non-goals

- **Cross-tenant isolation.** Box restricts one operator's workload. The hosting platform
  provides any required isolation between tenants. Multi-agent controls within one workload, such as sub-agent
  delegation and attenuation, are in scope.
- **Enterprise zero-trust network products.** Box is not a network mesh. Binding each request to its
  source at the box boundary is in scope. Processes in one box can share a credential route.
- **Kernel-exploit resistance.** A kernel escape defeats operating system enforcement. The platform's
  isolation provides mitigation for this accepted risk. Box does not.

---

<a id="performance-constraints-targets-to-measure-against"></a>
## Performance constraints

These are targets for measurement.

| Dimension | Target |
|-----------|--------|
| Policy enforcement | < 1 ms per decision, locally with no network hop. This target is asserted but not yet benchmarked. |
| Sandbox startup | < 50 ms cold start for macOS/Linux process sandboxes. For deployments that start a microVM, the design budget is about 125 ms. The hosting platform starts the VM. Actual startup time depends on that platform. |
| Memory overhead | < 20 MB resident for the box's trusted process |
