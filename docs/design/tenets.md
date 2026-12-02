<a id="tenets-unless-you-know-better-ones"></a>
# Tenets

These tenets state how Box protects the surrounding system from a hostile workload. They are open to revision when a
better principle is proposed. When tenets conflict, the one listed first takes priority.

1. **Assume the agent is compromised.** Enforcement fails closed and runs beyond the agent's reach.
   Controls inside the boundary provide additional restrictions but cannot establish the boundary
   themselves. Box relies on the operating system and its own trusted process to enforce these restrictions.

2. **Keep brokered credential values outside the workload.** The gateway adds real credentials to
   permitted requests. Processes in the same box can use the same credential route. A binding
   grants no permission by itself. Direct access to a credential file can reveal its contents.

3. **Secure by default, workable by default.** Apply containment before the agent starts. Support existing frameworks
   within the access the operator grants. Document the [requirements and limits](limitations.md#programs-can-need-access-a-box-refuses) when a framework needs more access. Convenience never justifies a default that fails open.

4. **Explain policy decisions and their limits.** Record the request, caller, and reason for decisions
   that reach policy. Ordinary direct file reads produce no policy event. An interruption can lose
   recent history. Traffic that Box does not terminate has connection-level records. Keep real
   credential values out of workload-visible telemetry.

5. **Keep definitions portable and state platform guarantees.** Aim to reuse agent definitions across laptops, containers, and virtual machines.
   Each deployment must meet the [platform prerequisites](../user/cloud-deployments.md). Use each
   platform's strongest available protection. Disclose platform differences and refuse to run with
   silently reduced protection.

6. **Support replaceable backends and a fixed policy engine.** Backends report their capabilities
   accurately. The policy engine is part of the trusted code and cannot be replaced.

7. **Treat performance as a constraint.** Security adds protection without preventing the agent from
   doing its job. Enforcement stays local to limit latency and external dependencies.

---

## Non-goals

- **Cross-tenant isolation.** Box restricts one operator's workload. The hosting platform,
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
| Sandbox startup | < 50 ms cold start for macOS/Linux process sandboxes. Virtual machine startup belongs to the hosting platform. |
| Memory overhead | < 20 MB resident for the box's trusted process |
