# Locked (`@box/locked`)

In a profile it creates, the agent can read your project but not change it. The box's shell runs none of its own commands,
and the agent reaches only the hosts your packs and profile allow: the model, the package
registries of the tools `box` found, your MCP servers, and any route you add.

`box profile create --policy locked` copies [`policy.dw`](policy.dw) into the profile folder, and
writes `[project] access = "read"` into `profile.toml`. Both are yours: change them, and the next
run uses them. `access = "write"` lets the agent change your project again.

## What it holds

- `dev_null`: programs can read and write `/dev/null`. Every other permit in the run comes from what
  your packs and profile declare.
- `locked_link_local`: no connection through the box's gateway reaches a link-local address
  (`169.254.0.0/16`, `fe80::/10`), also when a route or a rule permits the host. Most clouds serve
  the machine's credentials from `169.254.169.254`, so this blocks that metadata service.
- The shell's own commands, such as `cd`, `cat`, and `echo`, are refused. A tool that a pack
  declares, such as `git`, still starts, because `box` writes its permit.
- The agent's own file tools still work. Your profile's filesystem lists decide what they reach.
- To let the shell run some commands, add the `shell_commands` rule that the comment in
  `policy.dw` shows, with a condition that names them. Agents run `uname` at startup, so the
  example names it first.

## Limitations

- A toolchain that writes into your project fails, such as `cargo build` writing `target` or
  `npm install` writing `node_modules`.
- An agent whose shell tool runs setup commands of its own before each command can't run any
  shell command, a declared tool included. Its pack's README says so under **Limitations**.
- A few metadata endpoints sit outside link-local: AWS's IPv6 `fd00:ec2::254`, Azure's WireServer
  `168.63.129.16`, Alibaba Cloud's `100.100.100.200`, and Volcengine's `100.96.0.96`. A route or a
  rule you add that matches one lets the agent reach it. On those clouds, add a `forbid` for them to
  your copy, as Box Core's
  [policy guide](https://github.com/strands-agents/box/blob/main/docs/user/policy.md) shows for
  `metadata_addresses`. This list is not complete, so check your cloud's documentation for its
  metadata address.
- A profile made by an earlier `box` has a copy without `locked_link_local`. To block link-local
  addresses there, copy the rule from [`policy.dw`](policy.dw) into the profile's `policy.dw`.
