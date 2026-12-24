# Scoped (`@box/scoped`)

The box's shell can run any command, and the agent reaches only the hosts your packs and profile allow: the model, the package registries of
the tools `box` found (such as `registry.npmjs.org` for npm), your MCP servers, and any route you
add. Every other host is refused.

`box profile create --policy scoped` copies [`policy.dw`](policy.dw) into the profile folder, and
writes `[project] access = "write"` into `profile.toml`, so the agent can read and change your
project. Both are yours: change them, and the next run uses them.

## What it holds

- `shell_commands`: the box's shell can run any command. Each file a command touches is still
  checked. To allow only some commands, add a condition to this rule, as its comment shows. Without
  it, the shell runs nothing.
- `dev_null`: programs can read and write `/dev/null`.
- `scoped_link_local`: no connection through the box's gateway reaches a link-local address
  (`169.254.0.0/16`, `fe80::/10`), also when a route or a rule permits the host. Most clouds serve
  the machine's credentials from `169.254.169.254`, so this blocks that metadata service.
- No other network rule. To let the agent reach one more host, add a route to `profile.toml`, as the
  comment at the end of `policy.dw` shows.

## Limitations

- A few metadata endpoints sit outside link-local: AWS's IPv6 `fd00:ec2::254`, Azure's WireServer
  `168.63.129.16`, Alibaba Cloud's `100.100.100.200`, and Volcengine's `100.96.0.96`. A route or a
  rule you add that matches one lets the agent reach it. On those clouds, add a `forbid` for them to
  your copy, as Box Core's
  [policy guide](https://github.com/strands-agents/box/blob/main/docs/user/policy.md) shows for
  `metadata_addresses`. This list is not complete, so check your cloud's documentation for its
  metadata address.
- A profile made by an earlier `box` has a copy without `scoped_link_local`. To block link-local
  addresses there, copy the rule from [`policy.dw`](policy.dw) into the profile's `policy.dw`.
