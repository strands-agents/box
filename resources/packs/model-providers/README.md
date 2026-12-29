# More model providers (`@box/model-providers`)

The `@box/model-providers` pack has a route for each of about 300 model providers, such as
OpenRouter, Groq, Mistral, Google Gemini, DeepSeek, and xAI. Each route is
[optional](../../../docs/cli/profiles-reference.md#routes-and-other-hosts): it comes into the box
only when the terminal that runs `box run` holds that provider's key, or your agent has it
[saved](../../../docs/cli/credentials.md#a-key-saved-in-the-agent). The box adds the key to each
request, and the agent gets a stand-in value, never your key. Every other provider gets no route.

It's for an agent that finds each provider by its key. List it in the `packs` of your profile.

## Use a provider

Find the provider's variable in this folder's `pack.toml`, which lists each provider with its hosts.
Export the key under that name, and start the box:

```sh
export OPENROUTER_API_KEY=...
box run my-agent
```

`box profile show my-agent` prints the routes that your terminal's keys bring in.

- The names are the ones that OpenCode reads, and a few differ from the provider's own documentation:
  Z.AI's key goes in `ZHIPU_API_KEY`, and Scaleway's in `SCALEWAY_API_KEY`.
- Two keys can name one host, such as `GOOGLE_API_KEY` and `GEMINI_API_KEY`. The box takes the first
  one in the pack.
- A route of your own with a credential in `profile.toml` for one of these hosts replaces the pack's.

## Which providers aren't in it

- Amazon Bedrock, the Anthropic API, and OpenAI have packs of their own.
- Azure, Vertex AI, Cloudflare, Databricks, Snowflake, Neon, and Infomaniak: your account or resource
  name is part of the address, so no pack can name the host. Add a route to your profile, with your
  own host in `destinations`
  ([Routes and other hosts](../../../docs/cli/profiles-reference.md#routes-and-other-hosts)).
- GitHub Copilot, which signs in through a browser.
- `perplexity` (`perplexity-agent` is in it), GitLab, SAP AI Core, watsonx, Salad Cloud, AIHubMix,
  Merge Gateway, and QVAC: OpenCode downloads the code for these the first time that you use them, so
  the way each one sends its key isn't recorded yet.
- 302.AI, whose variable starts with a digit, which a box refuses.

## Where the hosts come from

A key goes only to the hosts that the pack's route lists, and those ship with your release of `box`. A
run never takes a host from the list of providers that OpenCode downloads.
