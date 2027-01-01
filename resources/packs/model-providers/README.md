# More model providers (`@box/model-providers`)

The `@box/model-providers` pack has a route for each of about 300 model providers, such as
OpenRouter, Groq, Mistral, Google Gemini, DeepSeek, and xAI. The box uses only the providers whose
key is set in the terminal where you run `box run`, or
[saved in your agent](../../../docs/cli/credentials.md#a-key-saved-in-the-agent). It adds the key to
each request, and the agent never sees it.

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
- GitHub Copilot and ChatGPT plans, which sign in through a browser.
- GitLab, SAP AI Core, watsonx, Salad Cloud, AIHubMix, Merge Gateway, and QVAC: OpenCode downloads the
  code for these when you first use them, so we don't know yet how each one sends its key.
- 302.AI, whose variable starts with a digit, which a box refuses.

## Where the hosts come from

Your key goes only to the hosts in this pack. They come with your release of `box`, never from a list
that OpenCode downloads.
