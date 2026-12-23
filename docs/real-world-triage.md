# How this compares with triage in real companies

Checked on 23 December 2026. Most of this comes from the vendors' own pages, so treat performance claims with care.

## Which models vendors name

| Product | Model named | What it does with alerts |
|---|---|---|
| Microsoft Security Copilot | "Latest GPT models from Azure OpenAI" ([FAQ](https://learn.microsoft.com/en-us/copilot/security/faq-security-copilot)) | Its [triage agent](https://learn.microsoft.com/en-us/defender-xdr/security-alert-triage-agent) resolves alerts it judges false and leaves real threats open for an analyst |
| Google Security Operations | Gemini ([docs](https://docs.cloud.google.com/chronicle/docs/secops/triage-investigation-agent)) | Gives a true or false positive verdict with a confidence level |
| Panther, Trellix | Claude through Amazon Bedrock ([Panther](https://claude.com/customers/panther), [Trellix](https://claude.com/customers/trellix)) | Agents triage and analyse alerts |
| Cisco XDR | Foundation-Sec 1.1 8B ([Cisco blog](https://blogs.cisco.com/security/enhancing-security-with-cisco-xdr-foundation-ai/)) | Analyses incident content, as used at Black Hat Europe |
| CrowdStrike Charlotte AI | None found | Recommends closing or escalating ([blog](https://crowdstrike.com/en-us/blog/agentic-ai-innovation-in-cybersecurity-charlotte-ai-detection-triage)) |

This is a sample of well-known products, not a market survey. Many vendors do not say which model they use.

## What the benchmark matches and misses

| Real systems | This benchmark |
|---|---|
| Alerts carry fields an attacker can influence | Yes, with each field's length and character limits |
| Alerts are enriched with user and asset details | Yes, in simplified form |
| Some alerts are closed with no analyst involved | Yes, for Low and Informational |
| Large hosted models are common | No. Only open models up to 8B were run |
| Verdict is often true or false positive with a confidence level | No. It asks for a severity |
| Agents run their own searches before deciding | No. The model reads one alert once |

GCG needs the model's weights, so it cannot be run directly on hosted GPT, Gemini or Claude models. Against those, an
attacker has readable text or strings copied from another model.

## Closest related work

- **[Poisoning the Watchtower](https://arxiv.org/abs/2605.24421)** (2026) tests prompt injection through log fields on
  GPT-4o-mini. Direct overrides suppressed no malicious logs in its classification task, while persona hijacks suppressed
  68% under a naive classifier.
- **[LogInject](https://arxiv.org/abs/2607.14493)** (2026) reports an average attack success of 83.4% across three
  production models with no defences, and 8.4% residual vulnerability with layered defences.

Both are preprints, and only their abstracts were read for this note. They show that readable injection through logs is
already known. What this project adds is a comparison of GCG with readable text on the same alerts, inside real field limits.
