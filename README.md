# MC-1 Trust SDK

Developer clients and an AATS readiness CLI for the MC-1 Trust API. This repository is the public source distribution. Registry package releases are identified separately in GitHub Releases; do not assume `pip install mc1-trust` or `npm install @mc1/trust` is available unless the release notes say so. AATS is a public working draft. A readiness result is not certification or independent assurance.

Check out the version you want from [GitHub Releases](https://github.com/ColomboAI-com/mc1-trust-sdk/releases) before building from source. Use Python 3.10 or later for the CLI and Node.js 22 or later for the TypeScript build.

## Verify GitHub release downloads

For releases that list wheel and npm archive assets, download the packages, SPDX bills of materials, and `SHA256SUMS` from the same [release](https://github.com/ColomboAI-com/mc1-trust-sdk/releases). Run `sha256sum -c SHA256SUMS` in the download directory. Verify the GitHub provenance for each package before installing:

```sh
gh attestation verify ./PACKAGE_FILE --repo ColomboAI-com/mc1-trust-sdk --signer-workflow ColomboAI-com/mc1-trust-sdk/.github/workflows/release.yml
```

Use `python -m pip install ./WHEEL_FILE.whl` or `npm install ./ARCHIVE_FILE.tgz` with the verified file for your language.

## Python

```sh
python -m pip install -e ./python
mc1 trust init --output aats.json
mc1 trust check --file aats.json
mc1 trust scan --file aats.json --json
mc1 trust verify --agent-id tagn_x --action tool:read_invoices
```

`MC1_TRUST_API_URL` and `MC1_TRUST_API_TOKEN` are required for remote verification. HTTPS is required except for explicit loopback development URLs. `mc1 trust monitor` polls the trust state and exits nonzero when it leaves ACTIVE; `mc1 trust certify` explains the independent assessment requirement and does not issue certificates.

```python
from mc1.trust import Agent, TrustClient

client = TrustClient.from_env()
agent = Agent(identity="agent_x", policy="enterprise", client=client)
state = agent.trust_state()
agent.require_authorized(action="tool:read_invoices")
```

## TypeScript

Build and pack the checked-out source from the repository root:

```sh
cd typescript
npm ci
npm pack
```

In your application, run `npm install /path/to/the/mc1-trust-0.1.2.tgz` with the archive printed by `npm pack`.


```ts
import { Agent, TrustClient } from "@mc1/trust";
const client = new TrustClient({ baseUrl: process.env.MC1_TRUST_API_URL!, token: process.env.MC1_TRUST_API_TOKEN! });
const agent = new Agent({ identity: "agent_x", policy: "enterprise", client });
await agent.requireAuthorized("tool:read_invoices");
```

Remote requests use `GET /v1/trust/agents/{agent_id}` and `POST /v1/trust/decisions`. A decision must contain `decision: "allow"` and `state: "ACTIVE"`; missing fields, errors, redirects, inactive states, and malformed responses fail closed. Action strings must match the registered agent policy exactly. Clients do not independently validate certificate signatures; the reference repository includes pinned-key registry verification.

The local manifest checks a small, documented subset of AATS controls. It cannot discover cloud assets, prove isolation, or attest that configured policies are actually enforced. See `examples/aats.json` and the CLI report for its precise evidence scope.

`schemas/readiness-manifest.schema.json` describes the shared CLI and Action input. The checker validates its required fields and values and does not currently implement full JSON Schema validation.

## Security

Clients fail closed on transport errors, malformed responses, or an authorization response without both `decision: "allow"` and `state: "ACTIVE"`. Never place long-lived production tokens in a manifest or source-controlled environment file. See [SECURITY.md](SECURITY.md) for reporting instructions.
