/** Proposed Trust API client. Every authorization decision fails closed. */
export class TrustError extends Error {}
export class AuthorizationDenied extends TrustError {}

export interface TrustClientOptions {
  baseUrl: string;
  token: string;
  timeoutMs?: number;
  fetcher?: typeof fetch;
}

export interface VerifyRequest {
  agent_id: string;
  action: string;
  resource: string;
  policy: string;
}

export interface VerifyResult {
  authorized: true;
  aats_status: "ACTIVE";
  [claim: string]: unknown;
}

export class TrustClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly fetcher: typeof fetch;

  constructor(options: TrustClientOptions) {
    const url = new URL(options.baseUrl);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) {
      throw new TypeError("Trust API URL must use HTTPS (HTTP allowed only on loopback)");
    }
    if (url.username || url.password || url.search || url.hash) throw new TypeError("Invalid Trust API URL");
    if (!options.token || /[\r\n]/.test(options.token)) throw new TypeError("An API token is required");
    this.baseUrl = url.href.replace(/\/$/, "");
    this.token = options.token;
    this.timeoutMs = options.timeoutMs ?? 10000;
    if (this.timeoutMs <= 0) throw new TypeError("Timeout must be positive");
    this.fetcher = options.fetcher ?? fetch;
  }

  private async request(path: string, method = "GET", body?: object): Promise<Record<string, unknown>> {
    let response: Response;
    try {
      response = await this.fetcher(this.baseUrl + path, {
        method,
        headers: { Authorization: `Bearer ${this.token}`, Accept: "application/json", "Content-Type": "application/json" },
        body: body ? JSON.stringify(body) : undefined,
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw new TrustError("Trust API request failed", { cause: error });
    }
    if (!response.ok) throw new TrustError(`Trust API returned HTTP ${response.status}`);
    let value: unknown;
    try { value = await response.json(); } catch { throw new TrustError("Trust API response is not JSON"); }
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new TrustError("Trust API response must be an object");
    return value as Record<string, unknown>;
  }

  async agent(agentId: string): Promise<Record<string, unknown>> {
    if (!agentId) throw new TypeError("Agent identity is required");
    return this.request(`/v1/trust/agents/${encodeURIComponent(agentId)}`);
  }

  async verify(request: VerifyRequest): Promise<VerifyResult> {
    if (!request.agent_id || !request.action || !request.resource || !request.policy) throw new TypeError("Incomplete verification request");
    const result = await this.request("/v1/trust/verify", "POST", request);
    if (result.authorized !== true || result.aats_status !== "ACTIVE") throw new AuthorizationDenied("Trust API did not authorize this action in ACTIVE state");
    return result as VerifyResult;
  }
}

export class Agent {
  private readonly options: { identity: string; policy: string; client: TrustClient };
  constructor(options: { identity: string; policy: string; client: TrustClient }) {
    if (!options.identity || !options.policy) throw new TypeError("Agent identity and policy are required");
    this.options = options;
  }
  trustState(): Promise<Record<string, unknown>> { return this.options.client.agent(this.options.identity); }
  requireAuthorized(action: string, resource: string): Promise<VerifyResult> {
    return this.options.client.verify({ agent_id: this.options.identity, policy: this.options.policy, action, resource });
  }
}
