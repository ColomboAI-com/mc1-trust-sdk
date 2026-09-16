import assert from "node:assert/strict";
import test from "node:test";
import { Agent, AuthorizationDenied, TrustClient, TrustError } from "../src/index.ts";

test("posts scoped action and permits only explicit active authorization", async () => {
  let requested = "";
  const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
    requested = String(input);
    assert.equal(init?.method, "POST");
    assert.deepEqual(JSON.parse(String(init?.body)), { agent_id: "agent_x", action: "read", resource: "invoices", policy: "enterprise" });
    return Response.json({ authorized: true, aats_status: "ACTIVE" });
  };
  const client = new TrustClient({ baseUrl: "http://localhost:8000", token: "test", fetcher: fetcher as typeof fetch });
  await new Agent({ identity: "agent_x", policy: "enterprise", client }).requireAuthorized("read", "invoices");
  assert.equal(requested, "http://localhost:8000/v1/trust/verify");
});

test("missing or inactive claims and server failures deny", async () => {
  for (const payload of [{ authorized: true }, { authorized: true, aats_status: "SUSPENDED" }, { aats_status: "ACTIVE" }]) {
    const client = new TrustClient({ baseUrl: "https://trust.example", token: "test", fetcher: (async () => Response.json(payload)) as typeof fetch });
    await assert.rejects(client.verify({ agent_id: "a", action: "write", resource: "r", policy: "p" }), AuthorizationDenied);
  }
  const failing = new TrustClient({ baseUrl: "https://trust.example", token: "test", fetcher: (async () => { throw Error("offline"); }) as typeof fetch });
  await assert.rejects(failing.verify({ agent_id: "a", action: "write", resource: "r", policy: "p" }), TrustError);
});

test("refuses cleartext remote endpoints", () => {
  assert.throws(() => new TrustClient({ baseUrl: "http://trust.example", token: "test" }), TypeError);
});
