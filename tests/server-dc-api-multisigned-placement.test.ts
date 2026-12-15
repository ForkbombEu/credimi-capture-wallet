import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { postJson } from "./support/http.js";
import { type VpSessionCreateResponse, dcqlForClaims } from "./support/presentation.js";
import { serverTestSuite } from "./support/server.js";

const { config } = serverTestSuite("fake-issuer-test-");
const dcApiOrigin = "https://wallet-capture.example.test";
const app = createApp({
  ...config,
  public_base_url: `${dcApiOrigin}/`,
  fcaf_scenarios_enabled: true,
});

interface Multisigned {
  payload: string;
  signatures: { protected: string; signature: string }[];
}

const decode = (segment: string) =>
  JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as JsonRecord;

async function multisigned(extra: JsonRecord) {
  const { presentation_request, ...rest } = extra;
  const session = await postJson<
    VpSessionCreateResponse & { dc_api_request: { data: JsonRecord } }
  >(app, "/openid4vp/sessions", {
    response_mode: "dc_api.jwt",
    request_delivery: "multisigned",
    presentation_request: {
      dcql_query: dcqlForClaims(["family_name"]),
      ...(presentation_request as JsonRecord | undefined),
    },
    ...rest,
  });
  const jws = session.dc_api_request.data.request as Multisigned;
  return {
    session,
    payload: decode(jws.payload),
    headers: jws.signatures.map((signature) => decode(signature.protected)),
  };
}

describe("FCAF multisigned DC API request placement", () => {
  it("keeps client_id in the protected headers and nonce in the payload by default", async () => {
    const { payload, headers, session } = await multisigned({});

    expect(payload).not.toHaveProperty("client_id");
    expect(payload.nonce).toBe(session.authorization_request.nonce);
    for (const header of headers) {
      expect(header).toHaveProperty("client_id");
      expect(header).not.toHaveProperty("nonce");
    }
  });

  it("puts client_id in the payload and in no protected header", async () => {
    const { payload, headers } = await multisigned({
      request_behavior: { multisigned_placement: { client_id: "payload" } },
    });

    expect(payload.client_id).toMatch(/^x509_hash:/);
    for (const header of headers) expect(header).not.toHaveProperty("client_id");
    expect(payload.nonce).toEqual(expect.any(String));
  });

  it("puts nonce in every protected header and not in the payload", async () => {
    const { payload, headers, session } = await multisigned({
      request_behavior: { multisigned_placement: { nonce: "protected_header" } },
    });

    expect(payload).not.toHaveProperty("nonce");
    for (const header of headers) {
      expect(header.nonce).toBe(session.authorization_request.nonce);
      expect(header).toHaveProperty("client_id");
    }
  });

  it("puts a supplied verifier_info in the payload and in no protected header", async () => {
    const verifierInfo = [{ format: "jwt", data: "eyJ.e30.sig" }];
    const { payload, headers } = await multisigned({
      presentation_request: { verifier_info: verifierInfo },
      request_behavior: { multisigned_placement: { verifier_info: "payload" } },
    });

    expect(payload.verifier_info).toEqual(verifierInfo);
    for (const header of headers) expect(header).not.toHaveProperty("verifier_info");
  });

  it("combines placements and records the behaviour in the session", async () => {
    const { payload, headers, session } = await multisigned({
      request_behavior: {
        multisigned_placement: { client_id: "payload", nonce: "protected_header" },
      },
    });

    expect(payload.client_id).toMatch(/^x509_hash:/);
    expect(payload).not.toHaveProperty("nonce");
    for (const header of headers) {
      expect(header).not.toHaveProperty("client_id");
      expect(header.nonce).toBe(session.authorization_request.nonce);
    }
  });

  it.each([
    [
      { request_delivery: "by_value", response_mode: "dc_api.jwt" },
      { multisigned_placement: { client_id: "payload" } },
      "multisigned_placement_requires_multisigned_request",
    ],
    [
      {},
      { multisigned_placement: { verifier_info: "payload" } },
      "multisigned_verifier_info_placement_requires_verifier_info",
    ],
  ])("refuses a placement that cannot be honoured: %o", async (body, behavior, error) => {
    const response = await request(app)
      .post("/openid4vp/sessions")
      .send({
        response_mode: "dc_api.jwt",
        request_delivery: "multisigned",
        presentation_request: { dcql_query: dcqlForClaims(["family_name"]) },
        ...body,
        request_behavior: behavior,
      });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error });
  });

  it.each([
    { multisigned_placement: { client_id: "protected_header" } },
    { multisigned_placement: { origin: "payload" } },
    { multisigned_placement: {} },
  ])("refuses the malformed placement %o", async (behavior) => {
    const response = await request(app).post("/openid4vp/sessions").send({
      response_mode: "dc_api.jwt",
      request_delivery: "multisigned",
      request_behavior: behavior,
    });

    expect(response.body).toEqual({ error: "invalid_request_behavior" });
  });
});
