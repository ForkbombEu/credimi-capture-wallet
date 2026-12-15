import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { issuer, parts } from "./support/credential-issue.js";
import { getJson, postJson } from "./support/http.js";
import {
  type VpSessionCreateResponse,
  type VpSessionResponse,
  dcqlForClaims,
} from "./support/presentation.js";
import { serverTestSuite } from "./support/server.js";

const suite = serverTestSuite("fake-issuer-test-");
const { config } = suite;
const app = createApp({ ...config, fcaf_scenarios_enabled: true });
const issue = issuer(config, suite);

/** The issuer-signed JWT, the family_name Disclosure and no Key Binding JWT. */
async function unboundCredential(): Promise<string> {
  const { credential } = await issue(app, { claim_edits: { omit: ["cnf"] } });
  const [jwt, ...tail] = String(credential?.credential).split("~");
  const disclosure = tail.find(
    (part) =>
      part.length > 0 && JSON.parse(Buffer.from(part, "base64url").toString())[1] === "family_name",
  );
  return `${jwt}~${disclosure}~`;
}

async function present(presentation: string, holderBinding: boolean | undefined) {
  const dcql = dcqlForClaims(["family_name"]);
  if (holderBinding !== undefined) {
    (dcql.credentials as JsonRecord[])[0].require_cryptographic_holder_binding = holderBinding;
  }
  const session = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
    response_mode: "direct_post",
    presentation_request: { dcql_query: dcql },
  });
  const response = await request(app)
    .post(`/openid4vp/sessions/${session.session_id}/response`)
    .send({
      state: session.authorization_request.state,
      vp_token: JSON.stringify({ query_0: [presentation] }),
    });
  const capture = await getJson<VpSessionResponse>(
    app,
    `/openid4vp/sessions/${session.session_id}`,
  );
  return { response, capture };
}

describe("FCAF credential without holder binding", () => {
  it("issues an SD-JWT VC with no cnf, validly signed, and records the omission", async () => {
    const { credential, capture } = await issue(app, { claim_edits: { omit: ["cnf"] } });
    const { payload } = parts(String(credential?.credential));

    expect(payload).not.toHaveProperty("cnf");
    expect(payload).toMatchObject({ vct: "urn:eudi:pid:1", _sd_alg: "sha-256" });
    expect(capture.status).toBe("credential_issued");
    expect(capture.claim_edits).toEqual({ omit: ["cnf"] });
  });

  it("accepts an unbound presentation, ending in ~, when the query sets require_cryptographic_holder_binding to false", async () => {
    const presentation = await unboundCredential();

    const { response, capture } = await present(presentation, false);

    expect(presentation.endsWith("~")).toBe(true);
    expect(response.status, response.text).toBe(200);
    expect(capture.checks).toMatchObject({
      presentation_valid: true,
      holder_binding_verified: false,
      nonce_verified: false,
      dcql_query_matched: true,
    });
    expect(capture.decoded_presentations?.query_0).toEqual([
      expect.objectContaining({
        format: "dc+sd-jwt",
        claims: expect.objectContaining({ family_name: "Rossi" }),
      }),
    ]);
    expect(capture.decoded_presentations?.query_0).not.toEqual([
      expect.objectContaining({ key_binding: expect.anything() }),
    ]);
  });

  it.each([
    ["true", true],
    ["absent", undefined],
  ])(
    "rejects an unbound presentation when require_cryptographic_holder_binding is %s",
    async (_label, required) => {
      const { response, capture } = await present(await unboundCredential(), required);

      expect(response.status).toBe(400);
      expect(capture.checks.presentation_valid).toBe(false);
      expect(capture.checks.errors.join()).toContain("Key Binding JWT not exist");
    },
  );

  it("still verifies the issuer signature of an unbound presentation", async () => {
    const [jwt, ...rest] = (await unboundCredential()).split("~");
    const [header, payload, signature = ""] = String(jwt).split(".");
    const forged = `${header}.${payload}.${signature.slice(0, 10)}${signature[10] === "A" ? "B" : "A"}${signature.slice(11)}`;

    const { response, capture } = await present([forged, ...rest].join("~"), false);

    expect(response.status).toBe(400);
    expect(capture.checks.presentation_valid).toBe(false);
  });

  it("still verifies a Key Binding JWT that is present, whatever the query allows", async () => {
    const { credential } = await issue(app, {});
    const forged = `${String(credential?.credential)}${"x".repeat(10)}.${"y".repeat(10)}.${"z".repeat(10)}`;

    const { response, capture } = await present(forged, false);

    expect(response.status).toBe(400);
    expect(capture.checks.presentation_valid).toBe(false);
  });
});
