import { X509Certificate } from "node:crypto";
import { compactVerify, decodeJwt, decodeProtectedHeader, importX509 } from "jose";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { ensureVerifierRsaMaterial } from "../src/config/verifier-rsa-material.js";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { getJson, postJson } from "./support/http.js";
import {
  type VpSessionCreateResponse,
  type VpSessionResponse,
  dcqlForClaims,
  sdJwtPresentation,
} from "./support/presentation.js";
import { serverTestSuite } from "./support/server.js";

const { config, pidSdJwtCredential } = serverTestSuite("fake-issuer-test-");
const app = createApp({ ...config, fcaf_scenarios_enabled: true });

// `init` creates the RSA material only for a deployment that sets FCAF_SCENARIOS_ENABLED.
beforeAll(() => ensureVerifierRsaMaterial(config.data_dir, false));

async function ps384Session(extra: JsonRecord = {}) {
  return postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
    response_mode: "direct_post",
    presentation_request: { dcql_query: dcqlForClaims(["family_name"]) },
    request_behavior: { signing_algorithm: "PS384" },
    ...extra,
  });
}

describe("FCAF Request Object signing algorithm", () => {
  it("signs the Request Object with PS384 under the RSA certificate in x5c", async () => {
    const session = await ps384Session();
    const requestObject = await request(app).get(
      `/openid4vp/sessions/${session.session_id}/request`,
    );
    const header = decodeProtectedHeader(requestObject.text);
    const leaf = new X509Certificate(Buffer.from((header.x5c as string[])[0] as string, "base64"));

    expect(header).toMatchObject({ alg: "PS384", typ: "oauth-authz-req+jwt" });
    expect(leaf.publicKey.asymmetricKeyType).toBe("rsa");
    await expect(
      compactVerify(requestObject.text, await importX509(leaf.toString(), "PS384")),
    ).resolves.toBeDefined();
    expect((decodeJwt(requestObject.text) as JsonRecord).client_id).toBe(
      session.authorization_request.client_id,
    );
    expect(String(session.authorization_request.client_id)).toMatch(/^x509_hash:/);
  });

  it("names a different Client Identifier than the ES256 verifier certificate", async () => {
    const rsa = await ps384Session();
    const es = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
      response_mode: "direct_post",
    });

    expect(rsa.authorization_request.client_id).not.toBe(es.authorization_request.client_id);
  });

  it("verifies a presentation bound to the RSA Client Identifier", async () => {
    const session = await ps384Session();
    const presentation = await sdJwtPresentation({
      credential: await pidSdJwtCredential(),
      authorizationRequest: session.authorization_request,
      disclosedClaims: ["family_name"],
    });

    const response = await request(app)
      .post(`/openid4vp/sessions/${session.session_id}/response`)
      .send({
        state: session.authorization_request.state,
        vp_token: JSON.stringify({ query_0: [presentation] }),
      });

    expect(response.status, response.text).toBe(200);
    const capture = await getJson<VpSessionResponse>(
      app,
      `/openid4vp/sessions/${session.session_id}`,
    );
    expect(capture.checks).toMatchObject({ presentation_valid: true, errors: [] });
  });

  it("leaves the default request ES256", async () => {
    const session = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
      response_mode: "direct_post",
    });
    const requestObject = await request(app).get(
      `/openid4vp/sessions/${session.session_id}/request`,
    );

    expect(decodeProtectedHeader(requestObject.text).alg).toBe("ES256");
  });

  it.each([
    [{ request_behavior: { signing_algorithm: "ES384" } }, "invalid_request_behavior"],
    [
      { request_behavior: { signing_algorithm: "PS384", signing_key: "unrelated" } },
      "signing_algorithm_excludes_other_signing_behaviors",
    ],
    [
      { client_id_scheme: "decentralized_identifier" },
      "signing_algorithm_requires_x509_hash_client_id",
    ],
  ])("refuses %o", async (body, error) => {
    const response = await request(app)
      .post("/openid4vp/sessions")
      .send({
        response_mode: "direct_post",
        request_behavior: { signing_algorithm: "PS384" },
        ...body,
      });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error });
  });

  it("is refused with an explanation when the RSA material was not provisioned", async () => {
    const response = await request(
      createApp({
        ...config,
        data_dir: `${config.data_dir}-without-rsa`,
        fcaf_scenarios_enabled: true,
      }),
    )
      .post("/openid4vp/sessions")
      .send({ response_mode: "direct_post", request_behavior: { signing_algorithm: "PS384" } });

    expect(response.status).toBe(400);
    expect(response.body).toMatchObject({ error: "verifier_rsa_material_not_configured" });
  });
});
