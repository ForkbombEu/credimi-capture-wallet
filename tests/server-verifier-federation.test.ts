import type { Request } from "express";
import { type JWK, calculateJwkThumbprint, createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/server/app.js";
import { recordEntityConfigurationFetch } from "../src/server/federation-evidence.js";
import { CaptureStore } from "../src/state.js";
import { getJson, postJson } from "./support/http.js";
import {
  type VpSessionCreateResponse,
  type VpSessionResponse,
  dcqlForClaims,
  encryptedAuthorizationResponse,
  sdJwtPresentation,
} from "./support/presentation.js";
import { serverTestSuite } from "./support/server.js";

const { config, pidSdJwtCredential } = serverTestSuite("verifier-federation-");
const publicBase = "https://verifier.example.test";
const clientId = `openid_federation:${publicBase}/openid4vp`;
const options = {
  client_id_scheme: "openid_federation",
  presentation_request: { dcql_query: dcqlForClaims(["family_name"]) },
};

function federatedApp() {
  return createApp({
    ...config,
    public_base_url: publicBase,
    federation: { enabled: true, authority_hints: ["https://authority.example.test"] },
  });
}

describe("OpenID4VP federation", () => {
  it("does not offer or create federation sessions when disabled", async () => {
    const app = createApp(config);
    expect(await getJson(app, "/openid4vp/client-identifiers")).not.toHaveProperty(
      "openid_federation",
    );
    await request(app)
      .post("/openid4vp/sessions")
      .send(options)
      .expect(400, { error: "unsupported_client_id_scheme" });
  });

  it.each([
    [{ request_delivery: "plain" }, "openid_federation_requires_signed_request"],
    [{ request_delivery: "multisigned" }, "multisigned_request_delivery_requires_dc_api"],
    [{ response_mode: "dc_api" }, "client_id_scheme_unsupported_for_dc_api"],
    [{ response_mode: "dc_api.jwt" }, "client_id_scheme_unsupported_for_dc_api"],
  ])("rejects unsupported federation options %j", async (extra, error) => {
    await request(federatedApp())
      .post("/openid4vp/sessions")
      .send({ ...options, ...extra })
      .expect(400, { error });
  });

  it.each([
    { mode: "direct_post", delivery: "by_value", metadata: undefined },
    { mode: "direct_post.jwt", delivery: "by_reference", metadata: undefined },
    { mode: "direct_post.jwt", delivery: "by_reference", metadata: null },
    { mode: "direct_post.jwt", delivery: "by_value", metadata: { jwks: null } },
  ])(
    "validates $mode via $delivery with inline metadata $metadata using only federation keys",
    async ({ mode, delivery, metadata }) => {
      const app = federatedApp();
      expect(await getJson(app, "/openid4vp/client-identifiers")).toMatchObject({
        openid_federation: clientId,
      });
      const leaf = await request(app).get("/openid4vp/.well-known/openid-federation").expect(200);
      const entity = decodeJwt<{
        jwks: { keys: JWK[] };
        metadata: { openid_credential_verifier: { jwks: { keys: JWK[] } } };
      }>(leaf.text);
      expect(entity.sub).toBe(`${publicBase}/openid4vp`);
      const verifier = entity.metadata.openid_credential_verifier;
      expect(verifier).toMatchObject({
        vp_formats_supported: { "dc+sd-jwt": expect.any(Object), mso_mdoc: expect.any(Object) },
        encrypted_response_enc_values_supported: expect.arrayContaining(["A256GCM"]),
      });
      const keys = [...entity.jwks.keys, ...verifier.jwks.keys];
      expect(new Set(await Promise.all(keys.map((key) => calculateJwkThumbprint(key)))).size).toBe(
        3,
      );
      for (const key of keys) expect(key).not.toHaveProperty("d");
      const session = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
        ...options,
        response_mode: mode,
        request_delivery: delivery,
        request_uri_method: delivery === "by_reference" ? "post" : undefined,
        client_metadata: metadata,
      });
      const outer = new URL(session.deeplink).searchParams;
      expect(outer.get("client_id")).toBe(clientId);
      const jwt =
        delivery === "by_reference"
          ? (
              await request(app)
                .post(new URL(String(outer.get("request_uri"))).pathname)
                .type("form")
                .send({ wallet_nonce: "wallet-nonce" })
                .expect(200)
            ).text
          : String(outer.get("request"));
      const { payload, protectedHeader } = await jwtVerify(jwt, createLocalJWKSet(verifier.jwks), {
        typ: "oauth-authz-req+jwt",
      });
      expect(protectedHeader.kid).toBe(verifier.jwks.keys.find((key) => key.use === "sig")?.kid);
      expect(protectedHeader).not.toHaveProperty("x5c");
      expect(payload.client_id).toBe(clientId);
      if (delivery === "by_reference") expect(payload.wallet_nonce).toBe("wallet-nonce");
      if (metadata === null) expect(payload).not.toHaveProperty("client_metadata");
      const presentation = await sdJwtPresentation({
        credential: await pidSdJwtCredential(),
        authorizationRequest: payload,
        disclosedClaims: ["family_name"],
      });
      const vp_token = { query_0: [presentation] };
      const encryptionKey = verifier.jwks.keys.find((key) => key.use === "enc");
      expect(encryptionKey).toMatchObject({ alg: "ECDH-ES", kid: expect.any(String) });
      const body =
        mode === "direct_post.jwt"
          ? {
              response: await encryptedAuthorizationResponse(
                { client_metadata: { jwks: { keys: [encryptionKey] } } },
                { state: payload.state, vp_token },
              ),
            }
          : { state: payload.state, vp_token: JSON.stringify(vp_token) };
      await request(app)
        .post(new URL(String(payload.response_uri)).pathname)
        .type("form")
        .send(body)
        .expect(200);
      const capture = await getJson<VpSessionResponse>(
        app,
        `/openid4vp/sessions/${session.session_id}`,
      );
      expect(capture.status).toBe("presentation_validated");
      expect(capture.checks).toMatchObject({
        nonce_verified: true,
        holder_binding_verified: true,
        dcql_query_matched: true,
      });
      expect(capture.raw?.presentation_response_decrypted?.vp_token).toEqual(vp_token);
    },
  );

  it("rejects a holder proof addressed to the bare Entity Identifier", async () => {
    const app = federatedApp();
    const session = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
      ...options,
      response_mode: "direct_post",
    });
    const presentation = await sdJwtPresentation({
      credential: await pidSdJwtCredential(),
      authorizationRequest: session.authorization_request,
      disclosedClaims: ["family_name"],
      audience: `${publicBase}/openid4vp`,
    });
    const response = await request(app)
      .post(`/openid4vp/sessions/${session.session_id}/response`)
      .send({
        state: session.authorization_request.state,
        vp_token: { query_0: [presentation] },
      });
    expect(response.status).toBe(400);
    expect(response.body.error).toBe("invalid_presentation");
  });

  describe("entity configuration fetch evidence", () => {
    const entityConfigurationPath = "/openid4vp/.well-known/openid-federation";
    const retrievals = (capture: VpSessionResponse) =>
      capture.events.filter(
        (event) => event.type === "vp_federation_entity_configuration_retrieved",
      );

    it("records a Wallet's fetch on the federation session it follows, with the request's headers", async () => {
      const app = federatedApp();
      const session = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", options);

      await request(app).get(entityConfigurationPath).set("User-Agent", "federation-wallet/1");
      const capture = await getJson<VpSessionResponse>(
        app,
        `/openid4vp/sessions/${session.session_id}`,
      );

      expect(retrievals(capture)).toHaveLength(1);
      expect(retrievals(capture)[0]?.detail).toMatchObject({
        candidate_sessions: 1,
        request: {
          method: "GET",
          target: entityConfigurationPath,
          headers: expect.objectContaining({ "user-agent": "federation-wallet/1" }),
        },
      });
    });

    it("records it on every plausible session and says how many there were", async () => {
      const app = federatedApp();
      const first = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", options);
      const second = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", options);

      await request(app).get(entityConfigurationPath);

      for (const session of [first, second]) {
        const capture = await getJson<VpSessionResponse>(
          app,
          `/openid4vp/sessions/${session.session_id}`,
        );
        expect(retrievals(capture)[0]?.detail).toMatchObject({ candidate_sessions: 2 });
      }
    });

    it("leaves other sessions alone, and a session older than the window", async () => {
      const store = new CaptureStore(config);
      const app = createApp(
        {
          ...config,
          public_base_url: publicBase,
          federation: { enabled: true, authority_hints: ["https://authority.example.test"] },
        },
        store,
      );
      const federation = await postJson<VpSessionCreateResponse>(
        app,
        "/openid4vp/sessions",
        options,
      );
      const plain = await postJson<VpSessionCreateResponse>(app, "/openid4vp/sessions", {
        presentation_request: { dcql_query: dcqlForClaims(["family_name"]) },
      });
      const created = Date.parse(store.vpSessions.get(federation.session_id)?.events[0]?.at ?? "");

      recordEntityConfigurationFetch(
        store,
        { method: "GET", originalUrl: entityConfigurationPath, headers: {} } as Request,
        created + 121_000,
      );
      await request(app).get(entityConfigurationPath);

      const events = (id: string) => store.vpSessions.get(id)?.events ?? [];
      const retrieved = (id: string) =>
        events(id).filter((event) => event.type === "vp_federation_entity_configuration_retrieved");
      expect(retrieved(federation.session_id)).toHaveLength(1);
      expect(retrieved(plain.session_id)).toHaveLength(0);
    });
  });
});
