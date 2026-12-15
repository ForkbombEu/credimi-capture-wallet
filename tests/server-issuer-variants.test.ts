import { CompactEncrypt, type JWK, importJWK } from "jose";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { getJson, postJson } from "./support/http.js";
import { type SessionCreateResponse, preAuthorizedToken } from "./support/issuance.js";
import { generateEs256Key } from "./support/keys.js";
import { issuerProtocolPath, serverTestSuite } from "./support/server.js";

const { config, postDpopProof } = serverTestSuite("fake-issuer-test-");
const app = createApp(config);

const metadataOf = (issuerId: string) =>
  getJson<JsonRecord>(app, `/.well-known/openid-credential-issuer/issuers/${issuerId}`);

function proofTypes(metadata: JsonRecord): Record<string, JsonRecord[]> {
  const configurations = metadata.credential_configurations_supported as Record<string, JsonRecord>;
  return Object.fromEntries(
    Object.entries(configurations).map(([id, entry]) => [
      id,
      [entry.proof_types_supported as JsonRecord],
    ]),
  );
}

describe("issuer configurations advertising one proof type", () => {
  it.each([
    [
      "eu-pid-attestation-only",
      {
        attestation: {
          proof_signing_alg_values_supported: ["ES256"],
          key_attestations_required: {},
        },
      },
    ],
    ["eu-pid-di-vp-only", { di_vp: { proof_signing_alg_values_supported: ["eddsa-2022"] } }],
  ])("%s advertises exactly that proof type for every credential", async (issuerId, expected) => {
    const entries = Object.values(proofTypes(await metadataOf(issuerId)));

    expect(entries).toHaveLength(2);
    for (const [advertised] of entries) expect(advertised).toEqual(expected);
  });

  it("serves them as sessions of their own configuration", async () => {
    const session = await postJson<SessionCreateResponse>(app, "/sessions", {
      issuer_configuration_id: "eu-pid-attestation-only",
    });

    expect(session.credential_configuration_id).toBe(
      "urn:eu.europa.ec.eudi:pid:1.sd-jwt.attestation-only",
    );
  });

  it("keeps jwt-only and jwt-plus-attestation issuers as they were", async () => {
    const jwtOnly = Object.values(proofTypes(await metadataOf("eu-pid-jwt-proof-only")))[0]?.[0];
    const both = Object.values(proofTypes(await metadataOf("eu-pid-device-bound")))[0]?.[0];

    expect(Object.keys(jwtOnly ?? {})).toEqual(["jwt"]);
    expect(Object.keys(both ?? {})).toEqual(["jwt", "attestation"]);
  });
});

describe("issuer configurations with their own Credential Request encryption policy", () => {
  it("advertises optional encryption by default, required encryption, or none", async () => {
    const optional = await metadataOf("eu-pid-device-bound");
    const required = await metadataOf("eu-pid-request-encryption-required");
    const none = await metadataOf("eu-pid-no-request-encryption");

    expect(optional.credential_request_encryption).toMatchObject({ encryption_required: false });
    expect(required.credential_request_encryption).toMatchObject({ encryption_required: true });
    expect(required.credential_response_encryption).toMatchObject({ encryption_required: false });
    expect(none).not.toHaveProperty("credential_request_encryption");
    expect(none).not.toHaveProperty("credential_response_encryption");
  });

  it("refuses an unencrypted Credential Request when encryption is required, and only then", async () => {
    const session = await postJson<SessionCreateResponse>(app, "/sessions", {
      flow: "pre_authorized_code",
      issuer_configuration_id: "eu-pid-request-encryption-required",
    });
    const dpop = await generateEs256Key();
    const token = await preAuthorizedToken(app, session, dpop, config.issuer_base_url);
    const path = issuerProtocolPath(session, "/credential");
    const send = async (body: () => request.Test) =>
      body()
        .set("authorization", `DPoP ${token.access_token}`)
        .set("DPoP", await postDpopProof(dpop, path, token.access_token));
    const credentialRequest = { credential_configuration_id: session.credential_configuration_id };

    const plain = await send(() => request(app).post(path).send(credentialRequest));
    const issuerKey = (
      (await metadataOf(session.issuer_configuration_id)).credential_request_encryption as {
        jwks: { keys: JWK[] };
      }
    ).jwks.keys[0] as JWK;
    const encrypted = await new CompactEncrypt(Buffer.from(JSON.stringify(credentialRequest)))
      .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM", kid: issuerKey.kid })
      .encrypt(await importJWK(issuerKey, "ECDH-ES"));
    const sent = await send(() => request(app).post(path).type("application/jwt").send(encrypted));

    expect(plain.status).toBe(400);
    expect(plain.body).toMatchObject({ error: "invalid_encryption_parameters" });
    expect(sent.body).not.toMatchObject({ error: "invalid_encryption_parameters" });
  });
});
