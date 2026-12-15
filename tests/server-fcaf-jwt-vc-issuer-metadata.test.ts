import { type JWK, compactVerify, importJWK } from "jose";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { parseJwtVcIssuerMetadata } from "../src/fcaf/jwt-vc-issuer-metadata.js";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { issuer, parts } from "./support/credential-issue.js";
import { getJson } from "./support/http.js";
import { serverTestSuite } from "./support/server.js";

const suite = serverTestSuite("fake-issuer-test-");
const { config } = suite;
const app = createApp({ ...config, fcaf_scenarios_enabled: true });
const issue = issuer(config, suite);

const pathOf = (url: string) => new URL(url).pathname;

async function issueWith(metadata: JsonRecord) {
  const result = await issue(app, { jwt_vc_issuer_metadata: metadata });
  const compact = String(result.credential?.credential);
  const { jwt, header, payload } = parts(compact);
  return { ...result, jwt, header, payload, hosted: result.capture.jwt_vc_issuer_metadata };
}

/** Whether the credential's signature verifies with a key of the served metadata's `jwks`. */
async function verifiesWithPublishedKey(jwt: string, jwks: { keys: JWK[] }): Promise<boolean> {
  for (const key of jwks.keys) {
    try {
      await compactVerify(jwt, await importJWK(key, "ES256"));
      return true;
    } catch {}
  }
  return false;
}

describe("FCAF JWT VC Issuer Metadata", () => {
  it("issues a credential with no x5c, an iss on this service and a kid the served metadata resolves", async () => {
    const { jwt, header, payload, hosted, session } = await issueWith({});

    expect(hosted?.iss).toBe(`${config.issuer_base_url}/jwt-vc-issuers/${session.session_id}`);
    expect(payload?.iss).toBe(hosted?.iss);
    expect(payload?.cnf).toEqual(expect.any(Object));
    expect(header).not.toHaveProperty("x5c");
    expect(header).toMatchObject({ alg: "ES256", typ: "dc+sd-jwt", kid: hosted?.kid_header });
    expect(hosted?.well_known_url).toBe(
      `${config.issuer_base_url}/.well-known/jwt-vc-issuer/jwt-vc-issuers/${session.session_id}`,
    );
    const metadata = await getJson<{ issuer: string; jwks: { keys: JWK[] } }>(
      app,
      pathOf(String(hosted?.well_known_url)),
    );
    expect(metadata.issuer).toBe(payload?.iss);
    expect(metadata.jwks.keys.map((key) => key.kid)).toContain(header?.kid);
    expect(await verifiesWithPublishedKey(jwt, metadata.jwks)).toBe(true);
  });

  it("derives the well-known URL without the trailing slash of iss, and says so in the metadata", async () => {
    const { hosted, payload, session } = await issueWith({ iss_trailing_slash: true });

    expect(String(payload?.iss).endsWith(`/${session.session_id}/`)).toBe(true);
    expect(hosted?.well_known_url?.endsWith(`/${session.session_id}`)).toBe(true);
    const metadata = await getJson<{ issuer: string }>(app, pathOf(String(hosted?.well_known_url)));
    expect(metadata.issuer).toBe(payload?.iss);
  });

  it("delivers a jwks_uri and serves the key set there", async () => {
    const { hosted, jwt, payload } = await issueWith({ metadata_delivery: "jwks_uri" });
    const metadata = await getJson<{ issuer: string; jwks_uri: string; jwks?: unknown }>(
      app,
      pathOf(String(hosted?.well_known_url)),
    );

    expect(metadata.jwks).toBeUndefined();
    expect(metadata.issuer).toBe(payload?.iss);
    expect(metadata.jwks_uri).toBe(hosted?.documents.jwks?.url);
    const jwks = await getJson<{ keys: JWK[] }>(app, pathOf(metadata.jwks_uri));
    expect(await verifiesWithPublishedKey(jwt, jwks)).toBe(true);
  });

  it("signs with a key the metadata does not publish when asked to", async () => {
    const { jwt, header, hosted } = await issueWith({ signing_key: "unrelated" });
    const metadata = await getJson<{ jwks: { keys: JWK[] } }>(
      app,
      pathOf(String(hosted?.well_known_url)),
    );

    expect(header?.kid).toBe(metadata.jwks.keys[0]?.kid);
    expect(await verifiesWithPublishedKey(jwt, metadata.jwks)).toBe(false);
  });

  it.each([
    ["mismatch", (kid: unknown) => kid === "credimi-unknown-kid"],
    ["omit", (kid: unknown) => kid === undefined],
  ])("carries a %s kid header", async (kid, check) => {
    const { header, hosted } = await issueWith({ kid });

    expect(check(header?.kid)).toBe(true);
    expect(hosted?.kid).toBe(kid);
  });

  it("serves a test's own metadata, status, content type and placeholders", async () => {
    const { hosted, session } = await issueWith({
      documents: {
        metadata: {
          body: { issuer: "https://other.example.test/", jwks: "{{unrelated_jwks}}" },
          cache_control: "no-store",
        },
        extra: { body: "{{iss}}", status: 503, content_type: "text/plain" },
      },
    });

    const metadata = await request(app).get(pathOf(String(hosted?.well_known_url)));
    const extra = await request(app).get(`/jwt-vc-issuers/${session.session_id}/extra`);

    expect(metadata.headers["cache-control"]).toBe("no-store");
    expect(metadata.headers.etag).toBeUndefined();
    expect(metadata.body.issuer).toBe("https://other.example.test/");
    expect(metadata.body.jwks.keys).toHaveLength(1);
    expect(extra.status).toBe(503);
    expect(extra.text).toBe(hosted?.iss);
  });

  it("answers 404 to a Wallet that appends the well-known path to iss, and records the request", async () => {
    const { hosted, session } = await issueWith({});

    const wrong = await request(app).get(
      `/jwt-vc-issuers/${session.session_id}/.well-known/jwt-vc-issuer`,
    );
    const asDocument = await request(app).get(`/jwt-vc-issuers/${session.session_id}/metadata`);
    await request(app).get(pathOf(String(hosted?.well_known_url)));
    const requests = await getJson<{
      requests: Array<{ path: string; response: { status: number } }>;
    }>(app, `/sessions/${session.session_id}/requests`);

    expect(wrong.status).toBe(404);
    expect(asDocument.status).toBe(404);
    const byPath = new Map(requests.requests.map((entry) => [entry.path, entry.response.status]));
    expect(byPath.get(`/jwt-vc-issuers/${session.session_id}/.well-known/jwt-vc-issuer`)).toBe(404);
    expect(byPath.get(pathOf(String(hosted?.well_known_url)))).toBe(200);
  });

  it("uses a custom iss as is and hosts nothing", async () => {
    const { header, payload, hosted } = await issueWith({ iss: "https://127.0.0.1.nip.io/issuer" });

    expect(payload?.iss).toBe("https://127.0.0.1.nip.io/issuer");
    expect(hosted).toMatchObject({ iss: "https://127.0.0.1.nip.io/issuer", documents: {} });
    expect(hosted).not.toHaveProperty("well_known_url");
    expect(header).not.toHaveProperty("x5c");
  });

  it("leaves the default credential as it was", async () => {
    const { credential } = await issue(app, {});

    expect(parts(String(credential?.credential)).header?.x5c).toEqual(expect.any(Array));
  });

  it.each([
    [{ iss: "ftp://example.test" }, /absolute http or https URL/],
    [{ iss: "not a url" }, /absolute http or https URL/],
    [{ iss: "https://example.test", documents: { metadata: { body: {} } } }, /custom iss/],
    [{ iss: "https://example.test", iss_trailing_slash: true }, /custom iss/],
    [{ signing_key: "root" }, /signing_key must be one of/],
    [{ kid: "wrong" }, /kid must be one of/],
    [{ metadata_delivery: "inline" }, /metadata_delivery must be one of/],
    [{ iss_trailing_slash: false }, /may only be true/],
    [{ documents: { metadata: { body: "{{nope}}" } } }, /unknown placeholder nope/],
    [{ documents: { Metadata: { body: {} } } }, /document name/],
    [{ extra: 1 }, /unknown jwt_vc_issuer_metadata member/],
  ])("refuses %j", (input, message) => {
    const result = parseJwtVcIssuerMetadata(input);

    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.description).toMatch(message);
  });

  it("is refused without FCAF scenarios, with signing_chain, and with a claim edit of iss", async () => {
    const disabled = await request(createApp(config))
      .post("/sessions")
      .send({ jwt_vc_issuer_metadata: {} });
    const chain = await request(app)
      .post("/sessions")
      .send({ jwt_vc_issuer_metadata: {}, signing_chain: "valid" });
    const iss = await request(app)
      .post("/sessions")
      .send({ jwt_vc_issuer_metadata: {}, claim_edits: { set: [{ name: "iss", value: "x" }] } });

    expect(disabled.body).toEqual({ error: "jwt_vc_issuer_metadata_not_enabled" });
    expect(chain.body).toMatchObject({ error: "invalid_jwt_vc_issuer_metadata" });
    expect(iss.body).toMatchObject({ error: "invalid_claim_edits" });
  });
});
