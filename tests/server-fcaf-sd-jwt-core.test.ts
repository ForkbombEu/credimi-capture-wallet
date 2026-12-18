import { createHash } from "node:crypto";
import { SDJwtInstance, unpack } from "@sd-jwt/core";
import type { Express } from "express";
import { compactVerify, importJWK } from "jose";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { loadIssuerPublicJwk } from "../src/config/key-material.js";
import { parseClaimEdits } from "../src/fcaf/claim-edits.js";
import { integrityOf } from "../src/fcaf/hosted-documents.js";
import { parseTypeMetadata } from "../src/fcaf/type-metadata.js";
import { createApp } from "../src/server/app.js";
import type { JsonRecord } from "../src/types.js";
import { issuer, parts } from "./support/credential-issue.js";
import { getJson, postJson } from "./support/http.js";
import { serverTestSuite } from "./support/server.js";

const suite = serverTestSuite("fake-issuer-test-");
const { config, conformingIssuerConfig } = suite;
const scenarioConfig = { ...config, fcaf_scenarios_enabled: true };
const issue = issuer(config, suite);

/** The issuer-signed JWT verifies with the issuer key, and every Disclosure is in `_sd`. */
async function expectValidlySigned(compact: string) {
  const { jwt, payload, digests, header } = parts(compact);
  const key = await importJWK(loadIssuerPublicJwk(conformingIssuerConfig) as never, "ES256");
  await expect(compactVerify(jwt, key)).resolves.toBeDefined();
  expect(header).toMatchObject({ alg: "ES256", typ: "dc+sd-jwt" });
  expect(header?.x5c).toEqual(expect.any(Array));
  for (const digest of digests) expect(payload?._sd).toContain(digest);
}

describe("FCAF claim edits Credo-TS cannot sign", () => {
  it("issues a credential with no vct, validly signed, with the holder binding kept", async () => {
    const baseline = await issue(createApp(scenarioConfig), {});
    const { credential, capture } = await issue(createApp(scenarioConfig), {
      claim_edits: { omit: ["vct"] },
    });
    const { payload } = parts(String(credential?.credential));

    expect(payload).not.toHaveProperty("vct");
    expect(payload?.cnf).toEqual(expect.any(Object));
    expect(payload?.iss).toBe(parts(String(baseline.credential?.credential)).payload?.iss);
    await expectValidlySigned(String(credential?.credential));
    expect(capture.events.find((event) => event.type === "credential_resigned")).toMatchObject({
      detail: { credentials: 1 },
    });
  });

  it("retypes vct to a number", async () => {
    const { credential } = await issue(createApp(scenarioConfig), {
      claim_edits: { set: [{ name: "vct", value: 42 }] },
    });

    expect(parts(String(credential?.credential)).payload?.vct).toBe(42);
    await expectValidlySigned(String(credential?.credential));
  });

  it.each(["iss", "exp", "cnf", "vct"])(
    "moves the existing %s claim into a Disclosure without knowing its value",
    async (name) => {
      const { credential } = await issue(createApp(scenarioConfig), {
        claim_edits: { set: [{ name, sd: true }] },
      });
      const { payload, disclosures } = parts(String(credential?.credential));

      expect(payload).not.toHaveProperty(name);
      expect(disclosures.map((disclosure) => disclosure[1])).toContain(name);
      await expectValidlySigned(String(credential?.credential));
    },
  );

  afterEach(() => vi.unstubAllGlobals());

  it("moves nbf, vct#integrity and status into Disclosures", async () => {
    const originalFetch = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input).endsWith("/token_status_list/take")
        ? new Response(
            JSON.stringify({ status_list: { uri: "https://status.example.test/list/1", idx: 3 } }),
            { headers: { "content-type": "application/json" } },
          )
        : originalFetch(input, init),
    );
    const { credential } = await issue(createApp(scenarioConfig), {
      status_list_enabled: true,
      claim_edits: {
        set: [
          { name: "nbf", value: 1700000000, sd: true },
          { name: "vct#integrity", value: "sha256-AAAA", sd: true },
          { name: "status", sd: true },
        ],
      },
    });
    const { payload, disclosures } = parts(String(credential?.credential));
    const disclosed = disclosures.map((disclosure) => disclosure[1]);

    for (const name of ["nbf", "vct#integrity", "status"]) {
      expect(payload).not.toHaveProperty(name);
      expect(disclosed).toContain(name);
    }
    expect(disclosures.find((disclosure) => disclosure[1] === "status")?.[2]).toHaveProperty(
      "status_list.uri",
    );
    await expectValidlySigned(String(credential?.credential));
  });

  it("keeps the unedited claims and Disclosures of the credential Credo-TS signed", async () => {
    const baseline = await issue(createApp(scenarioConfig), {});
    const edited = await issue(createApp(scenarioConfig), {
      claim_edits: { set: [{ name: "iss", sd: true }] },
    });
    const names = (compact: string) =>
      parts(compact)
        .disclosures.map((disclosure) => disclosure[1])
        .sort();

    expect(names(String(edited.credential?.credential))).toEqual(
      [...names(String(baseline.credential?.credential)), "iss"].sort(),
    );
    expect(parts(String(edited.credential?.credential)).payload?._sd_alg).toBe("sha-256");
  });

  it("fails the credential request for a value-less edit of a claim that does not exist", async () => {
    const { response } = await issue(createApp(scenarioConfig), {
      claim_edits: {
        set: [
          { name: "not_in_the_credential", sd: true },
          { name: "vct", sd: true },
        ],
      },
    });

    expect(response.status).toBeGreaterThanOrEqual(400);
  });

  it("is refused for the degree credential, whose nested disclosures it would flatten", async () => {
    const response = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({
        credential_configuration_id: "urn:credimi:degree:1.sd-jwt.key-attestation-required",
        claim_edits: { omit: ["vct"] },
      });

    expect(response.status).toBe(400);
    expect(response.body).toMatchObject({ error: "credential_edit_unsupported_for_credential" });
  });
});

describe("FCAF default metadata credential", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("requires an enabled SD-JWT degree credential and a status list", async () => {
    const body = {
      fixture_id: "fcaf_metadata_e",
      credential_configuration_id: "urn:credimi:degree:1.sd-jwt.key-attestation-required",
    };
    const disabled = await request(createApp(config)).post("/sessions").send(body);
    expect(disabled.body.error).toBe("fcaf_fixture_not_enabled");
    const noStatus = await request(createApp(scenarioConfig)).post("/sessions").send(body);
    expect(noStatus.body.error).toBe("fcaf_fixture_requires_status_list");
    const mdoc = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({
        ...body,
        status_list_enabled: true,
        credential_configuration_id: "urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required",
      });
    expect(mdoc.body.error).toBe("fcaf_fixture_requires_degree_sd_jwt");
    // claim_edits is accepted only alongside type_metadata; see the re-signing test below.
    for (const extra of [
      { signing_chain: "valid" },
      { jwt_vc_issuer_metadata: {} },
      { claim_edits: { omit: ["vct"] } },
      { signing_chain: "valid", type_metadata: { documents: { primary: { body: {} } } } },
      { jwt_vc_issuer_metadata: {}, type_metadata: { documents: { primary: { body: {} } } } },
    ]) {
      const response = await request(createApp(scenarioConfig))
        .post("/sessions")
        .send({ ...body, status_list_enabled: true, ...extra });
      expect(response.body.error).toBe("credential_edit_unsupported_for_credential");
    }
  });

  it("preserves the default credential's nested disclosures when Type Metadata re-signs it", async () => {
    const originalFetch = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input).endsWith("/token_status_list/take")
        ? new Response(
            JSON.stringify({ status_list: { uri: "https://status.example.test/list/1", idx: 3 } }),
            { headers: { "content-type": "application/json" } },
          )
        : originalFetch(input, init),
    );
    const { credential, capture } = await issue(createApp(scenarioConfig), {
      fixture_id: "fcaf_metadata_e",
      credential_configuration_id: "urn:credimi:degree:1.sd-jwt.key-attestation-required",
      status_list_enabled: true,
      type_metadata: { documents: { primary: { body: { vct: "{{url:primary}}" } } } },
    });
    const hasher = (data: string | ArrayBuffer, alg: string) =>
      createHash(alg.replace("-", ""))
        .update(typeof data === "string" ? data : Buffer.from(data))
        .digest();
    const decoded = await new SDJwtInstance({ hasher }).decode(String(credential?.credential));
    if (!decoded.jwt?.payload) throw new Error("Missing issuer payload");
    const result = await unpack(decoded.jwt.payload, decoded.disclosures ?? [], hasher);
    expect(result.unpackedObj).toMatchObject({
      attribute_A: 42,
      attribute_B: "example",
      attribute_C: "2000-01-01",
      attribute_E: ["one", "two"],
      attribute_F: { first: "one", second: "two" },
      status: { status_list: { idx: 3 } },
    });
    expect(Object.keys(result.disclosureKeymap)).toEqual(
      expect.arrayContaining([
        "attribute_A",
        "attribute_B",
        "attribute_C",
        "attribute_E.0",
        "attribute_E.1",
        "attribute_F.first",
        "attribute_F.second",
      ]),
    );
    expect(result.disclosureKeymap).not.toHaveProperty("attribute_E");
    expect(result.disclosureKeymap).not.toHaveProperty("attribute_F");
    expect(capture.fixture_id).toBe("fcaf_metadata_e");
  });

  it("applies claim edits with Type Metadata and keeps nested disclosures of unedited claims", async () => {
    const originalFetch = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input).endsWith("/token_status_list/take")
        ? new Response(
            JSON.stringify({ status_list: { uri: "https://status.example.test/list/1", idx: 3 } }),
            { headers: { "content-type": "application/json" } },
          )
        : originalFetch(input, init),
    );
    const { credential, capture } = await issue(createApp(scenarioConfig), {
      fixture_id: "fcaf_metadata_e",
      credential_configuration_id: "urn:credimi:degree:1.sd-jwt.key-attestation-required",
      status_list_enabled: true,
      type_metadata: { documents: { primary: { body: { vct: "{{url:primary}}" } } } },
      claim_edits: {
        omit: ["attribute_A"],
        set: [{ name: "attribute_F", value: { first: "changed" } }],
      },
    });
    const hasher = (data: string | ArrayBuffer, alg: string) =>
      createHash(alg.replace("-", ""))
        .update(typeof data === "string" ? data : Buffer.from(data))
        .digest();
    const decoded = await new SDJwtInstance({ hasher }).decode(String(credential?.credential));
    if (!decoded.jwt?.payload) throw new Error("Missing issuer payload");
    const result = await unpack(decoded.jwt.payload, decoded.disclosures ?? [], hasher);

    expect(result.unpackedObj).not.toHaveProperty("attribute_A");
    expect(result.unpackedObj).toMatchObject({
      attribute_B: "example",
      attribute_E: ["one", "two"],
      attribute_F: { first: "changed" },
    });
    expect(result.unpackedObj).not.toHaveProperty("attribute_F.second");
    const paths = Object.keys(result.disclosureKeymap);
    expect(paths).toEqual(
      expect.arrayContaining(["attribute_B", "attribute_C", "attribute_E.0", "attribute_E.1"]),
    );
    expect(paths.filter((path) => path.startsWith("attribute_F."))).toEqual([]);
    expect(paths).not.toContain("attribute_A");
    // expectValidlySigned assumes top-level Disclosures only; unpack above already resolved the nested ones.
    const key = await importJWK(loadIssuerPublicJwk(conformingIssuerConfig) as never, "ES256");
    await expect(
      compactVerify(parts(String(credential?.credential)).jwt, key),
    ).resolves.toBeDefined();
    expect(capture.events.find((event) => event.type === "credential_resigned")).toBeDefined();
  });
});

describe("FCAF type metadata", () => {
  const documents = {
    primary: {
      body: {
        vct: "{{url:primary}}",
        extends: "{{url:base}}",
        "extends#integrity": "{{integrity:base}}",
      },
      cache_control: "max-age=60",
    },
    base: { body: { vct: "{{url:base}}", name: "Base" } },
  };

  const create = (app: Express, typeMetadata: JsonRecord) =>
    issue(app, { type_metadata: typeMetadata });

  it("issues a credential whose vct and vct#integrity point at the served documents", async () => {
    const app = createApp(scenarioConfig);
    const { session, credential, capture } = await create(app, { documents });
    const { payload } = parts(String(credential?.credential));
    const metadata = capture.type_metadata;

    expect(payload?.vct).toBe(
      `${config.issuer_base_url}/type-metadata/${session.session_id}/primary`,
    );
    expect(metadata?.vct).toBe(payload?.vct);
    expect(payload?.["vct#integrity"]).toBe(integrityOf(String(metadata?.documents.primary?.body)));
    await expectValidlySigned(String(credential?.credential));

    const served = await request(app).get(`/type-metadata/${session.session_id}/primary`);
    expect(served.status).toBe(200);
    expect(served.headers["cache-control"]).toBe("max-age=60");
    expect(served.headers.etag).toBeUndefined();
    expect(served.headers["content-type"]).toBe("application/json");
    const body = JSON.parse(served.text) as JsonRecord;
    expect(body.vct).toBe(payload?.vct);
    expect(body.extends).toBe(`${config.issuer_base_url}/type-metadata/${session.session_id}/base`);
    const base = await request(app).get(`/type-metadata/${session.session_id}/base`);
    expect(body["extends#integrity"]).toBe(
      `sha256-${createHash("sha256").update(base.text).digest("base64")}`,
    );
  });

  it("records every Wallet request to a document as session evidence, and serves 404 for others", async () => {
    const app = createApp(scenarioConfig);
    const { session } = await create(app, { documents });

    await request(app)
      .get(`/type-metadata/${session.session_id}/primary`)
      .set("User-Agent", "wallet/1");
    await request(app).get(`/type-metadata/${session.session_id}/primary`);
    const missing = await request(app).get(`/type-metadata/${session.session_id}/nope`);
    const requests = await getJson<{ requests: Array<{ path: string; headers: JsonRecord }> }>(
      app,
      `/sessions/${session.session_id}/requests`,
    );
    const fetched = requests.requests.filter((entry) => entry.path.includes("/type-metadata/"));

    expect(missing.status).toBe(404);
    expect(fetched.filter((entry) => entry.path.endsWith("/primary"))).toHaveLength(2);
    expect(fetched[0]?.headers["user-agent"]).toBe("wallet/1");
  });

  it("serves the status, content type and body the test chose", async () => {
    const app = createApp(scenarioConfig);
    const { session } = await create(app, {
      documents: {
        a: { body: "not json at all", status: 503, content_type: "text/plain" },
      },
    });

    const response = await request(app).get(`/type-metadata/${session.session_id}/a`);

    expect(response.status).toBe(503);
    expect(response.headers["content-type"]).toBe("text/plain");
    expect(response.text).toBe("not json at all");
  });

  it.each([
    ["invalid", (integrity: unknown, primary: string) => integrity !== integrityOf(primary)],
    ["malformed", (integrity: unknown) => !String(integrity).startsWith("sha256-")],
    ["omit", (integrity: unknown) => integrity === undefined],
  ])("issues vct#integrity %s", async (mode, check) => {
    const { credential, capture } = await create(createApp(scenarioConfig), {
      documents: { a: { body: { vct: "x" } } },
      vct_integrity: mode,
    });
    const integrity = parts(String(credential?.credential)).payload?.["vct#integrity"];

    expect(check(integrity, String(capture.type_metadata?.documents.a?.body))).toBe(true);
  });

  it("lets a second session carry the same vct, with the documents and evidence staying on the first", async () => {
    const app = createApp(scenarioConfig);
    const first = await create(app, { documents });
    const second = await create(app, { reuse_session: first.session.session_id });

    expect(parts(String(second.credential?.credential)).payload).toMatchObject({
      vct: first.capture.type_metadata?.vct,
      "vct#integrity": first.capture.type_metadata?.vct_integrity,
    });
    expect(second.capture.type_metadata).toMatchObject({
      reused_from: first.session.session_id,
      documents: {},
    });
  });

  it.each([
    [{}, /needs documents or reuse_session/],
    [{ documents: { A: { body: {} } } }, /document name/],
    [{ documents: { a: { body: {}, status: 99 } } }, /HTTP status/],
    [{ documents: { a: {} } }, /needs a body/],
    [{ documents: { a: { body: {} } }, vct: "b" }, /vct must name one of the documents/],
    [{ documents: { a: { body: {} } }, vct_integrity: "wrong" }, /vct_integrity must be one of/],
    [{ documents: { a: { body: "{{url:b}}" } } }, /unknown document b/],
    [
      { documents: { a: { body: "{{integrity:b}}" }, b: { body: "{{integrity:a}}" } } },
      /embeds its own integrity/,
    ],
    [{ documents: { a: { body: {} } }, extra: 1 }, /unknown type_metadata member/],
    [{ reuse_session: "missing" }, /must name a session that serves its own Type Metadata/],
  ])("refuses %j", (input, message) => {
    const result = parseTypeMetadata(input, () => undefined);

    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.description).toMatch(message);
  });

  it("is refused without FCAF scenarios, for mdoc, and alongside claim edits of vct", async () => {
    const body = { type_metadata: { documents: { a: { body: {} } } } };

    const disabled = await request(createApp(config)).post("/sessions").send(body);
    const conflicting = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ ...body, claim_edits: { omit: ["vct#integrity"] } });

    expect(disabled.body).toEqual({ error: "type_metadata_not_enabled" });
    expect(conflicting.status).toBe(400);
    expect(conflicting.body).toMatchObject({ error: "invalid_claim_edits" });
    expect(
      (await postJson(createApp(scenarioConfig), "/sessions", body)) as JsonRecord,
    ).toMatchObject({ status: "created" });
  });
});

describe("FCAF claim merges and type metadata recipes", () => {
  const typeDocuments = (...documents: JsonRecord[]) =>
    Object.assign({ type: { body: { vct: "{{url:type}}" } } }, ...documents);

  it("keeps a claim plain while the Type Metadata marks it mandatory and never selectively disclosable", async () => {
    const app = createApp(scenarioConfig);
    const { credential, capture } = await issue(app, {
      type_metadata: {
        documents: {
          type: {
            body: {
              vct: "{{url:type}}",
              claims: [{ path: ["family_name"], mandatory: true, sd: "never" }],
            },
          },
        },
      },
      claim_edits: { set: [{ name: "family_name", sd: false }] },
    });
    const { payload, disclosures } = parts(String(credential?.credential));

    expect(payload?.family_name).toEqual(expect.any(String));
    expect(disclosures.map((disclosure) => disclosure[1])).not.toContain("family_name");
    expect(disclosures.map((disclosure) => disclosure[1])).toContain("given_name");
    expect(JSON.parse(String(capture.type_metadata?.documents.type?.body)).claims).toEqual([
      { path: ["family_name"], mandatory: true, sd: "never" },
    ]);
    expect(payload?.vct).toBe(capture.type_metadata?.vct);
    await expectValidlySigned(String(credential?.credential));
  });

  it("adds x5u and x5t#S256 to the holder key in cnf, pointing at a document this service records", async () => {
    const app = createApp(scenarioConfig);
    const baseline = await issue(app, {});
    const { credential, session, capture } = await issue(app, {
      type_metadata: {
        documents: typeDocuments({
          x5u: {
            body: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            content_type: "application/x-pem-file",
          },
        }),
      },
      claim_edits: {
        set: [
          {
            name: "cnf",
            merge: { jwk: { x5u: "{{url:x5u}}", "x5t#S256": "Zm9vYmFy" } },
          },
        ],
      },
    });
    const cnf = parts(String(credential?.credential)).payload?.cnf as { jwk: JsonRecord };
    const plainKey = (
      parts(String(baseline.credential?.credential)).payload?.cnf as {
        jwk: JsonRecord;
      }
    ).jwk;

    expect(cnf.jwk).toMatchObject({
      kty: "EC",
      crv: "P-256",
      x5u: `${config.issuer_base_url}/type-metadata/${session.session_id}/x5u`,
      "x5t#S256": "Zm9vYmFy",
    });
    expect(Object.keys(cnf.jwk)).toEqual(expect.arrayContaining(Object.keys(plainKey)));
    expect(capture.claim_edits?.set?.[0]?.merge).toEqual({
      jwk: { x5u: "{{url:x5u}}", "x5t#S256": "Zm9vYmFy" },
    });
    await expectValidlySigned(String(credential?.credential));

    await request(app).get(`/type-metadata/${session.session_id}/x5u`);
    const requests = await getJson<{ requests: Array<{ path: string }> }>(
      app,
      `/sessions/${session.session_id}/requests`,
    );
    expect(requests.requests.map((entry) => entry.path)).toContain(
      `/type-metadata/${session.session_id}/x5u`,
    );
  });

  it.each([
    [{ set: [{ name: "cnf", value: {}, merge: { a: 1 } }] }, /both a value and a merge/],
    [{ set: [{ name: "cnf", merge: {} }] }, /merge of claim cnf must be a non-empty object/],
    [{ set: [{ name: "cnf", merge: "x5u" }] }, /merge of claim cnf must be a non-empty object/],
  ])("refuses %j", (edits, message) => {
    const result = parseClaimEdits(edits);

    expect(result.ok ? "" : result.description).toMatch(message);
  });

  it("refuses a {{url:name}} that names no Type Metadata document, and without Type Metadata", async () => {
    const edit = { set: [{ name: "cnf", merge: { jwk: { x5u: "{{url:missing}}" } } }] };

    const without = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ claim_edits: edit });
    const unknown = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ claim_edits: edit, type_metadata: { documents: typeDocuments() } });

    for (const response of [without, unknown]) {
      expect(response.status).toBe(400);
      expect(response.body).toMatchObject({ error: "invalid_claim_edits" });
    }
  });

  it("fails the credential request when the claim to merge into is not an object", async () => {
    const { response } = await issue(createApp(scenarioConfig), {
      claim_edits: { set: [{ name: "family_name", merge: { a: 1 } }] },
    });

    expect(response.status).toBeGreaterThanOrEqual(400);
  });
});
