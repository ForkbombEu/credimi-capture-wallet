import type { Express } from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import {
  mdocCredentialConfigurationId,
  sdJwtCredentialConfigurationId,
} from "../src/credentials/catalogue.js";
import { needsSdJwtCore, parseClaimEdits } from "../src/fcaf/claim-edits.js";
import {
  CREDENTIAL_DEFECTS,
  credentialMutationOrNull,
  mutateSdJwtCompact,
} from "../src/fcaf/credential-mutation.js";
import { createApp } from "../src/server/app.js";
import type { CredentialDefect, SessionCapture } from "../src/types.js";
import { b64, issuer, parts } from "./support/credential-issue.js";
import { serverTestSuite } from "./support/server.js";

const { config, conformingProofJwt, postDpopProof } = serverTestSuite("fake-issuer-test-");
const scenarioConfig = { ...config, fcaf_scenarios_enabled: true };

const issue = issuer(config, { conformingProofJwt, postDpopProof });

describe("FCAF credential mutation", () => {
  const compact = `${b64({ alg: "ES256", typ: "dc+sd-jwt", x5c: ["cert"] })}.${b64({ vct: "v", _sd: ["d1", "d2"] })}.${"A".repeat(86)}~${b64(["s1", "a", 1])}~${b64(["s2", "b", 2])}~`;

  it("cuts exactly the component the defect names", () => {
    const base = parts(compact);

    expect(mutateSdJwtCompact(compact, "omit_trailing_tilde")).toBe(compact.slice(0, -1));
    expect(parts(mutateSdJwtCompact(compact, "drop_signature") ?? "").segments).toHaveLength(2);
    expect(parts(mutateSdJwtCompact(compact, "drop_header") ?? "").segments).toEqual([
      compact.split(".")[1],
      "A".repeat(86),
    ]);
    const noAlg = parts(mutateSdJwtCompact(compact, "alg_none") ?? "");
    expect(noAlg.header).toEqual({ ...base.header, alg: "none" });
    expect(noAlg.signature).toBe("");
    expect(noAlg.payload).toEqual(base.payload);
    const corrupted = parts(mutateSdJwtCompact(compact, "corrupt_signature") ?? "");
    expect(corrupted.signature).toHaveLength(86);
    expect(corrupted.signature).not.toBe(base.signature);
    expect(corrupted.payload).toEqual(base.payload);
  });

  it("adds or removes a Disclosure without touching the signed JWT", () => {
    const orphan = parts(mutateSdJwtCompact(compact, "orphan_disclosure") ?? "");
    const dropped = parts(mutateSdJwtCompact(compact, "drop_disclosure") ?? "");

    expect(orphan.disclosures).toHaveLength(3);
    expect(orphan.tail).toBe("");
    expect(dropped.disclosures).toEqual([["s2", "b", 2]]);
    expect(dropped.tail).toBe("");
    expect(dropped.payload).toEqual({ vct: "v", _sd: ["d1", "d2"] });
  });

  it("reports a defect with nothing to act on instead of delivering the credential unchanged", () => {
    const withoutDisclosures = `${compact.split("~")[0]}~`;

    expect(mutateSdJwtCompact(withoutDisclosures, "drop_disclosure")).toBeNull();
    expect(mutateSdJwtCompact(withoutDisclosures.slice(0, -1), "omit_trailing_tilde")).toBeNull();
  });

  it("refuses an unknown defect or member", () => {
    expect(credentialMutationOrNull({ defect: "wrong_colour" })).toBeNull();
    expect(credentialMutationOrNull({ defect: "alg_none", extra: true })).toBeNull();
    expect(credentialMutationOrNull("alg_none")).toBeNull();
    expect(credentialMutationOrNull(undefined)).toBeUndefined();
  });

  it("is refused without FCAF scenarios, for an unknown defect and for an mdoc", async () => {
    const mdocId = mdocCredentialConfigurationId(config, "key-attestation-required");
    const sdJwtId = sdJwtCredentialConfigurationId(config, "key-attestation-required");

    const disabled = await request(createApp(config))
      .post("/sessions")
      .send({ credential_mutation: { defect: "alg_none" } });
    const unknown = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ credential_mutation: { defect: "wrong_colour" } });
    const mdoc = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ credential_configuration_id: mdocId, credential_mutation: { defect: "alg_none" } });
    const sdJwt = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ credential_configuration_id: sdJwtId, credential_mutation: { defect: "alg_none" } });

    expect(disabled.status).toBe(400);
    expect(disabled.body).toEqual({ error: "credential_mutation_not_enabled" });
    expect(unknown.status).toBe(400);
    expect(unknown.body).toEqual({
      error: "invalid_credential_mutation",
      supported_defects: CREDENTIAL_DEFECTS,
    });
    expect(mdoc.status).toBe(400);
    expect(mdoc.body).toMatchObject({ error: "credential_edit_unsupported_for_credential" });
    expect(sdJwt.status).toBe(201);
  });

  it.each<[CredentialDefect, (compact: string) => void]>([
    ["omit_trailing_tilde", (c) => expect(c.endsWith("~")).toBe(false)],
    ["drop_signature", (c) => expect(parts(c).segments).toHaveLength(2)],
    ["drop_header", (c) => expect(parts(c).segments).toHaveLength(2)],
    [
      "alg_none",
      (c) => {
        expect(parts(c).header).toMatchObject({ alg: "none" });
        expect(parts(c).signature).toBe("");
      },
    ],
    ["corrupt_signature", (c) => expect(parts(c).header).toMatchObject({ alg: "ES256" })],
    [
      "orphan_disclosure",
      (c) => expect(parts(c).disclosures.at(-1)?.[1]).toBe("credimi_orphan_claim"),
    ],
    [
      "drop_disclosure",
      (c) => {
        const { payload, disclosures } = parts(c);
        expect((payload?._sd as string[]).length).toBeGreaterThan(disclosures.length);
      },
    ],
  ])("delivers a Credential Response broken by %s and records it", async (defect, assertBroken) => {
    const app = createApp(scenarioConfig);
    const baseline = await issue(app, {});
    const broken = await issue(app, { credential_mutation: { defect } });

    expect(broken.response.status).toBe(200);
    expect(broken.credential?.credential).not.toBe(baseline.credential?.credential);
    assertBroken(String(broken.credential?.credential));
    expect(broken.capture.credential_mutation).toEqual({ defect });
    expect(
      broken.capture.events.find((event) => event.type === "credential_mutation_applied"),
    ).toMatchObject({
      detail: { endpoint: "credential", defect, credentials_mutated: 1 },
    });
    // The signature fixture is valid: only the defect differs from the baseline issuer output.
    expect(parts(String(baseline.credential?.credential)).header).toMatchObject({ alg: "ES256" });
  });
});

describe("FCAF claim edits", () => {
  it.each([
    [{ set: [{ name: "_sd_alg", value: "sha-256" }] }, /written by the SD-JWT library/],
    [{ omit: ["_sd"] }, /written by the SD-JWT library/],
    [{ set: [{ name: "a", value: 1 }], omit: ["a"] }, /once/],
    [
      { set: [{ name: "a", value: 1, sd: true }], selective_disclosure: false },
      /cannot be combined/,
    ],
    [{ set: [{ name: "a" }] }, /needs a value, a merge or sd/],
    [{ selective_disclosure: true }, /may only be false/],
    [{ unknown: 1 }, /unknown claim_edits member/],
    [{}, /must change something/],
  ])("refuses %j", (edits, message) => {
    const result = parseClaimEdits(edits);

    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.description).toMatch(message);
  });

  it.each([
    [{ set: [{ name: "email", value: "x@example.test" }] }, false],
    [{ set: [{ name: "family_name", sd: false }] }, false],
    [{ set: [{ name: "sub", value: "s", sd: true }] }, false],
    [{ omit: ["email"] }, false],
    [{ omit: ["vct"] }, true],
    [{ omit: ["cnf"] }, true],
    [{ set: [{ name: "vct", value: 7 }] }, true],
    [{ set: [{ name: "iss", sd: true }] }, true],
    [{ set: [{ name: "exp", sd: true }] }, true],
    [{ set: [{ name: "nbf", value: 1, sd: true }] }, true],
  ])("routes %j to @sd-jwt/core only when Credo-TS cannot sign it", (edits, core) => {
    const parsed = parseClaimEdits(edits);

    expect(parsed.ok && needsSdJwtCore(parsed.value)).toBe(core);
  });

  it("is refused without FCAF scenarios and for an mdoc", async () => {
    const mdocId = mdocCredentialConfigurationId(config, "key-attestation-required");

    const disabled = await request(createApp(config))
      .post("/sessions")
      .send({ claim_edits: { omit: ["email"] } });
    const mdoc = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ credential_configuration_id: mdocId, claim_edits: { omit: ["email"] } });
    const invalid = await request(createApp(scenarioConfig))
      .post("/sessions")
      .send({ claim_edits: { omit: ["_sd"] } });

    expect(disabled.body).toEqual({ error: "claim_edits_not_enabled" });
    expect(mdoc.body).toMatchObject({ error: "credential_edit_unsupported_for_credential" });
    expect(invalid.body).toMatchObject({ error: "invalid_claim_edits" });
  });

  it("adds claims in clear and selectively disclosable, moves sub and iat into Disclosures", async () => {
    const dataUri = "data:application/octet-stream;base64,AAECAw==";
    const { credential, capture } = await issue(createApp(scenarioConfig), {
      claim_edits: {
        set: [
          { name: "https://example.test/claim", value: "public", sd: true },
          { name: "credimi_digest", value: "q1w2e3==" },
          { name: "binary", value: dataUri },
          { name: "sub", value: "subject-1", sd: true },
          { name: "iat", value: 1700000000, sd: true },
          { name: "vct#integrity", value: "sha256-AAAA" },
        ],
        omit: ["email"],
      },
    });
    const { payload, disclosures } = parts(String(credential?.credential));
    const disclosed = disclosures.map((disclosure) => disclosure[1]);

    expect(payload).toMatchObject({
      credimi_digest: "q1w2e3==",
      binary: dataUri,
      "vct#integrity": "sha256-AAAA",
    });
    expect(payload).not.toHaveProperty("sub");
    expect(payload).not.toHaveProperty("iat");
    expect(disclosed).toEqual(
      expect.arrayContaining(["https://example.test/claim", "sub", "iat", "family_name"]),
    );
    expect(disclosed).not.toContain("email");
    expect(capture.claim_edits?.omit).toEqual(["email"]);
  });

  it("issues no _sd and no Disclosures when selective disclosure is switched off", async () => {
    const { credential } = await issue(createApp(scenarioConfig), {
      claim_edits: { selective_disclosure: false },
    });
    const { payload, disclosures, tail } = parts(String(credential?.credential));

    expect(payload).toMatchObject({ family_name: expect.any(String), vct: "urn:eudi:pid:1" });
    expect(payload).not.toHaveProperty("_sd");
    expect(payload).not.toHaveProperty("_sd_alg");
    expect(disclosures).toEqual([]);
    expect(tail).toBe("");
  });

  it("can make a normally disclosable claim plain without disturbing the rest", async () => {
    const { credential } = await issue(createApp(scenarioConfig), {
      claim_edits: { set: [{ name: "family_name", value: "Rossi", sd: false }] },
    });
    const { payload, disclosures } = parts(String(credential?.credential));

    expect(payload).toMatchObject({ family_name: "Rossi" });
    expect(disclosures.map((disclosure) => disclosure[1])).not.toContain("family_name");
    expect(disclosures.map((disclosure) => disclosure[1])).toContain("given_name");
  });

  describe("oversized claim values", () => {
    const oversized = `data:image/jpeg;base64,${"A".repeat(1_500_000)}`;

    it("issues a claim of megabytes through session creation", async () => {
      const { credential, capture } = await issue(createApp(scenarioConfig), {
        claim_edits: { set: [{ name: "oversized_picture", value: oversized, sd: true }] },
      });
      const disclosed = parts(String(credential?.credential)).disclosures.find(
        (disclosure) => disclosure[1] === "oversized_picture",
      );

      expect(disclosed?.[2]).toBe(oversized);
      expect(capture.claim_edits?.set?.[0]?.value).toBe(oversized);
    });

    it("keeps the default body limit on every other endpoint, and a ceiling on session creation", async () => {
      const app = createApp(scenarioConfig);

      const other = await request(app)
        .post("/openid4vp/sessions")
        .send({ padding: "A".repeat(200_000) });
      const tooLarge = await request(app)
        .post("/sessions")
        .send({ padding: "A".repeat(11 * 1024 * 1024) });

      expect(other.status).toBeGreaterThanOrEqual(400);
      expect(tooLarge.status).toBeGreaterThanOrEqual(400);
    });
  });
});

describe("explicit _sd_alg", () => {
  it.each([
    ["by default", {}],
    ["when digest_algorithm names sha-256", { digest_algorithm: "sha-256" }],
  ])("declares sha-256 in a credential Credo-TS signed, %s", async (_label, body) => {
    const { credential, capture } = await issue(createApp(config), body);
    const { payload, header, digests } = parts(String(credential?.credential));

    expect(payload?._sd_alg).toBe("sha-256");
    for (const digest of digests) expect(payload?._sd).toContain(digest);
    // Still the credential Credo-TS signed: the issuer certificate, and no re-issue.
    expect(header?.x5c).toEqual(expect.any(Array));
    expect(capture.events.some((event) => event.type === "credential_resigned")).toBe(false);
  });
});
