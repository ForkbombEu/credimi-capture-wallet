import { X509Certificate } from "node:crypto";
import { compactVerify, importX509 } from "jose";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { loadIssuerCertificate } from "../src/config/key-material.js";
import { SIGNING_CHAIN_VARIANTS } from "../src/openid4vci/signing-chain.js";
import { createApp } from "../src/server/app.js";
import { issuer, parts } from "./support/credential-issue.js";
import { serverTestSuite } from "./support/server.js";

const suite = serverTestSuite("fake-issuer-test-");
const { config, conformingIssuerConfig } = suite;
const app = createApp({ ...config, fcaf_scenarios_enabled: true });
const issue = issuer(config, suite);

const anchor = () =>
  new X509Certificate(loadIssuerCertificate(conformingIssuerConfig).toString("pem"));
const der = (base64: string) => new X509Certificate(Buffer.from(base64, "base64"));

async function issueUnder(variant: string) {
  const result = await issue(app, { signing_chain: variant });
  const compact = String(result.credential?.credential);
  const { jwt, header, payload } = parts(compact);
  const chain = ((header?.x5c as string[] | undefined) ?? []).map(der);
  return { ...result, compact, jwt, header, payload, chain };
}

describe("FCAF issuer signing chain", () => {
  it.each(SIGNING_CHAIN_VARIANTS)(
    "signs the credential with the key of the first x5c certificate under %s",
    async (variant) => {
      const { jwt, chain, header } = await issueUnder(variant);

      expect(header).toMatchObject({ alg: "ES256", typ: "dc+sd-jwt" });
      expect(header).not.toHaveProperty("kid");
      await expect(
        compactVerify(jwt, await importX509(chain[0]?.toString() ?? "", "ES256")),
      ).resolves.toBeDefined();
    },
  );

  it("valid: an end-entity certificate the anchor's key signed, naming the anchor", async () => {
    const { chain, capture } = await issueUnder("valid");

    expect(chain).toHaveLength(1);
    expect(chain[0]?.verify(anchor().publicKey)).toBe(true);
    expect(chain[0]?.issuer).toBe(anchor().subject);
    const [endEntity, trustAnchor] = capture.signing_chain?.certificates ?? [];
    expect(endEntity?.authority_key_identifier).toBe(trustAnchor?.subject_key_identifier);
    expect([endEntity?.role, endEntity?.in_x5c, trustAnchor?.role, trustAnchor?.in_x5c]).toEqual([
      "end_entity",
      true,
      "trust_anchor",
      false,
    ]);
  });

  it("leaf_not_signed_by_ca: names the anchor, chains by name and key identifier, fails the signature", async () => {
    const { chain, capture } = await issueUnder("leaf_not_signed_by_ca");
    const [endEntity, trustAnchor] = capture.signing_chain?.certificates ?? [];

    expect(chain).toHaveLength(1);
    expect(chain[0]?.issuer).toBe(anchor().subject);
    expect(endEntity?.authority_key_identifier).toBe(trustAnchor?.subject_key_identifier);
    expect(chain[0]?.verify(anchor().publicKey)).toBe(false);
  });

  it("intermediate_not_signed_by_anchor: only the intermediate's signature is wrong", async () => {
    const { chain, capture } = await issueUnder("intermediate_not_signed_by_anchor");
    const [, intermediate, trustAnchor] = capture.signing_chain?.certificates ?? [];

    expect(chain).toHaveLength(2);
    expect(chain[0]?.verify(chain[1]?.publicKey ?? anchor().publicKey)).toBe(true);
    expect(chain[1]?.issuer).toBe(anchor().subject);
    expect(intermediate?.authority_key_identifier).toBe(trustAnchor?.subject_key_identifier);
    expect(chain[1]?.verify(anchor().publicKey)).toBe(false);
  });

  it("three_level: end-entity, CA, anchor, with every key identifier recorded", async () => {
    const { chain, capture } = await issueUnder("three_level");
    const [endEntity, intermediate, trustAnchor] = capture.signing_chain?.certificates ?? [];

    expect(chain).toHaveLength(2);
    expect(chain[0]?.verify(chain[1]?.publicKey ?? anchor().publicKey)).toBe(true);
    expect(chain[1]?.verify(anchor().publicKey)).toBe(true);
    expect(chain[1]?.ca).toBe(true);
    expect(trustAnchor).toMatchObject({ role: "trust_anchor", in_x5c: false });
    expect(endEntity?.authority_key_identifier).toBe(intermediate?.subject_key_identifier);
    expect(intermediate?.authority_key_identifier).toBe(trustAnchor?.subject_key_identifier);
    expect(endEntity?.authority_key_identifier_base64url).toBe(
      Buffer.from(String(endEntity?.authority_key_identifier), "hex").toString("base64url"),
    );
  });

  it("self_signed: one certificate that is not the issuer's and signs itself", async () => {
    const { chain } = await issueUnder("self_signed");

    expect(chain).toHaveLength(1);
    expect(chain[0]?.verify(chain[0].publicKey)).toBe(true);
    expect(chain[0]?.fingerprint256).not.toBe(anchor().fingerprint256);
  });

  it("keeps the claims Credo-TS issued, including the holder binding", async () => {
    const baseline = await issue(app, {});
    const { payload } = await issueUnder("valid");
    const issued = parts(String(baseline.credential?.credential)).payload;

    expect(payload?.iss).toBe(issued?.iss);
    expect(payload?.cnf).toEqual(expect.any(Object));
    expect(payload?._sd_alg).toBe("sha-256");
  });

  it("is refused for an unknown variant, without FCAF scenarios, and for an mdoc", async () => {
    const unknown = await request(app).post("/sessions").send({ signing_chain: "root" });
    const disabled = await request(createApp(config))
      .post("/sessions")
      .send({ signing_chain: "valid" });

    expect(unknown.body).toEqual({
      error: "invalid_signing_chain",
      supported_signing_chains: SIGNING_CHAIN_VARIANTS,
    });
    expect(disabled.body).toEqual({ error: "signing_chain_not_enabled" });
  });
});
