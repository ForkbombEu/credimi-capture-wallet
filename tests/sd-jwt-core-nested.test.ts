import { createHash, randomBytes } from "node:crypto";
import { SDJwtInstance, unpack } from "@sd-jwt/core";
import { describe, expect, it } from "vitest";
import { resignSdJwtVc } from "../src/credentials/sd-jwt-core.js";

const hasher = (data: string | ArrayBuffer, alg: string) =>
  createHash(alg.replace("-", ""))
    .update(typeof data === "string" ? data : Buffer.from(data))
    .digest();
const signer = async (input: string) => createHash("sha256").update(input).digest("base64url");
const instance = new SDJwtInstance({
  hasher,
  signer,
  signAlg: "ES256",
  hashAlg: "sha-256",
  saltGenerator: (length) => randomBytes(length).toString("base64url"),
});

describe("SD-JWT re-signing", () => {
  it.each(["sha-384", "sha-512"] as const)(
    "retains the original %s disclosure digest",
    async (hashAlg) => {
      const source = new SDJwtInstance({
        hasher,
        signer,
        signAlg: "ES256",
        hashAlg,
        saltGenerator: (length) => randomBytes(length).toString("base64url"),
      });
      const original = await source.issue(
        { vct: "old", person: { name: "A" } },
        {
          person: { _sd: ["name"] },
        },
      );
      const result = await resignSdJwtVc({
        compact: original,
        edits: { set: [{ name: "vct", value: "new" }] },
        sign: signer,
      });
      const decoded = await instance.decode(result);
      expect(decoded.jwt?.payload?._sd_alg).toBe(hashAlg);
      if (!decoded.jwt?.payload) throw new Error("Missing issuer payload");
      const unpacked = await unpack(decoded.jwt.payload, decoded.disclosures ?? [], hasher);
      expect(unpacked.unpackedObj).toMatchObject({ vct: "new", person: { name: "A" } });
      expect(unpacked.disclosureKeymap).toHaveProperty("person.name");
    },
  );

  it("preserves nested object and array disclosures without confusing repeated names", async () => {
    const original = await instance.issue(
      { vct: "original", person: { name: "A", nested: { name: "B" } }, tags: ["x", "y"] },
      { person: { _sd: ["name"], nested: { _sd: ["name"] } }, tags: { _sd: [0, 1] } },
    );
    const result = await resignSdJwtVc({
      compact: original,
      edits: { set: [{ name: "vct", value: "new" }] },
      sign: signer,
    });
    const before = await instance.decode(original);
    const after = await instance.decode(result);
    if (!before.jwt?.payload || !after.jwt?.payload) throw new Error("Missing issuer payload");
    const first = await unpack(before.jwt.payload, before.disclosures ?? [], hasher);
    const second = await unpack(after.jwt.payload, after.disclosures ?? [], hasher);
    expect(Object.keys(second.disclosureKeymap).sort()).toEqual(
      Object.keys(first.disclosureKeymap).sort(),
    );
    expect(second.unpackedObj).toMatchObject({
      vct: "new",
      person: { name: "A", nested: { name: "B" } },
      tags: ["x", "y"],
    });
  });

  it("drops nested frames when their containing claim is replaced", async () => {
    const original = await instance.issue(
      { vct: "original", person: { name: "A" } },
      { person: { _sd: ["name"] } },
    );
    const result = await resignSdJwtVc({
      compact: original,
      edits: { set: [{ name: "person", value: { name: "B" } }] },
      sign: signer,
    });
    const decoded = await instance.decode(result);
    if (!decoded.jwt?.payload) throw new Error("Missing issuer payload");
    const unpacked = await unpack(decoded.jwt.payload, decoded.disclosures ?? [], hasher);
    expect(unpacked.disclosureKeymap).not.toHaveProperty("person.name");
    expect(unpacked.unpackedObj).toMatchObject({ person: { name: "B" } });
  });
});
