import { randomBytes } from "node:crypto";
import { Kms, SdJwtVcModuleConfig } from "@credo-ts/core";
import type { JsonRecord } from "../types.js";

/**
 * The part of Credo-TS's agent context that certificate creation and SD-JWT VC signing touch,
 * backed by one private JWK. It lets this service create X.509 certificates and sign without an
 * agent, which does not exist yet when `init` provisions key material.
 */
export function toPublicJwk(privateJwk: JsonRecord): JsonRecord {
  const { d: _d, ...publicJwk } = privateJwk;
  return publicJwk;
}

export function createSigningContext(privateJwk: JsonRecord, keyId: string): object {
  const publicJwk = toPublicJwk(privateJwk);
  const kms = {
    // A plain Uint8Array, as the KMS contract states, not Node's Buffer subclass: @peculiar/x509
    // strips a random serial number's leading zero bytes with slice(), which on a Buffer is a view,
    // so about one certificate in 512 kept a non-minimal DER INTEGER that Node refuses to parse.
    randomBytes: ({ length }: { length: number }) => new Uint8Array(randomBytes(length)),
    getPublicKey: async ({ keyId: requestedKeyId }: { keyId: string }) => {
      if (requestedKeyId !== keyId) throw new Error(`Unknown key id '${requestedKeyId}'`);
      return publicJwk;
    },
    sign: async ({ keyId: requestedKeyId, data }: { keyId: string; data: Uint8Array }) => {
      if (requestedKeyId !== keyId) throw new Error(`Unknown key id '${requestedKeyId}'`);
      const { createPrivateKey, sign } = await import("node:crypto");
      return {
        signature: sign("sha256", data, {
          key: createPrivateKey({ key: privateJwk as never, format: "jwk" }),
          dsaEncoding: "ieee-p1363",
        }),
      };
    },
  };
  const sdJwtVcConfig = new SdJwtVcModuleConfig();
  const resolve = (token: unknown) => {
    if (token === Kms.KeyManagementApi) return kms;
    if (token === SdJwtVcModuleConfig) return sdJwtVcConfig;
    throw new Error("Unsupported Credo dependency requested while creating issuer certificate");
  };

  return { resolve, dependencyManager: { resolve } };
}
