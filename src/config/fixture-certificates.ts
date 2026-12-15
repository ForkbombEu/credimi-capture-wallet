import { CredoWebCrypto, Kms, X509Certificate, X509KeyUsage } from "@credo-ts/core";
import { exportJWK, generateKeyPair } from "jose";
import type { JsonRecord } from "../types.js";
import { createJwkSigningContext } from "./key-material.js";

const FIXTURE_VALIDITY = {
  notBefore: new Date("2024-01-01T00:00:00Z"),
  notAfter: new Date("2034-01-01T00:00:00Z"),
};

export interface SigningKey {
  keyId: string;
  privateJwk: JsonRecord;
  publicJwk: Kms.PublicJwk;
}

export async function generateSigningKey(): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const privateJwk = (await exportJWK(privateKey)) as unknown as JsonRecord;
  const keyId = `fcaf-fixture-${Buffer.from(crypto.getRandomValues(new Uint8Array(8))).toString("hex")}`;
  privateJwk.alg = "ES256";
  privateJwk.use = "sig";
  privateJwk.kid = keyId;
  const publicJwk = Kms.PublicJwk.fromUnknown(
    (await exportJWK(publicKey)) as unknown as JsonRecord,
  );
  publicJwk.keyId = keyId;
  return { keyId, privateJwk, publicJwk };
}

/**
 * An X.509 certificate through Credo-TS. `authority` is the key named as issuer (its identifier
 * becomes the Authority Key Identifier); `signer` is the key that actually signs, which differs
 * only to make a signature that does not verify against the named issuer.
 */
export async function createCertificate(options: {
  subject: SigningKey;
  authority: SigningKey;
  signer?: SigningKey;
  commonName: string;
  ca: boolean;
  /** The issuer's distinguished name, to chain by name to a certificate this service did not create. */
  issuerName?: string;
  issuerCommonName?: string;
}): Promise<X509Certificate> {
  const selfSigned = options.subject.keyId === options.authority.keyId;
  const name = (commonName: string) => ({
    countryName: "IT",
    commonName,
    organizationalUnit: "FCAF",
  });
  return X509Certificate.create(
    {
      authorityKey: options.authority.publicJwk,
      ...(selfSigned
        ? {}
        : { subjectPublicKey: options.subject.publicJwk, subject: name(options.commonName) }),
      issuer: options.issuerName ?? name(options.issuerCommonName ?? options.commonName),
      validity: FIXTURE_VALIDITY,
      extensions: {
        subjectKeyIdentifier: { include: true },
        authorityKeyIdentifier: { include: true },
        keyUsage: {
          usages: options.ca ? [X509KeyUsage.KeyCertSign] : [X509KeyUsage.DigitalSignature],
        },
        basicConstraints: { ca: options.ca },
      },
    },
    new CredoWebCrypto(
      // Credo-TS signs with the authority's key identifier, which this context answers with the
      // signer's private key.
      createJwkSigningContext(
        (options.signer ?? options.authority).privateJwk,
        options.authority.keyId,
      ) as never,
    ),
  );
}

export function encodeDer(certificate: X509Certificate): string {
  return Buffer.from(certificate.rawCertificate).toString("base64");
}
