import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { X509Certificate } from "@credo-ts/core";
import { Kms } from "@credo-ts/core";
import {
  type SigningKey,
  createCertificate,
  encodeDer,
  generateSigningKey,
} from "../config/fixture-certificates.js";
import { issuerSigningKeyId, loadIssuerCertificate } from "../config/key-material.js";
import { privateJwkPath } from "../config/paths.js";
import type {
  AppConfig,
  JsonRecord,
  SigningChainCertificate,
  SigningChainVariant,
} from "../types.js";

export const SIGNING_CHAIN_VARIANTS: readonly SigningChainVariant[] = [
  "valid",
  "three_level",
  "leaf_not_signed_by_ca",
  "intermediate_not_signed_by_anchor",
  "self_signed",
];

export interface SigningChainMaterial {
  /** The private key of the end-entity certificate, which signs the credential. */
  privateJwk: JsonRecord;
  /** Base64 DER certificates for the `x5c` header, end-entity first. */
  x5c: string[];
  certificates: SigningChainCertificate[];
}

/**
 * Builds an issuer chain for one credential. The trust anchor is the issuer's own certificate,
 * which a Wallet is configured to trust; every variant but `self_signed` names it as issuer, with
 * its distinguished name and key identifier, so the one defect is the one the variant says.
 *
 * - `valid`: end-entity signed by the anchor key (the control: a Wallet that rejects this rejects
 *   every variant for a reason unrelated to the defect).
 * - `three_level`: end-entity, a CA signed by the anchor key, then the anchor; `x5c` holds the first two.
 * - `leaf_not_signed_by_ca`: end-entity naming the anchor, signed by another key.
 * - `intermediate_not_signed_by_anchor`: end-entity validly signed by a CA that names the anchor
 *   but is signed by another key.
 * - `self_signed`: one self-signed certificate that no Wallet trusts, and a matching signature.
 */
export async function generateSigningChain(
  config: AppConfig,
  variant: SigningChainVariant,
): Promise<SigningChainMaterial> {
  const anchorCertificate = loadIssuerCertificate(config);
  const anchor: SigningKey = {
    keyId: issuerSigningKeyId(config),
    privateJwk: JSON.parse(readFileSync(privateJwkPath(config.data_dir), "utf8")) as JsonRecord,
    publicJwk: anchorCertificate.publicJwk,
  };
  anchor.publicJwk.keyId = anchor.keyId;
  const endEntity = await generateSigningKey();
  const chain = (leaf: X509Certificate, ...intermediates: X509Certificate[]) => ({
    privateJwk: endEntity.privateJwk,
    x5c: [leaf, ...intermediates].map(encodeDer),
    certificates: [
      describe("end_entity", leaf, true),
      ...intermediates.map((certificate) => describe("intermediate", certificate, true)),
      describe("trust_anchor", anchorCertificate, false),
    ],
  });
  const issuerName = anchorCertificate.subject;

  if (variant === "self_signed") {
    const certificate = await createCertificate({
      subject: endEntity,
      authority: endEntity,
      commonName: "unrelated-issuer.invalid",
      ca: false,
    });
    return {
      privateJwk: endEntity.privateJwk,
      x5c: [encodeDer(certificate)],
      certificates: [describe("end_entity", certificate, true)],
    };
  }
  if (variant === "valid" || variant === "leaf_not_signed_by_ca") {
    const leaf = await createCertificate({
      subject: endEntity,
      authority: anchor,
      ...(variant === "leaf_not_signed_by_ca" ? { signer: await generateSigningKey() } : {}),
      commonName: "fcaf-issuer-end-entity",
      ca: false,
      issuerName,
    });
    return chain(leaf);
  }
  const intermediate = await generateSigningKey();
  const intermediateCertificate = await createCertificate({
    subject: intermediate,
    authority: anchor,
    ...(variant === "intermediate_not_signed_by_anchor"
      ? { signer: await generateSigningKey() }
      : {}),
    commonName: "fcaf-issuer-intermediate-ca",
    ca: true,
    issuerName,
  });
  const leaf = await createCertificate({
    subject: endEntity,
    authority: intermediate,
    commonName: "fcaf-issuer-end-entity",
    ca: false,
    issuerName: intermediateCertificate.subject,
  });
  return chain(leaf, intermediateCertificate);
}

function describe(
  role: SigningChainCertificate["role"],
  certificate: X509Certificate,
  inX5c: boolean,
): SigningChainCertificate {
  const base64url = (hex: string | undefined) =>
    hex === undefined ? undefined : Buffer.from(hex, "hex").toString("base64url");
  const subjectKeyIdentifier = certificate.subjectKeyIdentifier;
  const authorityKeyIdentifier = certificate.authorityKeyIdentifier;
  return {
    role,
    in_x5c: inX5c,
    subject: certificate.subject,
    issuer: certificate.issuer,
    sha256_fingerprint: createHash("sha256").update(certificate.rawCertificate).digest("base64url"),
    ...(subjectKeyIdentifier === undefined
      ? {}
      : {
          subject_key_identifier: subjectKeyIdentifier,
          subject_key_identifier_base64url: base64url(subjectKeyIdentifier),
        }),
    ...(authorityKeyIdentifier === undefined
      ? {}
      : {
          authority_key_identifier: authorityKeyIdentifier,
          authority_key_identifier_base64url: base64url(authorityKeyIdentifier),
        }),
  };
}
