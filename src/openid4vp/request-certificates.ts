import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { X509Certificate } from "@credo-ts/core";
import {
  createCertificate,
  encodeDer,
  generateSigningKey,
} from "../config/fixture-certificates.js";
import {
  verifierCaCertificatePath,
  verifierCertificatePath,
  verifierPrivateJwkPath,
  verifierRsaCertificatePath,
  verifierRsaPrivateJwkPath,
} from "../config/paths.js";
import type {
  AppConfig,
  JsonRecord,
  RequestCertificateFixture,
  RequestSigningMaterial,
} from "../types.js";

/**
 * Builds the signing key and `x5c` chain for a request-integrity scenario.
 *
 * Every fixture keeps the request itself validly signed by the key of the leaf certificate it
 * presents, so the only defect is the one the test is about: an unrelated self-signed certificate,
 * a chain whose root is unknown, or a chain missing its issuer. The certificates are generated
 * through Credo's X.509 module with the same options the service uses for its own material, so no
 * separate certificate implementation exists for tests.
 */
export async function generateRequestCertificateMaterial(
  fixture: Exclude<RequestCertificateFixture, "with_trust_anchor">,
): Promise<RequestSigningMaterial> {
  const leaf = await generateSigningKey();
  if (fixture === "unrelated_self_signed") {
    const certificate = await createCertificate({
      subject: leaf,
      authority: leaf,
      commonName: "unrelated-verifier.invalid",
      ca: false,
    });
    return { privateJwk: leaf.privateJwk, x5c: [encodeDer(certificate)] };
  }

  const authority = await generateSigningKey();
  const authorityCertificate = await createCertificate({
    subject: authority,
    authority,
    commonName: "untrusted-test-root.invalid",
    ca: true,
  });
  const leafCertificate = await createCertificate({
    subject: leaf,
    authority,
    commonName: "unrelated-verifier.invalid",
    issuerCommonName: "untrusted-test-root.invalid",
    ca: false,
  });
  return {
    privateJwk: leaf.privateJwk,
    x5c:
      fixture === "untrusted_root"
        ? [encodeDer(leafCertificate), encodeDer(authorityCertificate)]
        : [encodeDer(leafCertificate)],
  };
}

/** Signs with a key that is not the one bound to the advertised client identifier. */
export async function generateUnrelatedSigningKey(): Promise<RequestSigningMaterial> {
  const { privateJwk } = await generateSigningKey();
  return { privateJwk };
}

/**
 * The deployed verifier chain completed with the operator-configured CA certificate, which a
 * Wallet may hold as its trust anchor; a Wallet must not accept the anchor inside `x5c`. The leaf
 * and the signing key are the normal ones, so the `x509_hash` Client Identifier is unchanged and
 * the anchor's presence is the only defect, provided the CA issued the leaf, which the session
 * route validates with Credo before using this. Both certificates are parsed through Credo.
 */
export function verifierChainWithTrustAnchor(config: AppConfig): RequestSigningMaterial {
  const leaf = X509Certificate.fromEncodedCertificate(
    readFileSync(verifierCertificatePath(config.data_dir), "utf8"),
  );
  const trustAnchor = X509Certificate.fromEncodedCertificate(
    readFileSync(verifierCaCertificatePath(config.data_dir), "utf8"),
  );
  return {
    privateJwk: JSON.parse(
      readFileSync(verifierPrivateJwkPath(config.data_dir), "utf8"),
    ) as JsonRecord,
    x5c: [encodeDer(leaf), encodeDer(trustAnchor)],
  };
}

/**
 * The persistent RSA verifier key and certificate, signing under PS384. A Wallet trusts the
 * certificate the same way it trusts the ES256 verifier certificate.
 */
export function verifierRsaSigningMaterial(config: AppConfig): RequestSigningMaterial {
  return {
    privateJwk: JSON.parse(
      readFileSync(verifierRsaPrivateJwkPath(config.data_dir), "utf8"),
    ) as JsonRecord,
    x5c: [
      encodeDer(
        X509Certificate.fromEncodedCertificate(
          readFileSync(verifierRsaCertificatePath(config.data_dir), "utf8"),
        ),
      ),
    ],
    alg: "PS384",
  };
}

/** The `x509_hash` Client Identifier for a leaf certificate, per OpenID4VP Section 5.9.3. */
export function x509HashClientId(leafDerBase64: string): string {
  const hash = createHash("sha256")
    .update(Buffer.from(leafDerBase64, "base64"))
    .digest("base64url");
  return `x509_hash:${hash}`;
}
