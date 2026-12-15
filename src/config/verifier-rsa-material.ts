import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createCertificate, generateSigningKey } from "./fixture-certificates.js";
import { verifierRsaCertificatePath, verifierRsaPrivateJwkPath } from "./paths.js";

/**
 * Provisions the RSA verifier key and its self-signed certificate that `signing_algorithm: PS384`
 * signs Request Objects with. Both persist, like the ES256 verifier material, because a Wallet has
 * to be configured to trust the certificate once. Only a deployment that serves FCAF scenarios
 * needs them, and RSA key generation is slow, so `init` creates them only then.
 */
export async function ensureVerifierRsaMaterial(dataDir: string, force: boolean): Promise<void> {
  const keyPath = verifierRsaPrivateJwkPath(dataDir);
  const certificatePath = verifierRsaCertificatePath(dataDir);
  if (!force && existsSync(keyPath) && existsSync(certificatePath)) return;
  const key = await generateSigningKey("PS384");
  const certificate = await createCertificate({
    subject: key,
    authority: key,
    commonName: "Credimi Fake Verifier (RSA)",
    ca: false,
  });
  mkdirSync(dirname(keyPath), { recursive: true });
  writeFileSync(keyPath, `${JSON.stringify(key.privateJwk, null, 2)}\n`, { mode: 0o600 });
  writeFileSync(certificatePath, certificate.toString("pem"), { mode: 0o600 });
}
