import type { IssuerConfiguration } from "../types.js";

export const euPidRequestEncryptionRequired: IssuerConfiguration = {
  id: "eu-pid-request-encryption-required",
  routeSlug: "eu-pid-request-encryption-required",
  compliance: "eudi-pid-device-bound",
  proofPolicy: "key-attestation-required",
  display: {
    name: "EUDI PID — Credential Request encryption required",
    description:
      "Conforming PID issuer whose metadata sets credential_request_encryption.encryption_required and which refuses an unencrypted Credential Request.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-request-encryption-required",
  },
  credentialRequestEncryption: "required",
};
