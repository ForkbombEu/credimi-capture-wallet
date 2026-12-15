import type { IssuerConfiguration } from "../types.js";

export const euPidNoRequestEncryption: IssuerConfiguration = {
  id: "eu-pid-no-request-encryption",
  routeSlug: "eu-pid-no-request-encryption",
  compliance: "eudi-pid-device-bound",
  proofPolicy: "key-attestation-required",
  display: {
    name: "EUDI PID — no Credential Request encryption",
    description:
      "Conforming PID issuer that advertises no credential_request_encryption and no credential_response_encryption.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-no-request-encryption",
  },
  credentialRequestEncryption: "none",
};
