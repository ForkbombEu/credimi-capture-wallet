import type { IssuerConfiguration } from "../types.js";

export const euPidAttestationOnly: IssuerConfiguration = {
  id: "eu-pid-attestation-only",
  routeSlug: "eu-pid-attestation-only",
  compliance: "eudi-pid-device-bound",
  proofPolicy: "attestation-only",
  display: {
    name: "EUDI PID — attestation proof only",
    description:
      "PID issuer advertising only the attestation proof type, with key attestation required.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-attestation-only",
  },
};
