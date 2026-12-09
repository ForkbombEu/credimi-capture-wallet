import type { IssuerConfiguration } from "../types.js";

export const euPidDeviceBoundBatch: IssuerConfiguration = {
  id: "eu-pid-device-bound-batch",
  routeSlug: "eu-pid-device-bound-batch",
  compliance: "eudi-pid-device-bound",
  proofPolicy: "key-attestation-required",
  display: {
    name: "EUDI PID — device-bound conforming, batch issuance",
    description:
      "PID issuer advertising JWT and attestation proofs with key attestation required, and batch issuance of up to 10 credentials.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-device-bound-batch",
  },
  batchSize: 10,
};
