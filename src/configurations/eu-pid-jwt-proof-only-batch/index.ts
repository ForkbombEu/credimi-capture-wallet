import type { IssuerConfiguration } from "../types.js";

export const euPidJwtProofOnlyBatch: IssuerConfiguration = {
  id: "eu-pid-jwt-proof-only-batch",
  routeSlug: "eu-pid-jwt-proof-only-batch",
  compliance: "deliberately-nonconforming",
  proofPolicy: "jwt-proof",
  display: {
    name: "EUDI PID — JWT proof only, batch issuance",
    description:
      "PID interoperability test issuer advertising JWT proof without key attestation, and batch issuance of up to 10 credentials.",
    warning:
      "Deliberately non-conforming for a device-bound EUDI PID; a conforming wallet may reject issuance.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-jwt-proof-only-batch",
  },
  batchSize: 10,
};
