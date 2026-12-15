import type { IssuerConfiguration } from "../types.js";

export const euPidDiVpOnly: IssuerConfiguration = {
  id: "eu-pid-di-vp-only",
  routeSlug: "eu-pid-di-vp-only",
  compliance: "deliberately-nonconforming",
  proofPolicy: "di-vp-only",
  display: {
    name: "EUDI PID — di_vp proof only",
    description:
      "PID issuer advertising only the di_vp proof type, which a Wallet cannot use for a JWK-bound PID.",
    warning:
      "Deliberately non-conforming for a device-bound EUDI PID; a conforming wallet must abort issuance.",
  },
  authorizationServer: {
    externalScope: "credimi.capture.eu-pid-di-vp-only",
  },
};
