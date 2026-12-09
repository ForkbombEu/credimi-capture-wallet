import type { IssuerConfiguration } from "./types.js";

const SAFE_ROUTE_SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export function validateIssuerConfigurations(configurations: readonly IssuerConfiguration[]): void {
  if (configurations.length === 0) throw new Error("At least one issuer must be configured");

  const ids = new Set<string>();
  const slugs = new Set<string>();
  const scopes = new Set<string>();

  for (const configuration of configurations) {
    if (ids.has(configuration.id)) {
      throw new Error(`Duplicate issuer configuration id '${configuration.id}'`);
    }
    ids.add(configuration.id);

    if (!SAFE_ROUTE_SLUG.test(configuration.routeSlug)) {
      throw new Error(`Unsafe issuer route slug '${configuration.routeSlug}'`);
    }
    if (slugs.has(configuration.routeSlug)) {
      throw new Error(`Duplicate issuer route slug '${configuration.routeSlug}'`);
    }
    slugs.add(configuration.routeSlug);

    if (scopes.has(configuration.authorizationServer.externalScope)) {
      throw new Error(
        `Duplicate upstream authorization scope '${configuration.authorizationServer.externalScope}'`,
      );
    }
    scopes.add(configuration.authorizationServer.externalScope);

    if (
      configuration.compliance === "eudi-pid-device-bound" &&
      configuration.proofPolicy === "jwt-proof"
    ) {
      throw new Error(`Conforming issuer '${configuration.id}' must require key attestation`);
    }
    if (
      configuration.proofPolicy === "jwt-proof" &&
      configuration.compliance !== "deliberately-nonconforming" &&
      configuration.compliance !== "experimental"
    ) {
      throw new Error(
        `JWT-only PID issuer '${configuration.id}' must be explicitly non-conforming`,
      );
    }
    if (configuration.compliance === "experimental" && configuration.feature === undefined) {
      throw new Error(`Experimental issuer '${configuration.id}' must be behind a feature flag`);
    }
    if (configuration.importsAttestbookCredentials && configuration.feature !== "attestbook") {
      throw new Error(
        `Issuer '${configuration.id}' imports Attestbook credentials outside the Attestbook feature`,
      );
    }
    if (
      configuration.batchSize !== undefined &&
      (!Number.isInteger(configuration.batchSize) || configuration.batchSize < 2)
    ) {
      throw new Error(`Issuer '${configuration.id}' batch size must be an integer of 2 or greater`);
    }
  }
}
