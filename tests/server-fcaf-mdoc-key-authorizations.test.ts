import { Mdoc } from "@credo-ts/core";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { sdJwtCredentialConfigurationId } from "../src/credentials/catalogue.js";
import { parseKeyAuthorizations } from "../src/fcaf/key-authorizations.js";
import { createApp } from "../src/server/app.js";
import type { SessionCapture } from "../src/types.js";
import { issueMdocCredential } from "./support/mdoc.js";
import { serverTestSuite } from "./support/server.js";

const { config } = serverTestSuite("fake-issuer-test-");
const app = createApp({ ...config, fcaf_scenarios_enabled: true });

/** The key authorizations in the Mobile Security Object of an issued mdoc, or undefined. */
function keyAuthorizationsOf(credential: string) {
  const { deviceKeyInfo } =
    Mdoc.fromBase64Url(credential).issuerSigned.issuerAuth.mobileSecurityObject;
  const authorizations = deviceKeyInfo.keyAuthorizations;
  return authorizations
    ? {
        namespaces: authorizations.namespaces,
        dataElements: authorizations.dataElements
          ? Object.fromEntries(authorizations.dataElements)
          : undefined,
      }
    : undefined;
}

describe("FCAF mdoc key authorizations", () => {
  it("authorizes nothing by default, as the issuer always has", async () => {
    const { credential } = await issueMdocCredential(app, config);

    expect(keyAuthorizationsOf(credential)).toBeUndefined();
  });

  it.each([
    [
      "whole namespaces",
      { namespaces: ["eu.europa.ec.eudi.pid.1"] },
      { namespaces: ["eu.europa.ec.eudi.pid.1"], dataElements: undefined },
    ],
    [
      "individual data elements",
      { data_elements: { "eu.europa.ec.eudi.pid.1": ["family_name", "given_name"] } },
      {
        namespaces: undefined,
        dataElements: { "eu.europa.ec.eudi.pid.1": ["family_name", "given_name"] },
      },
    ],
    [
      "an explicit empty list, which authorizes nothing",
      { namespaces: [], data_elements: {} },
      { namespaces: [], dataElements: {} },
    ],
  ])("writes %s into the Mobile Security Object", async (_label, input, expected) => {
    const { credential } = await issueMdocCredential(app, config, {
      mdoc_key_authorizations: input,
    });

    expect(keyAuthorizationsOf(credential)).toEqual(expected);
  });

  it("records what it authorized in the session", async () => {
    const authorizations = { data_elements: { "eu.europa.ec.eudi.pid.1": ["family_name"] } };
    const response = await request(app).post("/sessions").send({
      credential_configuration_id: "urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required",
      mdoc_key_authorizations: authorizations,
    });
    const capture = (await request(app).get(`/sessions/${response.body.session_id}`))
      .body as SessionCapture;

    expect(response.status).toBe(201);
    expect(capture.mdoc_key_authorizations).toEqual(authorizations);
  });

  it.each([
    [{}, /needs namespaces or data_elements/],
    [{ namespaces: "pid" }, /namespaces must be an array/],
    [{ namespaces: [""] }, /namespaces must be an array/],
    [{ data_elements: { ns: "family_name" } }, /data_elements must map/],
    [{ data_elements: [] }, /data_elements must map/],
    [{ dataElements: {} }, /unknown mdoc_key_authorizations member/],
    ["all", /must be an object/],
  ])("refuses %j", (input, message) => {
    const result = parseKeyAuthorizations(input);

    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.description).toMatch(message);
  });

  it("is refused without FCAF scenarios and for an SD-JWT VC", async () => {
    const mdoc = "urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required";
    const authorizations = { namespaces: [] };

    const disabled = await request(createApp(config))
      .post("/sessions")
      .send({ credential_configuration_id: mdoc, mdoc_key_authorizations: authorizations });
    const sdJwt = await request(app)
      .post("/sessions")
      .send({
        credential_configuration_id: sdJwtCredentialConfigurationId(
          config,
          "key-attestation-required",
        ),
        mdoc_key_authorizations: authorizations,
      });
    const malformed = await request(app)
      .post("/sessions")
      .send({ credential_configuration_id: mdoc, mdoc_key_authorizations: {} });

    expect(disabled.body).toEqual({ error: "mdoc_key_authorizations_not_enabled" });
    expect(sdJwt.body).toEqual({ error: "mdoc_key_authorizations_requires_mdoc" });
    expect(malformed.body).toMatchObject({ error: "invalid_mdoc_key_authorizations" });
  });
});
