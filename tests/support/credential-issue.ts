import { createHash } from "node:crypto";
import type { Express } from "express";
import request from "supertest";
import type { AppConfig, SessionCapture } from "../../src/types.js";
import { getJson, postJson } from "./http.js";
import {
  type CredentialResponse,
  type SessionCreateResponse,
  credentialNonce,
  preAuthorizedToken,
} from "./issuance.js";
import { generateEs256Key } from "./keys.js";
import { type ServerTestContext, issuerProtocolPath } from "./server.js";

export const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const decodeSegment = (segment: string) =>
  JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;

/** `<jwt>~<disclosure>~<disclosure>~` split into the parts a test asserts on. */
export function parts(compact: string) {
  const [jwt = "", ...rest] = compact.split("~");
  const segments = jwt.split(".");
  const [header = "", payload = "", signature] = segments;
  const whole = segments.length === 3;
  const disclosureStrings = rest.slice(0, -1);
  const claims = whole ? decodeSegment(payload) : undefined;
  // SD-JWT defaults to sha-256 when `_sd_alg` is absent; IANA names map to Node's by dropping the dash.
  const algorithm = String(claims?._sd_alg ?? "sha-256").replace("-", "");
  return {
    jwt,
    segments,
    header: whole ? decodeSegment(header) : undefined,
    payload: claims,
    signature,
    disclosureStrings,
    disclosures: disclosureStrings.map((d) => JSON.parse(Buffer.from(d, "base64url").toString())),
    /** Digests of the Disclosures under the credential's `_sd_alg`, as they appear in `_sd`. */
    digests: disclosureStrings.map((d) => createHash(algorithm).update(d).digest("base64url")),
    tail: rest.at(-1),
  };
}

/** Runs one pre-authorized issuance of the default PID, with the given extra session parameters. */
export function issuer(
  config: AppConfig,
  suite: Pick<ServerTestContext, "conformingProofJwt" | "postDpopProof">,
) {
  return async function issue(app: Express, body: Record<string, unknown>) {
    const session = await postJson<SessionCreateResponse>(app, "/sessions", {
      flow: "pre_authorized_code",
      ...body,
    });
    const dpop = await generateEs256Key();
    const token = await preAuthorizedToken(app, session, dpop, config.issuer_base_url);
    const nonce = await credentialNonce(app, session.issuer_configuration_id);
    const path = issuerProtocolPath(session, "/credential");
    const response = await request(app)
      .post(path)
      .set("authorization", `DPoP ${token.access_token}`)
      .set("DPoP", await suite.postDpopProof(dpop, path, token.access_token))
      .send({
        credential_configuration_id: session.credential_configuration_id,
        proofs: { jwt: [await suite.conformingProofJwt(await generateEs256Key(), nonce)] },
      });
    const capture = await getJson<SessionCapture>(app, `/sessions/${session.session_id}`);
    return {
      session,
      response,
      capture,
      credential: (response.body as CredentialResponse).credentials?.[0],
    };
  };
}
