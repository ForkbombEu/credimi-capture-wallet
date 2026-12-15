import type { Express } from "express";
import type { ServerContext } from "../context.js";
import { serveHostedDocument } from "../serve-hosted-document.js";

/**
 * Serves the JWT VC Issuer Metadata of a session's `jwt_vc_issuer_metadata`. `metadata` answers
 * only at the well-known URL SD-JWT VC Section 3.5 derives from `iss`; every other document, such
 * as the `jwks_uri` target, answers under `/jwt-vc-issuers/{session_id}/`. A Wallet that builds the
 * URL wrongly, for example by appending `/.well-known/jwt-vc-issuer` to `iss`, gets a 404, and the
 * request is recorded in the session.
 */
export function registerJwtVcIssuerMetadataRoutes(app: Express, ctx: ServerContext): void {
  const documentOf = (sessionId: string, name: string) =>
    ctx.store.getSession(sessionId)?.jwt_vc_issuer_metadata?.documents[name];

  app.get("/.well-known/jwt-vc-issuer/jwt-vc-issuers/:sessionId", (req, res) => {
    const document = documentOf(req.params.sessionId, "metadata");
    if (!document) return res.status(404).json({ error: "jwt_vc_issuer_metadata_not_found" });
    return serveHostedDocument(res, document);
  });

  app.get("/jwt-vc-issuers/:sessionId/:name", (req, res) => {
    const document =
      req.params.name === "metadata"
        ? undefined
        : documentOf(req.params.sessionId, req.params.name);
    if (!document) return res.status(404).json({ error: "jwt_vc_issuer_metadata_not_found" });
    return serveHostedDocument(res, document);
  });
}
