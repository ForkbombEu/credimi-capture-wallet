import type { Express } from "express";
import type { ServerContext } from "../context.js";
import { serveHostedDocument } from "../serve-hosted-document.js";

/**
 * Serves the Type Metadata documents of a session's `type_metadata` exactly as configured. The
 * Wallet's requests are recorded as the session's OpenID4VCI requests.
 */
export function registerTypeMetadataRoutes(app: Express, ctx: ServerContext): void {
  app.get("/type-metadata/:sessionId/:name", (req, res) => {
    const document = ctx.store.getSession(req.params.sessionId)?.type_metadata?.documents[
      req.params.name
    ];
    if (!document) return res.status(404).json({ error: "type_metadata_not_found" });
    return serveHostedDocument(res, document);
  });
}
