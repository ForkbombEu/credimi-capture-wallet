# FCAF easy wins: what Capture can add cheaply to unblock skipped tests

Input: `missing_fcaf_test.md` (K1 to K15, N1 to N5, 165 skipped tests). This file ranks those
capabilities by effort against the **current code**, so Credimi can re-enable the matching tests as
each one lands. Effort is an estimate from reading the code; items marked **spike** need a short
experiment first because Credo-TS or `@sd-jwt/*` may refuse the input (see "Credo-TS rule" below).

## Two seams carry most of the value

1. **Pre-signing edit.** `signingOptionsForCredential` (`src/openid4vci/credential-mapping.ts:103`)
   builds Credo `SdJwtVcSignOptions` (`payload` + `disclosureFrame`, `src/credentials/signing.ts:106`).
   A session option applied to that object, after the fixture is built, can add, remove, retype or
   move claims between the Issuer-signed JWT and Disclosures. The credential stays validly signed.
2. **Post-signing edit.** `interceptIssuanceResponse` (`src/server/context.ts:119`) already rewrites
   the plaintext Credential Response before it is (optionally) encrypted, and records original and
   delivered bodies as an `issuance_response_scenario_applied` event. A session option applied to
   `credentials[].credential` there can corrupt the compact SD-JWT as a pure string operation.

Both are fed from `parseFcafOptions` (`src/server/issuance-session-input.ts:351`), which is where the
"unknown or unsupported value is a 400" rule must be enforced (`missing_fcaf_test.md`, Rules 1 and 2).

## Status: Tier 1 and K1 implemented

`credential_mutation` (1A), `claim_edits` (1B) and `type_metadata` (K1) are in.

- Credo-TS refuses, at signing, a missing or non-string `vct`, a `vct` other than the advertised one,
  and `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity` or `status` in a Disclosure. With the
  approval for `@sd-jwt/core`, `claim_edits` that need any of those are signed by re-issuing the
  credential Credo-TS signed, with the same issuer key, header and holder binding. That unlocks
  `MS_Metadata_012`-`019` and `017a`, and lets `type_metadata` set a URL `vct`.
- The `@sd-jwt/core` path keeps top-level Disclosures only, so it is refused for the degree credential.
- A credential's `vct` under `type_metadata` differs from the one in Credential Issuer Metadata, which
  is per configuration and cannot name a per-session URL. Whether a Wallet rejects that is observable
  in `credential_issued` / `credential_failure`.
- Omitting `cnf` through `claim_edits` issues a credential without holder binding. K4 may be reachable
  this way for SD-JWT VC (not yet probed against the K4 cases, which also need the Wallet to accept it).
- `_sd_alg: sha-256` is already present in every issued SD-JWT VC, so `IssuerIntegrity_011` may need no
  change. Re-probe it before building anything.
- An oversized claim is limited by Express's default 100 kB JSON body limit
  (`MS_Metadata_108` needs a larger one).
- K1 is a dumb host: the test supplies every document. Not built: a response delay, and serving a
  document under a Capture-chosen path other than `/type-metadata/{session_id}/{name}`.

Original plan, kept for reference:

### 1A. `credential_mutation`: string-level defects on the signed SD-JWT (seam 2)

Defects, all deterministic string operations on `header.payload.signature~d1~d2~...~`:

| Defect | Operation | Unblocks |
|---|---|---|
| `omit_trailing_tilde` | strip the final `~` | `CredentialFormats_002a` |
| `drop_signature` | empty the third JWS segment | `CredentialFormats_002b` |
| `drop_header` | empty the first JWS segment | `CredentialFormats_002c` |
| `alg_none` | re-encode header with `alg: none`, empty signature | `IssuerIntegrity_001` |
| `corrupt_signature` | flip bytes in the signature | `IssuerIntegrity_002a` |
| `orphan_disclosure` | append a well-formed Disclosure whose digest is not in `_sd` | `IssuerIntegrity_009` |
| `drop_disclosure` | remove one Disclosure, leaving its digest in `_sd` | `CredentialFormats_002d` |

Seven tests. Reject with 400 for mdoc configurations and unknown defect names. Record the applied
defect in the session. `drop_disclosure` and `IssuerIntegrity_011` expect the Wallet to **accept**, so
they must stay otherwise valid.

Caveat: the interceptor only sees the first credential of a batch response unless it maps over
`credentials[]`; apply to every entry.

### 1B. `claims`: add, remove, retype or move claims (seam 1)

Operations on the payload and disclosure frame before signing: `add_claim {name, value, sd}`,
`omit_claim`, `set_claim_value`, `move_claim_to_disclosure`, plus `disclosure_frame: "empty"`.

| Group | Tests |
|---|---|
| Registered claims in Disclosures, removed or retyped (`vct` absent, `iss`/`nbf`/`exp`/`cnf`/`vct`/`vct#integrity`/`status` in a Disclosure, `vct` as a number) | `MS_Metadata_012`-`019`, `017a` (9) |
| `sub` and `iat` as Disclosures (must be accepted) | `MS_Metadata_086` |
| Public claim with collision-resistant name; base64 digest private claim | `UC_Provisioning_002`, `_005` |
| Selectively disclosable public claim; binary `data:` URI claim | `RP_CredentialFormats_004`, `_006` |
| Empty disclosure frame (no `_sd`, no Disclosures); same fixture serves `MainInteraction__028` | `RP_CredentialFormats_007`, `RP_MainInteraction__028` |
| 10000-char claim and a markup/non-printable claim; oversized JPEG `data:` URI | `RP_UC_Presentation_006`, `MS_Metadata_108` |
| Explicit `_sd_alg: sha-256` (**spike**: Credo/`@sd-jwt` omit the default) | `IssuerIntegrity_011` |

About 18 tests. **Spike first**: `vct` removal, `vct` as a number and registered claims inside
`_sd` are the likeliest to be refused by Credo or the SD-JWT library. Write one throwaway sign call
per operation before designing the option schema.

`MainInteraction__046` (large credential, URL-length limit) probably falls out of the same
oversized-claim fixture; confirm against the case before counting it.

## Tier 2: medium, one capability each

| Item | Tests | Why it is medium | Anchor |
|---|---:|---|---|
| **K1** Type Metadata hosting | 79 | Biggest payoff. Needs 1B for `vct` and `vct#integrity`, plus one session-scoped route that serves caller-supplied documents with a chosen status, `Content-Type` and `Cache-Control` and records every GET as a session event. Capture is a dumb host: the test body supplies the documents. Cap body size and keep it session-scoped. Rendering cases (22, "screen") need only the served documents. | new route next to `src/server/routes/issuer-metadata.ts`; Attestbook already parses `sd_jwt_vc_type_metadata` (`src/attestbook/compiler.ts:203`) |
| **K3a** certificate defects: `self_signed_x5c`, `corrupt_intermediate_signature`, `leaf_not_signed_by_ca` | 3 (`IssuerIntegrity_013`, `_004`, `_005`) | The signing envelope takes a single issuer certificate (`signing.ts:87`). Needs an alternative `x5c` per session. Certificate generation through Credo already exists for request fixtures and is reusable: `generateRequestCertificateMaterial` in `src/openid4vp/request-certificates.ts`. | `sdJwtSigningEnvelope` |
| **K15** per-configuration `proof_types_supported` | up to 3, plus `ProtocolFlow_010d` | `proofTypesSupported(proofPolicy)` (`src/openid4vci/metadata.ts:120`) has three policies. An attestation-only and a `di_vp`-only policy is one new `CredentialProofPolicy` value each plus an issuer configuration folder following `src/configurations/eu-pid-*`. `di_vp` needs no verification because the case expects the Wallet to abort. `010f` may already be satisfiable by `eu-pid-jwt-proof-only`; ask Credimi why it is skipped. [INFERENCE] | `src/types.ts:4`, `src/configurations/registry.ts` |
| **030b / 030c** request-encryption advertised as none, supported, required | 2 implemented-but-blocked | Metadata hardcodes `encryption_required: false` (`metadata.ts:32`). Make it a per-issuer-configuration field. If `required: true` is advertised, Capture must also refuse an unencrypted Credential Request, otherwise it advertises something it does not enforce. | `src/openid4vci/metadata.ts:27` |
| **K11** `request_signing_alg` | 1 (optional) | Signer is fixed to ES256 (`src/openid4vp/authorization-request.ts:173`, `credo-verifier.ts:671`). PS384 needs an RSA key and certificate. Key and certificate generation exists in `request-certificates.ts`. Reject unsupported values with 400. | |
| **K6** three-certificate issuer chain | 3 | New key material per issuer configuration and exposing each certificate's AKI. The Wallet must also trust the new root, which is outside Capture. | `src/config/key-material.ts` |
| **K10** multisigned request header and payload placement | 3 | Signatures are built by hand with Credo's `JwsService` (`credo-verifier.ts:660`), so per-signature protected headers and moving `client_id`, `verifier_info`, `nonce` between payload and header is a contained change. Today the code refuses these edits on purpose; relax that only behind explicit options. | `credo-verifier.ts:374`, `:660` |

## Probably deployment or configuration, not code (about 6 tests)

Check these before writing anything.

- **K9** `x509_san_dns` (3: `Metadata__125`, `127`, `128`). `writeCertificate` already emits a `dns` SAN
  (`key-material.ts:580`), but `ensureVerifierMaterial` only writes the certificate when the file is
  missing (`key-material.ts:503`). The deployed certificate is probably older than that SAN. Regenerate
  the verifier certificate on the deployment. `128` also needs a `redirect_uri` on a different FQDN:
  verify that `presentation-session-input.ts` allows it. [INFERENCE]
- **K8** `openid_federation` (2: `Metadata__114`, `115`). Commit `b4d015f` (2026-12-14) added federated
  verifier identities, behind `config.federation.enabled`. The "400 unsupported_client_id_scheme"
  probe in the source document is dated before that. Re-probe a deployment with federation enabled.
- **`RpIntegrity__025`** needs `verifier/verifier-ca-certificate.pem` in the data directory. Pure
  deployment.

## Not easy: leave for later

| Item | Tests | Reason |
|---|---:|---|
| K2 JWT VC Issuer Metadata with tester-chosen `iss` | 12 | Credo signs under the `x5c` method. Issuing a credential with `iss` on a path and no `x5c` is a different signing path, plus SSRF fixtures. Capture already serves a basic `/.well-known/jwt-vc-issuer` (`metadata.ts:113`) for its own `iss`. |
| K4 credentials without holder binding | 4 | Blocked upstream by credo-ts#2936. Tracked in `REMAINING_WORK.md`. |
| K7 mock ETSI Trusted Lists | 7 | Needs XAdES-signed TS 119 612 documents. Credo-TS has no such capability, so `AGENTS.md` requires user approval before any other library. |
| K12 COSE/CWT status token | 3 | New token format. |
| K13 SD-JWT JSON serialization | 1 | New issuance and verification format. |
| K14 `ldp_vc` | 1 | New credential format. |
| K5 `MainInteraction__024` (unparseable value) | 1 | Case semantics unclear; needs a decision on what "cannot parse" means for the reference Wallet. |

## Suggested order

1. Spike 1B against Credo (one script, one operation each), then implement 1B and 1A behind one
   validated option set. About 25 tests.
2. K1 on top of 1B. 79 tests.
3. Deployment checks for K9, K8, `RpIntegrity__025`. About 6 tests, near zero code.
4. K3a certificate variants, K15 and 030b/c, K11, K10, K6, in that order.

## Rules that apply to every item

- **Credo-TS rule** (`AGENTS.md`): use Credo first. If the spike shows Credo refuses a defect that
  the test needs, stop and ask for approval before reaching for another library or hand-built
  signing. String-level edits after signing (1A) do not touch cryptography and stay inside the
  existing interceptor.
- Validate every new option and answer 400 for unknown values. Capture currently ignores unknown
  session fields silently, so a test could pass against an untouched credential.
- Record the applied mutation and every Wallet request to a Capture-hosted URL in the session.
- Update `CAPTURE_WALLET_API.md`, the OpenAPI document and `README.md`, and add a fixture entry to
  `FCAF_FIXTURES.md`. Hand Credimi the option names and an example body per case.
- Do not break `GET /fcaf` (Credimi reads `eu-pid-device-bound` and `eu-pid-jwt-proof-only`).
