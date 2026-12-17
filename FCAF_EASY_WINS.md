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
- `_sd_alg: sha-256` is declared in every issued SD-JWT VC, Credo-signed or re-issued, so
  `IssuerIntegrity_011` needs no change: Credimi can re-enable it. Confirmed by a test.
- `POST /sessions` takes a body of up to 10 MB, so `MS_Metadata_108` (oversized image claim) and
  `MainInteraction__046` (large credential) can be issued with `claim_edits`. Not probed: how large
  the Wallet's ICS limit is, and whether a credential that size survives the Wallet's own limits.
- `RP_MS_Metadata_067` and `RP_SM_PrivacyMechanisms_002` need no further option: `claim_edits` with
  `sd: false` plus a `type_metadata` claim that is `mandatory` and `sd: never`, and `claim_edits` with
  a `merge` into `cnf` whose `x5u` is a `{{url:name}}` of a hosted document (recipes in
  `CAPTURE_WALLET_API.md`). Not probed: whether the Wallet rejects a credential whose holder key
  carries `x5u`.
- `RP_MS_ProtocolMessages_183` is covered by `mdoc_key_authorizations`, which Credo-TS supports
  natively: no library beyond it. The verifier already accepts a `transaction_data` of any shape.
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

## Tier 2: medium, implemented

| Item | Tests | How to use it |
|---|---:|---|
| **K1** Type Metadata hosting | 79 | `type_metadata` (above). |
| **K3a** certificate defects and **K6** three-level chain | 3 + 3 | `signing_chain`: `valid`, `three_level`, `leaf_not_signed_by_ca`, `intermediate_not_signed_by_anchor`, `self_signed`. The credential is re-issued with `@sd-jwt/core` under a chain generated through Credo's X.509 module; each certificate's subject and authority key identifiers are in `signing_chain.certificates`, for DCQL `aki` queries. The trust anchor is the issuer's own certificate, which has no `keyCertSign`: run `valid` first, because a strict X.509 library rejects every variant otherwise. |
| **K15** proof types per configuration | `ProtocolFlow_010d`, `010e`, `010g` | New issuers `eu-pid-attestation-only` and `eu-pid-di-vp-only`. `010f` (a Wallet that supports `attestation` against metadata that lacks it) is already served by `eu-pid-jwt-proof-only`; Credimi can point it there. |
| **030b / 030c** request encryption | 2 | New issuers `eu-pid-no-request-encryption` and `eu-pid-request-encryption-required`; the latter refuses an unencrypted Credential Request with `invalid_encryption_parameters`. |
| **K10** multisigned placement | 3 | `request_behavior.multisigned_placement`: `client_id: "payload"`, `verifier_info: "payload"`, `nonce: "protected_header"`. |
| **K2** JWT VC Issuer Metadata | 12 | `jwt_vc_issuer_metadata`: serves the metadata of an `iss` on this service at the well-known URL derived from it, with `iss_trailing_slash`, `metadata_delivery` (`jwks` / `jwks_uri`), `signing_key` (`issuer` / `unrelated`), `kid` (`match` / `mismatch` / `omit`), tester documents with placeholders, and a custom `iss` for the SSRF cases. Wallet requests to a wrongly built URL are recorded and answer 404. |
| **K11** PS384 | 1 | `request_behavior.signing_algorithm: "PS384"`. Needs the RSA verifier material, which `init` creates only with `FCAF_SCENARIOS_ENABLED`, and a Wallet configured to trust the RSA certificate. |

Not verified against a real Wallet: whether it accepts `valid`, whether it accepts a credential whose
`vct`, `iss` or `cnf` was edited, or trusts the RSA certificate. The SSRF cases (`MS_Metadata_082`-`084`)
can only be seen as a rejected credential: the address the Wallet must not contact is not this
service's, so no request is recorded either way.

## Deployment checks

Probed on 2026-12-15 against `https://test-issuer-verifier.credimi.io`, with a browser `User-Agent`.

- **K8 `openid_federation` (`Metadata__114`, `115`): works.** `openid_federation` sessions are created
  (201). The entity configuration at `/openid4vp/.well-known/openid-federation` is served and its
  signature verifies with its own key. `https://federation.credimi.io` lists the verifier entity and
  serves a subordinate statement whose keys equal the entity configuration's. The Request Object's
  `client_id` is `openid_federation:https://test-issuer-verifier.credimi.io/openid4vp`; its signature
  verifies with the `credimi-fake-verifier-key` in `openid_credential_verifier.jwks`. `114`
  (`client_metadata` present) is the default; `115` (absent) is top-level `client_metadata: null`,
  which omits it for `direct_post` and `direct_post.jwt`. Note that `null` goes at the top level of the
  session body, not inside `presentation_request`, where it is ignored. **Gap, closed locally
  but not yet deployed:** a Wallet's fetch of the entity configuration was recorded nowhere. It is now a
  `vp_federation_entity_configuration_retrieved` event on every federation session created in the
  previous 120 seconds, with `candidate_sessions`.
- **`RpIntegrity__025`: works.** `certificate_chain: with_trust_anchor` is accepted (201). `x5c` is
  the normal verifier certificate followed by `CN=PID Issuer CA 02` (a CA, valid to 2034-07-06); the
  leaf is signed by it and names it as issuer, the `client_id` is the `x509_hash` of the leaf, and the
  request verifies with the leaf key. The CA PEM is present on the deployment.
- **K9 `x509_san_dns` (`Metadata__125`, `127`, `128`): confirmed blocked.** The deployed verifier
  certificate is registry-issued (`CN=Credimi Test Verifier 001`) and has no `dNSName`, so a session
  answered `500 internal_error` ("there are no SAN-DNS names"). Locally it is now
  `400 x509_san_dns_requires_dns_san` (or `x509_san_dns_host_mismatch`), not yet deployed.
- **The deployed build is older than this repository's `HEAD`.** It lists six issuers (none of the four
  added since) and **silently ignores `claim_edits`, `credential_mutation`, and the other new session
  options: a session is created (201) and nothing is stored.** A test run against it would pass
  without the defect applied. Redeploy, and run `init` without `--force`, before Credimi uses them.

## Not easy: leave for later

| Item | Tests | Reason |
|---|---:|---|
| K4 credentials without holder binding | 4 | Service side done for SD-JWT VC (`claim_edits: {"omit": ["cnf"]}`, and an unbound presentation is verified when the DCQL says `require_cryptographic_holder_binding: false`). Open: whether the Wallet accepts a credential without `cnf` from a configuration that advertises `jwk` binding. |
| K7 mock ETSI Trusted Lists | 7 | Needs XAdES-signed TS 119 612 documents. Credo-TS has no such capability, so `AGENTS.md` requires user approval before any other library. |
| K12 COSE/CWT Referenced Token | 3 | Credo can sign the status list, not issue the referencing CWT credential. Needs a credential profile. |
| K13 SD-JWT JSON serialization | 1 | Presentation only. Credo rejects JSON objects in `dc+sd-jwt` responses. |
| K14 `ldp_vc` | 1 | New credential format. |
| K5 `MainInteraction__024` (unparseable value) | 1 | Case semantics unclear; needs a decision on what "cannot parse" means for the reference Wallet. |

### K12: distinguish the two tokens

`CredentialFormats__032` and `Metadata__101` require the Wallet to accept a **Referenced Token**;
`Metadata__102` requires rejection when the same token lacks the status claim. These are not tests
of the format of the downloaded list alone. [Token Status List §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-22#section-5.2)
and [§6.3](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-22#section-6.3) distinguish:

- **Status List Token** at the referenced URI: `application/statuslist+cwt`, claim `65533`.
  With Capture's test issuer, Credo's `TokenStatusListService` signed and re-signed an ES256 CWT.
  Decoding both with `StatusListCwt` gave labels `2`, `6`, `65533`. The status at index 7 changed
  from 0 to 1 while index 8 stayed 0. This does not test the external status-list service.
- **Referenced Token** stored by the Wallet: a CWT with `65535: {"status_list": {"idx": …, "uri": …}}`.
  The pinned Credo OpenID4VCI issuer has no generic CWT credential format. An mdoc's MSO text key
  `status` is not CWT label `65535`. Adding `65535` to the downloaded list would test the wrong token.

Before implementing, identify a Wallet-supported issuance profile (format identifier, credential
encoding and holder binding). [OpenID4VCI Appendix A](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A)
allows additional profiles but does not define one for generic CWTs. If needed, the installed
`@owf/cose` could encode the referenced CWT with Credo retaining key management and signing.
That would require approval and would not by itself solve delivery to the Wallet.

### K13: test the presentation, not a new issuance format

`CredentialFormats__048` applies when the Wallet supports JSON serialization and the credential
profile requires it. [HAIP §6.1](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-6.1)
makes JSON optional. Keep the issued `dc+sd-jwt` credential a string as required by
[OpenID4VCI A.3.4](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3.4).

With holder-bound presentations and fresh sessions, both `direct_post` and encrypted
`direct_post.jwt` returned 200 for compact SD-JWT+KB. Both returned 400 `invalid_presentation`
for flattened and single-signature general JSON. Credo's `OpenId4VpVerifierService` requires a
string before it calls `fromCompact`. Converting the outer `vp_token` to JSON does not change this.

Prefer support in Credo after decryption, before SD-JWT verification. The installed `@sd-jwt/core`
has `FlattenJSON` and `GeneralJSON` converters, but using them for VP would require separate
approval. [RFC 9901 §8](https://www.rfc-editor.org/rfc/rfc9901.html#section-8) uses the compact
representation for `sd_hash`. Preserve the original JSON evidence, signed segments and disclosure
order; never silently discard additional signatures or trust unprotected key material. Keep Credo's
signature, holder binding, nonce, audience and DCQL checks for both response modes.

## Suggested order from here

1. Redeploy this repository, running `init` without `--force`, so the deployment has the options.
2. Try them against the real Wallet, in this order: `claim_edits` with `omit cnf` (K4),
   `signing_chain: valid`, `type_metadata`, `jwt_vc_issuer_metadata: {}`. Each could be refused for a
   reason the service cannot see, and the answer decides whether the dependent cases are worth wiring.

## Rules that apply to every item

- **Credo-TS rule** (`AGENTS.md`): use Credo first. If the spike shows Credo refuses a defect that
  the test needs, stop and ask for approval before reaching for another library or hand-built
  signing. `@sd-jwt/core` was approved for edits Credo-TS refuses (`claim_edits`, `type_metadata`,
  `signing_chain`) and is used for those only. String-level edits after signing (1A) do not touch
  cryptography and stay inside the existing interceptor.
- Validate every new option and answer 400 for unknown values. Capture currently ignores unknown
  session fields silently, so a test could pass against an untouched credential.
- Record the applied mutation and every Wallet request to a Capture-hosted URL in the session.
- Update `CAPTURE_WALLET_API.md`, the OpenAPI document and `README.md`, and add a fixture entry to
  `FCAF_FIXTURES.md`. Hand Credimi the option names and an example body per case.
- Do not break `GET /fcaf` (Credimi reads `eu-pid-device-bound` and `eu-pid-jwt-proof-only`).
