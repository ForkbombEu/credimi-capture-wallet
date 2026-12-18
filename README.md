<div align="center">

<img
    src="https://raw.githubusercontent.com/ForkbombEu/credimi-capture-wallet/refs/heads/master/src/design/logo/credimi_logo.svg"
    alt="credimi logo"
    height="48"/>

# Credimi Capture Wallet Metadata <!-- omit in toc -->

### Use credimi test issuer and verifier to get a PID and verify it capturing metadata and calls during the process. <!-- omit in toc -->

</div>

<br>


During the credential issue the service captures:
- Holder-binding public key from proof headers: `wallet_jwks`
- DPoP public key when present: `dpop_jwk`
- Redacted request headers and bodies for every OpenID4VCI endpoint call

During the credential verification the service captures:
- Verifier request object sent to the wallet: `authorization_request`
- Wallet payload when request_uri_method is post: `request_uri_payload`
- Wallet presentation response: `wallet_response`
- Raw wallet presentation HTTP envelope: `raw.presentation_response_http` (method, headers with sensitive values redacted, and exact received body)
- Raw signed presentation request object: `raw.authorization_request_jwt`
- Raw wallet `request_uri` retrieval envelope: `raw.request_uri_http` (method, `target` — the path and query as received by the service, after any reverse proxy — headers with sensitive values redacted, and exact received POST body when present)
- Raw verifier HTTP response: `raw.presentation_response_verifier_http` (status, headers with sensitive values redacted, and exact response body)
- Decrypted wallet presentation response: `presentation_response_decrypted`; exact decrypted JWE plaintext is retained separately as `raw.presentation_response_decrypted_raw` for byte-level conformance checks, including a plaintext that is not a JSON object (for example a signed JWT, which OpenID4VP 1.0 Section 8.3 forbids and `checks.errors` reports). The parsed response holds the decrypted `error`, `error_description`, and `state` when the wallet returns an error Authorization Response.
- Decoded claims from verified presentations: `decoded_presentations`
- Verifier checks for nonce, holder binding, transaction data binding, and DCQL matching: `presentation_validation`

<br>

---

<div id="toc">

### 🚩 Table of contents <!-- omit in toc -->

- [🚀 Quick Start](#-quick-start)
- [🏗️ Run your services](#️-run-your-services)
- [📡 Hosted REST API](#-hosted-rest-api)
  - [📖 API documentation](#-api-documentation)
  - [🪪 OpenID4VCI Issuance Flow](#-openid4vci-issuance-flow)
  - [🛂 OpenID4VP Presentation Flow](#-openid4vp-presentation-flow)
  - [🧩 Attestbook-defined credentials (experimental)](#-attestbook-defined-credentials-experimental)
- [⚙️ Configuration](#️-configuration)
- [🚧 Known limitations](#-known-limitations)
- [💼 License](#-license)

</div>

---

## 🚀 Quick Start

Visit https://capture-wallet.credimi.io/ and start issuing and verifying PID in dc+sd-jwt and mdoc format.

On the home page, choose a flow and a credential, then click `Start`. Credentials are grouped by issuer, and the first one is selected by default:
* `Issue` opens an OpenID4VCI QR session for that credential. Scan the QR with an EUDI Wallet. The session page updates as Wallet metadata, proof keys, DPoP keys, checks, and flow events are observed.
* `Present` opens an OpenID4VP QR session that requests that credential, including imported Attestbook credentials. The page updates when the Wallet retrieves the request and posts the presentation response.

The `Advanced` panel below the dropdown exposes every parameter of `POST /sessions` or `POST /openid4vp/sessions`, for the chosen flow. For an issuance, `Include a Token Status List reference` comes first and is on by default, with a link to the Token Status List service at https://tsl.credimi.io/; it is disabled for an imported Attestbook credential, which does not support one. The issuance settings end with `Issuer information`, which links the selected credential's issuer: its page, its authorization server metadata, its OpenID4VCI credential issuer metadata and, when federation is enabled, its OpenID Federation entity configuration. The presentation settings end with `Verifier information`, which links the verifier page. Other fields that do not apply to the selected credential are disabled too. The page sends only the fields you fill in, so every other parameter keeps its API default, and it shows the API's error body when a combination is refused. The test-only parameters appear only when `FCAF_SCENARIOS_ENABLED` is set.

Each issuer also has a page you can share, served at its Credential Issuer Identifier (`/issuers/{issuerConfigurationId}`) when a browser asks for HTML. It offers the same issuance form for that issuer's credentials, started with `Issue`, and links the issuer's authorization server metadata, its OpenID4VCI credential issuer metadata and, when federation is enabled, its OpenID Federation entity configuration. The verifier page (`/openid4vp`) offers the same presentation form, started with `Verify`.


**[🔝 back to top](#toc)**

---

## 🏗️ Run your services

To run your own issuer and verifier:

```sh
pnpm install
cp env.example .env

# create services keys and metadata
pnpm capture-services init \
  --services-base-url https://issuer.example.test \
  --data-dir ./data \
  --credential-configuration-id urn:eu.europa.ec.eudi:pid:1

# start the services
pnpm dev
```

The default local service URL is `http://localhost:8080`. Both issuers are always
started below its `/issuers/` prefix. You can select your port using

```sh
PORT=22000 pnpm dev
```

To run it as a container, for example on Coolify, build the `Dockerfile`. It runs `init` then
`serve` on every start; `init` only provisions missing material, so restarts keep the keys. The
image runs the `tsc` output with production dependencies only (no `tsx`/esbuild at runtime).

```sh
docker build -t capture-services .
docker run -p 8080:8080 -v capture-data:/data \
  -e SERVICES_BASE_URL=https://issuer.example.test capture-services
```

- `SERVICES_BASE_URL` is required: the public HTTPS origin, used by the first `init` only (it is
  then kept in `/data/config.yaml`).
- `/data` must be a persistent volume; without it every redeploy creates new issuer and verifier
  keys and certificates.
- Run a single replica: sessions and captured evidence are in memory and are lost on restart.
- Other variables (`STATUS_LIST_*`, `PUBLIC_BASE_URL`, feature flags) are set as container
  environment variables; `.env` is not copied into the image. The image checks `GET /healthz`.

**[🔝 back to top](#toc)**

---

## 📡 Hosted REST API

### 📖 API documentation

The interactive API reference is available at `$BASE_URL/docs`. It uses Stoplight Elements and loads the live OpenAPI 3.1 document from `$BASE_URL/openapi.json`. The reference covers every public REST and OpenID4VCI/OpenID4VP protocol endpoint; the browser-only operator form routes under `/ui` are intentionally excluded.

Common REST API endpoints are:
* Health: `/healthz`
* Issuer catalogue: `/issuers`
* FCAF issuer catalogue (with `FCAF_SCENARIOS_ENABLED=true`): `/fcaf`
* Credential Issuer well-known:
  `/.well-known/openid-credential-issuer/issuers/{issuerConfigurationId}`
* Authorization server well-known:
  `/.well-known/oauth-authorization-server/issuers/{issuerConfigurationId}`
* Auto-approving chained OAuth server well-known:
  `/.well-known/oauth-authorization-server/authorization-servers/{issuerConfigurationId}`
* Authorization Server JWKS: `/issuers/{issuerConfigurationId}/jwks.json`
* Credential-signing JWKS: `/issuers/{issuerConfigurationId}/credential-jwks.json`
* OpenID Federation Entity Configuration (when enabled):
  `/issuers/{issuerConfigurationId}/.well-known/openid-federation`

The Credential Issuer well-known endpoint returns unsigned JSON by default. Request
the OpenID4VCI 1.0 signed form with:
```sh
curl "$BASE_URL/.well-known/openid-credential-issuer/issuers/eu-pid-device-bound" \
  -H 'Accept: application/jwt'
```
The response is a compact JWS with media type `application/jwt`, protected type
`openidvci-issuer-metadata+jwt`, and the issuer certificate chain in `x5c`.
Because the Credential Issuer also provides the Authorization Server, its metadata
omits `authorization_servers` and uses the Credential Issuer identifier for discovery.
The Authorization Server metadata advertises public-client and optional Wallet
Attestation client authentication with
`token_endpoint_auth_methods_supported: ["none", "attest_jwt_client_auth"]`.
Both the Wallet Attestation and its proof of possession advertise `ES256` as their
supported signing algorithm.
Credo-TS verifies the `OAuth-Client-Attestation` and
`OAuth-Client-Attestation-PoP` headers when supplied; anonymous pre-authorized Token
Requests remain supported.
When a request supplies both a Client Attestation PoP and DPoP, Credo validates the
proofs independently and permits their keys to differ, as required by
[OAuth 2.0 Attestation-Based Client Authentication draft 10](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-10#section-7).
The DPoP combined client-authentication method is not advertised.
The pinned Credo-TS/OpenID4VC stack accepts the OpenID4VCI 1.0 Wallet Attestation PoP
claim set, where `exp` is optional. Signature, audience, time, client,
proof-of-possession key, and certificate checks remain handled by Credo-TS.
The issuer agent sets Credo's `validitySkewSeconds` to 60 seconds. Credo-TS applies it to the
`nbf` and `exp` checks of the Wallet Attestation and Client Attestation PoP at PAR and the token
endpoint, and to DPoP proof verification
([credo-ts#2998](https://github.com/openwallet-foundation/credo-ts/pull/2998)).
When initialized with issuer encryption material, the metadata also advertises optional
Credential Request and Credential Response encryption using `ECDH-ES` and `A256GCM`.
The service runs nine Credo-TS issuer records at all times. Each has its own identifier,
authorization server, chained auto-approving OAuth server, signing and encryption
keys, access-token key, and certificate:

| Issuer configuration ID | Credential issuer | Advertised proof policy |
| --- | --- | --- |
| `eu-pid-device-bound` | `/issuers/eu-pid-device-bound` | `jwt` and `attestation`, both with `key_attestations_required: {}` |
| `eu-pid-jwt-key-attestation` | `/issuers/eu-pid-jwt-key-attestation` | `jwt` only, with `key_attestations_required: {}` |
| `eu-pid-jwt-proof-only` | `/issuers/eu-pid-jwt-proof-only` | `jwt` without a key-attestation requirement |
| `eu-pid-device-bound-batch` | `/issuers/eu-pid-device-bound-batch` | as `eu-pid-device-bound`, plus `batch_credential_issuance: {"batch_size": 10}` |
| `eu-pid-jwt-proof-only-batch` | `/issuers/eu-pid-jwt-proof-only-batch` | as `eu-pid-jwt-proof-only`, plus `batch_credential_issuance: {"batch_size": 10}` |
| `eu-pid-attestation-only` | `/issuers/eu-pid-attestation-only` | `attestation` only, with `key_attestations_required: {}`; the PID in both formats |
| `eu-pid-di-vp-only` | `/issuers/eu-pid-di-vp-only` | `di_vp` only, which a Wallet cannot use for a JWK-bound PID, so it must abort; the PID in both formats |
| `eu-pid-request-encryption-required` | `/issuers/eu-pid-request-encryption-required` | as `eu-pid-device-bound`, with `credential_request_encryption.encryption_required: true`; an unencrypted Credential Request is refused with `invalid_encryption_parameters` |
| `eu-pid-no-request-encryption` | `/issuers/eu-pid-no-request-encryption` | as `eu-pid-device-bound`, advertising neither `credential_request_encryption` nor `credential_response_encryption` |

The last four issuers were added after the first release. Startup refuses an issuer whose material is
missing, so on an existing installation run `pnpm capture-services init --data-dir ./data` without
`--force` before upgrading; the container image already runs it on every start.

The device-bound issuer is the default. The JWT-key-attestation issuer offers only the two PID
formats and forces the Wallet's JWT-with-key-attestation path used by the FCAF Attestation
Provider cases. For EUDI TS3 JWT proofs that omit `jwk` and `kid`, the service verifies the outer
signature with `key_attestation.attested_keys[0]`; Credo-TS still verifies the key attestation,
holder binding, audience, and nonces. The JWT-proof-only issuer is deliberately non-conforming for
a device-bound EUDI PID and exists for interoperability testing.
The two `-batch` issuers serve the same credential configurations as their base issuers and
issue one credential per key proof, up to `batch_size`, all from the same Credential Dataset
(OpenID4VCI 1.0 Section 3.3.2). Every issuer refuses a Credential Request with more key proofs
than its `batch_size`, or more than one when it advertises no batch issuance, with
`400 invalid_credential_request`.
The legacy root issuer no longer exists.

### 🪪 OpenID4VCI Issuance Flow

> [!IMPORTANT]
> BASE_URL must be the `--services-base-url` you set during the setup, to use our hosted services use `https://capture-wallet.credimi.io`


The configured `--credential-configuration-id` is the base for six PID Credential
Configuration Identifiers across the three base issuers; each `-batch` issuer reuses the
identifiers of its base issuer. The device-bound and JWT-proof-only issuers
additionally offer fixed degree, numeric, and domestic PID test credential configurations for DCQL
conformance cases:

| Issuer | Format | Configuration ID and scope suffix | Credential type |
| --- | --- | --- | --- |
| `eu-pid-device-bound` | SD-JWT VC | `.sd-jwt.key-attestation-required` | `vct: urn:eudi:pid:1` |
| `eu-pid-device-bound` | mdoc | `.mdoc.key-attestation-required` | `doctype: eu.europa.ec.eudi.pid.1` |
| `eu-pid-jwt-key-attestation` | SD-JWT VC | `.sd-jwt.jwt-key-attestation-required` | `vct: urn:eudi:pid:1` |
| `eu-pid-jwt-key-attestation` | mdoc | `.mdoc.jwt-key-attestation-required` | `doctype: eu.europa.ec.eudi.pid.1` |
| `eu-pid-jwt-proof-only` | SD-JWT VC | `.sd-jwt.jwt-proof` | `vct: urn:eudi:pid:1` |
| `eu-pid-jwt-proof-only` | mdoc | `.mdoc.jwt-proof` | `doctype: eu.europa.ec.eudi.pid.1` |
| `eu-pid-device-bound` | SD-JWT VC | `urn:credimi:degree:1.sd-jwt.key-attestation-required` | `vct: urn:credimi:degree:1` |
| `eu-pid-jwt-proof-only` | SD-JWT VC | `urn:credimi:degree:1.sd-jwt.jwt-proof` | `vct: urn:credimi:degree:1` |
| `eu-pid-device-bound` | SD-JWT VC | `urn:credimi:numeric-claims:1.sd-jwt.key-attestation-required` | `vct: urn:credimi:numeric-claims:1` |
| `eu-pid-jwt-proof-only` | SD-JWT VC | `urn:credimi:numeric-claims:1.sd-jwt.jwt-proof` | `vct: urn:credimi:numeric-claims:1` |
| `eu-pid-device-bound` | SD-JWT VC | `urn:eudi:pid:xx:1.sd-jwt.key-attestation-required` | `vct: urn:eudi:pid:xx:1` |
| `eu-pid-device-bound` | mdoc | `urn:eudi:pid:xx:1.mdoc.key-attestation-required` | `doctype: eu.europa.ec.eudi.pid.1` |
| `eu-pid-jwt-proof-only` | SD-JWT VC | `urn:eudi:pid:xx:1.sd-jwt.jwt-proof` | `vct: urn:eudi:pid:xx:1` |
| `eu-pid-jwt-proof-only` | mdoc | `urn:eudi:pid:xx:1.mdoc.jwt-proof` | `doctype: eu.europa.ec.eudi.pid.1` |

Each PID configuration has a unique scope formed by appending the same suffix to the
configured credential scope. The degree, numeric, and domestic PID configurations use the fixed
scopes shown in the table. The duplicated configurations issue the same credential type and claims
and retain the same `vct` or `doctype`; only the issuer and proof policy differ. The device-bound
issuer and its key-attestation-required SD-JWT PID configuration are selected when their request
fields are omitted.

The domestic PID is a test-only PID with a fake national attribute, modelled on PID Rulebook
§2.2.2. It carries every PID claim, including the selected PID fixture, plus
`credimi_domestic_claim: "credimi-domestic-value"`. The SD-JWT VC uses the domestic type
`urn:eudi:pid:xx:1` and discloses the claim at the top level; the mdoc keeps the PID doctype and
namespace and adds the claim in the domestic namespace `eu.europa.ec.eudi.pid.xx.1`. `xx` is an
ISO 3166-1 user-assigned code, so the type matches no real Member State. The service publishes no
SD-JWT VC Type Metadata for `urn:eudi:pid:xx:1`.

Start by creating a capture session for a credential configuration:

```sh
curl -X POST "$BASE_URL/sessions" \
  -H 'Content-Type: application/json' \
  -d '{
    "issuer_configuration_id":"eu-pid-device-bound",
    "credential_configuration_id":"urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required",
    "document_number":"CREDIMI-DEMO-CALLER-001"
  }'
```

`document_number` is optional and accepts any nonempty string. It overrides only the issued PID's document number; when `fixture_id` is omitted, the rest of the PID claims come from the default fixture.

Status List references are opt-in per issuance session. The default keeps issued
credentials free of a `status` claim; request allocation and embedding explicitly:

```sh
curl -X POST "$BASE_URL/sessions" \
  -H 'Content-Type: application/json' \
  -d '{
    "credential_configuration_id":"urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required",
    "status_list_enabled":true
  }'
```

When enabled, the issuer allocates one `(uri, idx)` reference per output
credential from the configured debug Status List service. Allocation failure stops
issuance rather than silently issuing an untracked credential. Configure the
Status List endpoint in the generated service config with
`status_list_base_url`, `status_list_api_key`, and `status_list_timeout_ms`.
`STATUS_LIST_BASE_URL` and `STATUS_LIST_API_KEY` environment variables override the
configured endpoint and management key at runtime.
The management API key is server-side only and is never included in a credential,
offer, browser response, or capture log.
`status_reference` is optional and shapes the `status` structure of an issued SD-JWT VC or mdoc.
`valid`, the default, embeds the allocated Token Status List reference. The other values produce
the deliberately malformed structures the FCAF revocation-metadata tests require — `status`
without a `status_list` member, a negative or missing `idx`, and a malformed or missing `uri` —
and are refused unless the deployment sets `FCAF_SCENARIOS_ENABLED=true`. They also require
`status_list_enabled: true`, because the reference is always allocated normally first and the
fixture only reshapes that real allocation. A credential with no `status` claim at all is simply
`status_list_enabled: false`.

Five more values keep `idx` and derive `uri` from the allocated URI, each breaking one RFC 3986
rule: `uri_missing_scheme` drops the `scheme:` component and keeps the `//authority…` reference,
`uri_space_in_host` inserts a space in the middle of the host, `uri_invalid_percent_encoding`
appends `%GG`, `uri_illegal_characters` appends `<token>|1`, and `uri_empty` is `""`. For
`https://status.example.test/1` they give `//status.example.test/1`,
`https://status.ex ample.test/1`, `https://status.example.test/1%GG`,
`https://status.example.test/1<token>|1`, and `""`.

Each allocated reference is recorded in the issuance capture as `status_list_references`, one
`{allocation_id, uri, idx}` per issued credential at that credential's index. It is the real
allocation even when `status_reference` reshaped what the credential carries.

To revoke a session's credentials after the Wallet has stored them, for example for
`WS_RP_SM_IssuerIntegrity__012`, call:

```sh
curl -X POST "$BASE_URL/sessions/{sessionId}/status" \
  -H 'Content-Type: application/json' \
  -d '{"status":"revoked"}'
```

The service calls the Status List service's `POST /token_status_list/set` with form `uri`, `idx`,
and `status=1` and the configured `X-Api-Key`, once per entry of `status_list_references`. It
answers `200` when every reference was revoked and `502 status_list_update_failed` otherwise; both
bodies carry each per-reference result (`ok`, `http_status`, the service's `response_body`, or a
transport `error`). Every call is appended to `status_list_updates` and logged as a
`status_list_status_updated` event. It requires `FCAF_SCENARIOS_ENABLED=true`, refuses a session
without `status_list_enabled` (`status_list_not_enabled`) and one that has not issued yet
(`409 status_list_references_not_allocated`), and accepts only `"revoked"`.

Revocation is not instantly visible. ForkbombEu/capture-status-list serves each Status List Token
with `Cache-Control: max-age=43200` (12 hours) and a weak `ETag`, and its CWT tokens carry an
`exp` of `iat` plus that max-age. A Wallet or Verifier that already fetched the list may keep the
cached copy, still showing the credential valid, until the max-age elapses, unless it revalidates
with `If-None-Match`. Revoke before the list is first fetched, or allow for that window.

`issuer_configuration_id` is optional and accepts `eu-pid-device-bound`,
`eu-pid-jwt-key-attestation`, `eu-pid-jwt-proof-only`, `eu-pid-device-bound-batch`,
`eu-pid-jwt-proof-only-batch`, `eu-pid-attestation-only`, `eu-pid-di-vp-only`,
`eu-pid-request-encryption-required`, or `eu-pid-no-request-encryption`. A credential configuration must belong
to the selected issuer; the service rejects cross-issuer combinations.

`flow` is optional and defaults to `authorization_code`, whose authorization is
handled by Credo-TS through the service's auto-approving chained OAuth server. Set it
to `pre_authorized_code` to issue a pre-authorized offer instead.

`credential_offer_mode` is optional and defaults to `credential_offer`, which embeds
the Credential Offer JSON directly in the `deeplink`. Set it to
`credential_offer_uri` to make the `deeplink` refer to the hosted `offer_url` instead;
this can keep a QR code smaller when the offer is large.

`offer_scheme` is optional and selects the `deeplink` URL scheme: `openid-credential-offer://`
(default), `eu-eaa-offer://`, or `haip-vci://`. `offer_mutation` is a test-only set of JSON
Pointer edits to the by-value offer, such as `{"unset":["/credential_issuer"]}`; it requires
`FCAF_SCENARIOS_ENABLED=true` and `credential_offer_mode: "credential_offer"`. See
[FCAF ws_ap evidence](CAPTURE_WALLET_API.md#fcaf-ws_ap-evidence).

`claim_edits` and `credential_mutation` are test-only options for SD-JWT VC sessions that also
require `FCAF_SCENARIOS_ENABLED=true`. `claim_edits` adds, replaces or omits top-level claims, or
turns selective disclosure off, before Credo-TS signs; `credential_mutation` breaks the signed
credential in the Credential Response, for example with `{"defect":"alg_none"}`. `type_metadata` makes
the credential's `vct` a URL on this service and serves the SD-JWT VC Type Metadata documents the test
supplies, recording each fetch; `jwt_vc_issuer_metadata` does the same for the JWT VC Issuer Metadata of
an `iss` on this service. Edits Credo-TS cannot sign are signed with `@sd-jwt/core`. See
[Credential claim edits and mutations](CAPTURE_WALLET_API.md#credential-claim-edits-and-mutations) and
[Type Metadata](CAPTURE_WALLET_API.md#type-metadata).

`fixture_id` is optional and selects which predefined PID claim set the issued credential
carries; it defaults to `pid_default`. Every fixture is a fully valid, normally signed PID, and
no caller-supplied claim override exists, so an issued credential always corresponds to a named
fixture a test can reference. The fixtures differ from the baseline along one value axis each,
which is what the FCAF DCQL value-matching cases need: a query constraining that axis matches the
baseline and withholds the fixture.

| `fixture_id` | Differs from the baseline by |
| --- | --- |
| `pid_default` | — the baseline Mario Rossi identity, `age_over_18: true` |
| `pid_person_b` | A second complete identity: Giulia Bianchi, Milano, other document number |
| `pid_under_18` | `age_over_18: false` and a 2012 `birthdate` |
| `pid_family_name_uppercase` | `family_name` `"ROSSI"` — letter case |
| `pid_family_name_trailing_space` | `family_name` `"Rossi "` — trailing whitespace |
| `pid_locality_diacritics` | Locality `"München"` |
| `pid_locality_no_diacritics` | Locality `"Munchen"` — the same value without its umlaut |
| `pid_multiple_nationalities` | `nationalities` `["FR", "DE"]` — array cardinality |
| `pid_expiry_2032` | `date_of_expiry` `"2032-01-01"` — an upper-bound boundary |

Each fixture also carries a distinct `document_number`, so two credentials issued from different
fixtures are never byte-identical. Issue one session per fixture to give a Wallet several
credentials of the same type. [FCAF_FIXTURES.md](FCAF_FIXTURES.md) catalogues every fixture with
the conformance tests it serves and the ones that remain unavailable, and
[REMAINING_WORK.md](REMAINING_WORK.md) tracks the conformance capabilities this service still owes.
The PID attribute `age_over_18` exists in both the SD-JWT VC and the
mdoc encoding so that a DCQL query can constrain it.

`digest_algorithm` is optional, defaults to `sha-256`, and sets the `_sd_alg` of an issued SD-JWT
VC: `sha-256`, `sha-384`, or `sha-512`. Credential Issuer Metadata keeps advertising SHA-256 only,
so `sha-384` and `sha-512` produce a credential a Wallet can present only if it supports that hash
function, which is what the FCAF cryptographic-hash cases check. `sha-1` is not offered: SD-JWT
requires a hash function that is secure at the time of issuance. The value is refused with
`digest_algorithm_unsupported_for_mdoc` for an mdoc configuration, whose digests belong to the
Mobile Security Object rather than to `_sd_alg`, and is recorded as `digest_algorithm` in the
issuance capture when it is not the default.

Both issuers issue the same deterministic PID claims for the PID configurations. The degree test
credential is an SD-JWT VC for Arthur Dent with `degrees` (including an entry without `type`) and
`academic_programmes`, a nested array of awarded programme titles. The interiors of `address` and
of both arrays are individually disclosable: each `address` member is its own disclosure, each
`degrees` entry is its own disclosure with `type` and `university` separate inside it, and each
`academic_programmes` inner array and each string inside it is disclosable by index. A Wallet can
therefore reveal `address.locality` alone, or `degrees[0..1].type` while withholding
`degrees[2].university`, which is what the FCAF textual-encoding cases assert. It supports DCQL
paths such as `["degrees", null, "type"]` and `["academic_programmes", null, 1]`.

The numeric test credential is deliberately not a PID variant. It carries only the selectively
disclosable floating-point claim `kg: 70.5`, so `WS_RP_IA_MainInteraction__033` can verify that a
float does not satisfy an integer DCQL constraint. The removed legacy root issuer and its `broken`
credential fixture are no longer available.

To request an encrypted Credential Response, include `credential_response_encryption`
with a public JWK whose `alg` is `ECDH-ES` and set `enc` to `A256GCM`. OpenID4VCI 1.0
requires the containing Credential Request to also be encrypted: send it as an
`application/jwt` compact JWE using the public key from
`credential_request_encryption.jwks` in the issuer metadata. A successful response is an
`application/jwt` compact JWE; a Credential Error Response is never encrypted (OpenID4VCI 1.0
Section 8.3.1) and stays JSON. Plain JSON requests and responses remain supported when
response encryption is not requested.

A successful response returns HTTP 201 and includes:
```json
{
  "session_id": "...",
  "issuer_configuration_id": "eu-pid-device-bound",
  "issuer_identifier": "https://capture-wallet.credimi.io/issuers/eu-pid-device-bound",
  "authorization_server_identifier": "https://capture-wallet.credimi.io/issuers/eu-pid-device-bound",
  "flow": "authorization_code",
  "credential_offer_mode": "credential_offer",
  "credential_configuration_id": "urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required",
  "offer_url": "https://capture-wallet.credimi.io/issuers/eu-pid-device-bound/offers/...",
  "deeplink": "openid-credential-offer://...",
  "status": "created"
}
```

Open or transmit the returned `deeplink` to the Wallet under test. With the default
`credential_offer` mode, the Wallet reads the offer directly from the deeplink. With
`credential_offer_uri`, it first retrieves the hosted offer. The `offer_url` remains
available in both modes for capture diagnostics and manual inspection.

By default, the offer contains the `authorization_code` grant. The Wallet uses the
scope advertised for the offered Credential Configuration and returns the offer's
`issuer_state` in its Authorization Request. Credo requires PAR and S256 PKCE for this
flow, and DPoP at the token endpoint. A DPoP proof is optional at PAR and the
authorization endpoint (RFC 9449 Section 10); one that is sent is validated and binds the
authorization code to its key. Opening Credo's `/authorize` endpoint redirects to
`/authorization-servers/{issuerConfigurationId}/authorize`; that issuer-specific test
server immediately approves every valid request and redirects to the matching
`/issuers/{issuerConfigurationId}/redirect` callback. Credo exchanges the external
one-time code, then immediately redirects to the Wallet's registered `redirect_uri`
with a separate Credo authorization code. The Wallet exchanges that code at the
matching issuer's `/token` endpoint and continues with the nonce and credential
requests. As OpenID4VCI 1.0 specifies, the Token Response carries no `c_nonce`: the
Wallet obtains one from the Nonce Endpoint.

The fake OAuth server is deliberately not an authentication or consent system. It has
one issuer-specific internal client, accepts only that issuer's exact callback URI,
requires S256 PKCE, and issues short-lived single-use codes. Authorization codes,
clients, and scopes are isolated between issuers. Its access token is consumed only
by Credo and is never accepted at the Credential Endpoint. Do not use this
auto-approval mechanism as a production authorization policy.

For a Pre-Authorized Code offer:

```sh
curl -X POST "$BASE_URL/sessions" \
  -H 'Content-Type: application/json' \
  -d '{
    "issuer_configuration_id":"eu-pid-device-bound",
    "flow":"pre_authorized_code",
    "credential_configuration_id":"urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required"
  }'
```

This offer contains the
`urn:ietf:params:oauth:grant-type:pre-authorized_code` grant. The Wallet exchanges the
pre-authorized code directly at the token endpoint, then calls the nonce and
credential endpoints.

Each issuer's `/credential` endpoint accepts exactly one proof type per request:

* A `.jwt-proof` configuration accepts `proofs.jwt`, containing one
  `openid4vci-proof+jwt` value signed by its public `header.jwk`. It does not
  require `header.key_attestation` and does not support the `attestation` proof type.
* A `.key-attestation-required` configuration accepts `proofs.jwt[0]` only when its
  `header.key_attestation` is a valid `key-attestation+jwt` that attests the
  proof-signing key. It also accepts `proofs.attestation[0]` containing one
  `key-attestation+jwt`; the issued credential is bound to the public keys in
  `attested_keys`.

Both forms require the current issuer nonce and `ES256`. Key-attestation signatures
and X.509 chains are verified through Credo-TS. This capture service accepts the last
certificate supplied in the attestation `x5c` chain as that chain's trust anchor; it
does not implement a production Wallet Provider trust list or the `kid` and
`trust_chain` attestation trust mechanisms, and does not resolve optional attestation
status information.

The wallet-facing pre-authorized and Authorization Code OpenID4VCI protocol paths are
owned by the Credo-TS issuer agent: credential offers, PAR, PKCE, authorization-code
and token issuance, DPoP, nonce and proof validation, holder binding, and SD-JWT VC or
MDOC signing. The narrowly scoped fake OAuth server only provides the chained,
auto-approved external authorization step. Express middleware records redacted
evidence.
Credential Request decryption and Credential Response encryption run on the issuer's Credo-TS
agent (its KMS and OpenID4VC JWE callbacks) but stay in the service's `/credential` route
rather than Credo's handler, so an FCAF `credential` response scenario edits the plaintext
response before it is encrypted, and only a response that is still a success is encrypted.
OpenID4VCI Authorization Details (`authorization_details` of type `openid_credential`) are
also handled by the service in front of Credo-TS, which authorizes by `scope` only: they are
validated at PAR and the token endpoint, returned with `credential_identifiers` in the Token
Response, and a `credential_identifier` is resolved back to its Credential Configuration. See
[Authorization Details](CAPTURE_WALLET_API.md#authorization-details).

For each session you can get different information:
* deeplink:
  ```sh
  curl "$BASE_URL/sessions/{sessionId}/deeplink"
  ```
* Normalized capture object:
  ```sh
  curl "$BASE_URL/sessions/{sessionId}"
  ```
* Event evidence for debugging or conformance records:
  ```sh
  curl "$BASE_URL/sessions/{sessionId}/events"
  ```
* Redacted HTTP evidence for every OpenID4VCI protocol request:
  ```sh
  curl "$BASE_URL/oid4vci/requests"
  ```
  Correlatable requests are also included under `raw.oid4vci_requests` in the
  normalized session capture; a request is attributed to its session when it arrives, so one
  Credo-TS rejects is still there. DPoP, pre-authorized-code, access-token, JWT proof,
  client-attestation, and other secret values are replaced with presence and length
  metadata, `header_counts` records how often each header field was sent, and `response`
  records the delivered status, media type, and body under the same redaction. The
  service-wide ledger retains the latest 1,000 requests. A session created with
  `"evidence_mode":"full"` (test-only, requires `FCAF_SCENARIOS_ENABLED=true`) keeps its own
  copy of that evidence unredacted, except for tokens, codes, `tx_code`, `code_verifier`, issued
  credentials, and the `Authorization`, `DPoP`, and cookie headers; the ledger stays redacted. See
  [FCAF ws_ap evidence](CAPTURE_WALLET_API.md#fcaf-ws_ap-evidence).
  `GET /sessions/{sessionId}/requests` combines that session's attributed requests with all
  unattributed ledger entries recorded since session creation. This lets a conformance consumer
  inspect unmatched 404s (for example, an issuer-metadata URL a Wallet derived from the engagement
  page) without treating their lack of a session ID as missing evidence. With `GUI_ENABLED=true`,
  `GET /ui/sessions/{sessionId}/engage` provides that minimal engagement page: only the delivered
  offer as a button and a QR code.
* Captured Wallet holder-binding JWKS after the Wallet has called `/credential` with a
  proof JWT `header.jwk` or a direct attestation `attested_keys` entry:
  ```sh
  curl "$BASE_URL/sessions/{sessionId}/jwks"
  ```
  If the JWKS is not ready, the service returns HTTP 409 with
  `wallet_jwks_not_observed`. Inspect the session object and event evidence for the
  rejected proof details.

#### Wallet-initiated issuance

A Wallet can also start issuance itself, without a Credential Offer (OpenID4VCI 1.0
Sections 3.4 and 5.1.2). It sends the same PAR to `/issuers/{issuerConfigurationId}/par`
with the `scope` of one Credential Configuration from the issuer metadata and no
`issuer_state`; there is no separate endpoint. The service accepts the request through
Credo-TS's `getDynamicIssuanceSession` callback, creates a capture session for it, and
chains authorization to the same issuer-specific test server, so the rest of the
authorization-code flow, with its PKCE, DPoP, and client attestation checks, is unchanged.

Only a scope matching exactly one Credential Configuration the issuer currently serves is
accepted. A scope matching none gets `400 invalid_scope` from Credo-TS; a request matching
several, through several scopes or a scope shared by several configurations, gets
`400 access_denied` rather than being narrowed to one. The capture session carries
`initiated_by: "wallet"`, the default claim values, and no Credential Offer. Its id is
the `session_id` of the PAR in `GET /oid4vci/requests`. If Credo-TS then refuses the PAR,
for example for a missing `code_challenge`, the session is discarded and the
request stays in the ledger unattributed. An imported Attestbook credential is pinned to
the active definition with generated values, as for an offer.

#### Wallet notifications

With `OID4VCI_NOTIFICATIONS_ENABLED=true`, every enabled Credential Issuer supports the
OpenID4VCI 1.0 Notification Endpoint (Section 11). Its metadata advertises its own
`notification_endpoint`, `{issuer identifier}/notification`, for example
`https://capture-wallet.credimi.io/issuers/eu-pid-device-bound/notification`; the unsigned,
signed, and OpenID Federation issuer metadata all carry it, and the Authorization Server metadata
does not. Off by default, there is no endpoint, metadata entry, or `notification_id`.

Every successful Credential Response then carries one `notification_id` covering all of its
`credentials`, a fresh random 256-bit base64url value. It is added before an encrypted response
is encrypted, so an encrypted response carries it too, and never to an error response. The id
becomes usable only once the successful response is sent: a response that fails afterwards, in
encryption or through an `issuance_response_scenario` with an error status, registers none. A
scenario that edits a successful response can remove or replace the delivered id; the id Credo
generated stays registered and is shown in the scenario's `original` evidence. Deferred issuance is
not offered, so no Deferred Credential Response carries one.

The Wallet reports what happened to those Credentials with `POST
/issuers/{issuerConfigurationId}/notification`, `application/json`, the access token it used at the
Credential endpoint, and a DPoP proof for the Notification Endpoint:

```sh
# ACCESS_TOKEN: the DPoP-bound token from /token. DPOP_PROOF: a DPoP proof signed by the same key,
# with htm "POST", htu "$ISSUER/notification", and ath the base64url SHA-256 of ACCESS_TOKEN, as
# dpopProof() in tests/support/keys.ts builds it.
ISSUER=https://capture-wallet.credimi.io/issuers/eu-pid-device-bound
curl -i -X POST "$ISSUER/notification" \
  -H "Authorization: DPoP $ACCESS_TOKEN" \
  -H "DPoP: $DPOP_PROOF" \
  -H "Content-Type: application/json" \
  -d '{"notification_id":"<notification_id from the Credential Response>","event":"credential_accepted"}'
```

`event` is exactly one of `credential_accepted` (the Credentials were stored, with or without user
action), `credential_deleted` (issuance failed because of a user action), or `credential_failure`
(any other failure, including a batch only partly stored). An optional `event_description` may
use only the characters `%x20-21 / %x23-5B / %x5D-7E`. Unknown parameters are ignored.

The access token and DPoP proof are verified by Credo-TS's resource server exactly as at the
Credential endpoint: token signature, issuer, audience and expiry, and the proof's key binding,
method, target URI, and access token hash. A proof is required. The `notification_id` must have
been delivered by the same issuer to the issuance session the token belongs to.

| Outcome | Response |
| --- | --- |
| Processed, including an identical repeat | `204 No Content` |
| Missing, invalid, or expired access token; missing or invalid DPoP proof | `401` with an RFC 6750 `WWW-Authenticate` challenge |
| Body not JSON, a required parameter missing or invalid | `400 {"error":"invalid_notification_request"}` |
| Unknown id, or one of another issuer or issuance session | `400 {"error":"invalid_notification_id"}` |
| Unknown or disabled issuer | `404 issuer_not_found` |

Accepted notifications appear in the issuance session: `notifications[]` holds each delivered id
with `credential_configuration_id`, `credential_count`, and its `received` reports, and the events
`notification_issued` and `notification_received` are in `GET /sessions/{sessionId}/events`. An
identical repeat (same `event` and `event_description`) only increments `received_count` and
`last_received_at`; a different report is appended, so history is never overwritten. The
requests themselves are in the session's `raw.oid4vci_requests` under the usual redaction. The
session page shows the reports as `wallet_notification`. Ids are kept with their in-memory
session, and a token only verifies until it expires, after `access_token_ttl_seconds`.

A report is what the Wallet said, not proof of where a Credential is: `credential_accepted` does not
show it is still stored, and the absence of a notification is not a failure, since Wallets need
not send one. Notifications only record evidence; they never revoke, retry, or change anything.

### 🛂 OpenID4VP Presentation Flow

> [!IMPORTANT]
> BASE_URL is the `--services-base-url` you set during the setup, to use our hosted services use `https://capture-wallet.credimi.io`

Create a presentation session:
```sh
curl -X POST "$BASE_URL/openid4vp/sessions" \
  -H 'Content-Type: application/json' \
  -d '{
    "request_uri_method":"post",
    "request_delivery":"by_reference",
    "response_type":"vp_token",
    "response_mode":"direct_post.jwt",
    "presentation_request": {
      "nonce": "external-nonce",
      "dcql_query": {
        "credentials": [
          {
            "id": "credential",
            "format": "mso_mdoc",
            "meta": {
              "doctype_value": [
                "eu.europa.ec.eudi.pid.1"
              ]
            },
            "claims": [
              {
                "path": [
                  "eu.europa.ec.eudi.pid.1",
                  "family_name"
                ]
              }
            ]
          }
        ]
      }
    }
  }'
```
Where:
* `request_uri_method` defaults to `get`. OpenID4VP defines case-sensitive `get` and `post`; any supplied string is preserved in a by-reference deeplink only for wallet negative tests, allowing deliberately malformed requests.
* `client_id_scheme` can be `x509_hash` (default), `x509_san_dns`, `decentralized_identifier`, `verifier_attestation`, or `redirect_uri`. `x509_san_dns` uses the verifier certificate and its DNS SAN. `decentralized_identifier` uses the verifier's `did:web` document at `/openid4vp/did.json`. `verifier_attestation` signs with the same request key but publishes no certificate, carrying instead a Verifier Attestation JWT in the request object's `jwt` JOSE header. `redirect_uri` creates an unsigned request and therefore requires `request_delivery: "plain"`.
* With [OpenID Federation](#openid-federation-issuers-and-verifier) enabled, `client_id_scheme: "openid_federation"` signs a `by_reference` or `by_value` request for `direct_post` or `direct_post.jwt`. Select it under **Advanced → Client Identifier prefix** or send it to `POST /openid4vp/sessions`.

#### Verifier attestations

With `client_id_scheme: "verifier_attestation"`, the Client Identifier is `verifier_attestation:<subject>` and the attestation JWT in the `jwt` header binds three things a Wallet checks separately: its `sub` equals the Client Identifier after the prefix, its `cnf.jwk` is the key that signed the request object, and its `iss` names the attestation issuer. The issuer is a fixture key generated beside the other verifier material, and its public key is served at `/openid4vp/verifier-attestation-issuer/jwks.json` so an operator can configure a Wallet to trust it. By default the attestation carries no `redirect_uris` claim, which is the case where a Wallet must not enforce a redirect URI match.

The optional `verifier_attestation` object changes the attestation content, one binding at a time:

| Member | Effect |
| --- | --- |
| `subject` | Attestation `sub`. The Client Identifier keeps the real subject, so the two disagree. |
| `issuer` | Attestation `iss`, for an issuer outside the Wallet's trusted list. |
| `redirect_uris` | Adds the `redirect_uris` claim, matching or not matching the request's redirect URI. An entry equal to the literal `{{response_uri}}` is replaced with the session's own `response_uri` at session creation; it is refused for the DC API response modes, which have no `response_uri`. |
| `claims` | Additional attestation claims, merged last. |
| `signature: "corrupt"` | Breaks the attestation signature, leaving the request object validly signed. Requires `FCAF_SCENARIOS_ENABLED`. |

The content actually signed, with `{{response_uri}}` resolved, is recorded in the session capture as `verifier_attestation`.

The request is signed with the verifier key but needs no particular Subject Alternative Name in the verifier certificate: the certificate is never delivered under this prefix. Credo-TS has no Section 5.10 signer and creates its internal copy of the request under `x509_hash`; the service then replaces the Client Identifier and signs the delivered request itself, so the prefix Credo used never reaches the Wallet.

#### Verifier info attestations

`verifier_info` is delivered exactly as supplied. OpenID4VP Section 5.11 leaves the format and semantics of these attestations to ecosystems and profiles — in the EUDI ecosystem the concrete type is the Relying Party Registration Certificate — so this service signs none of its own and delivers what the caller provides.

A key-bound attestation has to bind its proof of possession to the request's `nonce` and `client_id`, both of which a caller can fix in advance:

1. `GET /openid4vp/client-identifiers` returns the Client Identifier this verifier presents under each prefix.
2. Choose the `nonce` and sign the attestation and its proof of possession over that `nonce` and the Client Identifier, in the structure the profile under test defines.
3. Create the session with the same `nonce` and the whole `verifier_info` array:

```json
{"presentation_request": {"nonce": "<chosen nonce>", "verifier_info": [{"format": "jwt", "data": "<attestation>", "proof_of_possession": "<proof over nonce and client_id>"}]}}
```

Omitting the `nonce` or the `client_id` from the proof, breaking either signature, or declaring a format no profile defines are all differences in what the caller signs, so each is a change to that payload rather than a control on this service.

Two related cases need nothing new: a request object signed with a key that does not match `cnf` is `request_behavior: {"signing_key": "unrelated"}`, and a missing attestation is `request_mutation` unsetting `/jwt` in the request object header.
* `request_delivery` can be `by_reference`, `by_value`, `plain`, or `multisigned`, default is `by_reference`. `plain` puts URL-encoded Authorization Request parameters directly in the deeplink, without `request` or `request_uri`; it cannot be combined with `request_uri_method`. `multisigned` is valid only for the DC API response modes; see [Digital Credentials API presentation](#digital-credentials-api-presentation).
* With `request_uri_method: post`, a Wallet whose `wallet_metadata` carries `jwks` receives the signed Request Object encrypted as a Nested JWT (`alg: ECDH-ES`, `cty: JWT`) to the first public EC or X25519 key usable for ECDH-ES. OpenID4VP 1.0 Section 5.10 names only `jwks` for Request Object encryption, so the algorithms are negotiated in a fixed order chosen by the maintainers: `request_object_encryption_enc_values_supported` (the RFC 8414 Wallet Metadata member) if present, otherwise `authorization_encryption_enc_values_supported`, otherwise `A128GCM`; from the list present, the first value the Wallet lists that is one of `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, and `A256CBC-HS512` is used. `alg` follows the same order, and whichever of `request_object_encryption_alg_values_supported` and `authorization_encryption_alg_values_supported` is present must include `ECDH-ES`. Which list each value came from is recorded as `alg_source` and `enc_source` (`request_object`, `authorization_encryption`, or `default`) in the `vp_request_object_encrypted` event and in the capture's `request_object_encryption`. When the Wallet's requirement cannot be met the Request URI answers `400 {"error":"invalid_request"}` and records `vp_request_object_encryption_unsupported`. The served JWE is kept in `raw.authorization_request_jwe` and the enclosed signed JWT in `raw.authorization_request_jwt`.
* `response_type` can be `vp_token` or `vp_token id_token` or `code`, but during presentation verification only `vp_token` is supported, default is `vp_token`
* `response_mode` selects the presentation flow. `direct_post` and `direct_post.jwt` are the redirect-based flows, default is `direct_post.jwt`. `dc_api` and `dc_api.jwt` present over the W3C Digital Credentials API instead; see [Digital Credentials API presentation](#digital-credentials-api-presentation).
* `dcql_query` may be `null` to omit the parameter entirely from the wallet-facing Authorization Request. The default query remains only in Credo's internal verifier session.

* `require_cryptographic_holder_binding` belongs to an individual credential query in `dcql_query`,
  not at the request top level. It is delivered unchanged in the signed query; `false` requests an
  unbound presentation only where the Wallet and credential format permit one.
* `state` may be `null` to omit the parameter from the Authorization Request; any other value is rejected with `invalid_state`. The Verifier then stops expecting `state` in the response. OpenID4VP Section 5.3 makes `state` mandatory when any credential entry sets `require_cryptographic_holder_binding: false` outside the DC API. Such a request can still be created, but its response is captured as `presentation_invalid` with a Section 5.3 error. DC API requests never carry `state`.
* `client_metadata` may be an object whose members override the generated verifier metadata, or `null` to omit the parameter. **With `openid_federation`, the Wallet ignores this parameter and uses the Trust Chain instead**, so even `direct_post.jwt` permits `null`. Otherwise, a supplied member wins, an omitted member keeps its generated value, and a member set to `null` is dropped. The merge is one level deep, so supplying `jwks` replaces the whole key set. Narrow the advertised response encryption with `"client_metadata": {"encrypted_response_enc_values_supported": ["A128GCM"]}` to give the Wallet a single JWE `enc` choice; the generated `jwks` and `vp_formats_supported` are preserved, so the service still decrypts. For non-federated `direct_post.jwt` the merged metadata must keep the session's generated encryption public key, compared by RFC 7638 thumbprint so `alg`, `use`, and `kid` may be altered or omitted. That key is minted inside the same call that returns it, so omit `jwks` to keep it.
* `allow_undecryptable_response` is a test-only flag. With `true` the service publishes a `jwks` that is not the verifier's encryption key, which is what wallet response-encryption negative tests need: a JWK without `alg`, with an `alg` other than `ECDH-ES`, `"jwks": null` to advertise no key at all, or a static key reused across sessions. The service can then no longer decrypt a response, and a wallet that answers anyway is captured as a decryption failure. It requires a `client_metadata` object. Any `direct_post.jwt` request sent without the verifier encryption key records a `vp_undecryptable_response_allowed` event.
* `request_mutation` is a test-only object that deliberately edits the wallet-facing Authorization Request. It is refused unless the deployment sets `FCAF_SCENARIOS_ENABLED=true`. See [Deliberate request mutations](#deliberate-request-mutations).
* `request_behavior` is a test-only object selecting a request-delivery behaviour that is not a payload value, currently `{"signature":"corrupt"}`. It is refused unless the deployment sets `FCAF_SCENARIOS_ENABLED=true`.
* `redirect_uri` is an optional absolute URI returned to the Wallet after a successful presentation. The service appends a fresh 128-bit `response_code` parameter to it. It is not included in the `direct_post` or `direct_post.jwt` Authorization Request. Use `{{base_url}}/openid4vp/redirect`, or its equivalent concrete service URI, to create a service-hosted confirmation page; it displays the received `response_code` for both valid and invalid visits, and a valid visit is recorded in the VP session capture.

An OpenID4VP `direct_post` or `direct_post.jwt` Wallet Authorization Error Response, such as `invalid_request` for a malformed request, is captured as `presentation_invalid` and acknowledged with `200`, `Cache-Control: no-store`, and `{}` as Section 8.2 requires. Under `direct_post.jwt` a Wallet unable to encrypt may send the error unencrypted (Section 8.3.1); a VP Token must still be encrypted. A failed VP Token submission still returns the normal `400` verification error.
* `scheme` is the complete custom URL-scheme prefix for the deeplink (for example, `eudi-wallet://`); it defaults to `openid4vp://`

Optional `scopes`, `transaction_data`, and `verifier_info` values can be supplied at the top level or within `presentation_request`. `scopes` accepts a string or an array of strings and is emitted as the standard space-delimited `scope` authorization-request parameter.

OpenID4VP Section 5.1 lets a request carry a `scope` value representing a DCQL Query instead of the query itself. Combine `scopes` with `dcql_query: null` to send one:

```json
{"scopes": "eu.europa.ec.eudi.pid.1", "presentation_request": {"dcql_query": null}}
```

The scope value is the caller's to choose, because it is resolved by the Wallet's profile rather than by anything the Verifier sends; this service does not define scope values of its own, since an invented one would be recognised by no Wallet. The query is omitted from the wallet-facing request only: the Verifier keeps its query and matches the Authorization Response against it, so a presentation returned for a scope-only request is still verified. `session.authorization_request` shows the query the Verifier kept and `raw.authorization_request_delivered` shows the request the Wallet received without it. Sending `scopes` together with a `dcql_query` delivers both, which is the conflicting-parameter case a Wallet is expected to reject. `verifier_info` is included unchanged in the signed request object.

`transaction_data` is an array whose entries OpenID4VP Section 5.1 carries as base64url-encoded JSON strings. An entry supplied as an object is encoded, so a caller writes the entry it wants a Wallet to read:

```json
{"transaction_data": [{"type": "qes_authorization", "credential_ids": ["query_0"], "transaction_data_hashes_alg": ["sha-256"]}]}
```

Each decoded SD-JWT VC presentation records `digest_algorithm`, the credential's `_sd_alg` defaulted to `sha-256` when the issuer omitted it. That is the digest algorithm a Wallet had to support to present the credential at all, and it does not appear among the disclosed claims. A Verifier that wants to use a hash function other than SHA-256 without advertising it declares one in a transaction data entry's `transaction_data_hashes_alg`.

When a Wallet presents, `checks.transaction_data_verified` records the Section 8.4 binding: `true` when the presentation was accepted, `false` when it was rejected with `invalid_transaction_data`, and `null` when the request sent no transaction data or the presentation failed for an unrelated reason. Credo-TS performs the check against the request object this service signed, so a Wallet must return a hash of each base64url-encoded entry that applies to the Credential it presents, computed with an algorithm that entry offered.

Any other entry, a string included, is delivered exactly as supplied, so an entry that is deliberately not decodable stays expressible. The array itself is never rewritten: a `transaction_data` value that is not an array is passed through untouched, and a [request mutation](#deliberate-request-mutations) on `/transaction_data` replaces the whole parameter after encoding. This matters for the conformance tests that expect `invalid_transaction_data`: each of those defects — an unknown field, a field of the wrong type, an invalid value, a missing required field, mismatched `credential_ids` — lives inside an entry the Wallet must still be able to decode.

`scheme`, `request_uri_method`, `client_id_scheme`, `request_delivery`, `response_mode`, `client_metadata`, `allow_undecryptable_response`, and `redirect_uri` are top-level parameters only. They configure how the service builds, signs, and delivers the request rather than being request-object claims, so they are ignored when nested inside `presentation_request`. `redirect_uri` is returned only in a successful direct-post response, after the service adds its fresh response-code URI. Supplying `client_metadata` inside `presentation_request` leaves the generated verifier metadata in place; the service does not report an error.

A successful response returns HTTP 201 and includes:

```json
{
  "session_id": "...",
  "request_delivery": "by_reference",
  "request_uri": "$BASE_URL/openid4vp/sessions/.../request",
  "request_uri_method": "post",
  "response_mode": "direct_post.jwt",
  "scheme": "openid4vp://",
  "response_uri": "$BASE_URL/openid4vp/sessions/.../response",
  "deeplink": "openid4vp://...",
  "authorization_request": {
    "client_id": "x509_hash:...",
    "aud": "https://self-issued.me/v2",
    "response_type": "vp_token",
    "response_mode": "direct_post.jwt",
    "state": "..."
  },
  "status": "created"
}
```

The QR deeplink contains `client_id=x509_hash:...` and `request_uri=...`. The request URI returns a signed `application/oauth-authz-req+jwt` request object with `aud=https://self-issued.me/v2` and the verifier certificate in the JWS `x5c` header. By default the verifier uses `direct_post.jwt`, advertises an ephemeral JARM encryption key in `client_metadata.jwks`, captures the posted encrypted response, and stores the decrypted response in the session raw data after validation. Pass `"response_mode":"direct_post"` when creating a session if you need plaintext capture.

In this case for each session you can get:
* deeplink:
  ```sh
  curl "$BASE_URL/openid4vp/sessions/{sessionId}/deeplink"
  ```
* Normalized capture object:
  ```sh
  curl "$BASE_URL/openid4vp/sessions/{sessionId}"
  ```
* Event evidence for debugging or conformance records:
  ```sh
  curl "$BASE_URL/openid4vp/sessions/{sessionId}/events"
  ```

#### Deliberate request mutations

FCAF negative tests need Authorization Requests that are missing a parameter, carry a wrong value,
or contradict themselves. `request_mutation` expresses those variations as data, so a new test
needs no change to this service. It is refused with `request_mutation_not_enabled` unless the
deployment sets `FCAF_SCENARIOS_ENABLED=true`.

```sh
curl -X POST "$BASE_URL/openid4vp/sessions" \
  -H 'Content-Type: application/json' \
  -d '{
    "request_mutation": {
      "request_object": { "unset": ["/response_uri"], "set": { "/state": null } },
      "request_object_header": { "set": { "/typ": "jwt" } },
      "outer_request": { "set": { "/client_id": "x509_hash:other" } }
    }
  }'
```

Three targets are addressed separately, so a test can make the outer Authorization Request
disagree with the signed Request Object:

| Target | What it edits |
| --- | --- |
| `request_object` | The signed Request Object payload. |
| `request_object_header` | The Request Object JOSE header, for example a missing or wrong `typ`. |
| `outer_request` | The deeplink query parameters, or the DC API `data` member. |

Members are addressed by [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901) JSON Pointer, not by a
dotted path, because protocol object keys contain dots and plus signs — the mdoc namespace
`eu.europa.ec.eudi.pid.1` and the credential format `dc+sd-jwt` are both keys. `set` writes a value
of any JSON type, including `null` and a deliberately wrong type; `unset` removes the member
entirely, which is a different wire outcome from `null`. Writes are applied before removals.

A mutation never moves the verifier's own expectations. The request the service generated stays in
`authorization_request` and is what presentation verification uses; the mutated copy is recorded in
`raw.authorization_request_delivered`, the delivered outer parameters in
`raw.outer_request_delivered`, and the applied pointers in a `vp_request_mutation_applied` event.
So a Wallet that answers with the original nonce still verifies even when the Request Object it
received advertised a different one. Set `verification_applies` to record whether the caller
expected verification to succeed; it is captured as evidence and never enforced.

Some variations are not payload values and therefore cannot be a pointer edit. Those are selected
by name through `request_behavior`, which is gated by the same flag and recorded in the capture
alongside a `vp_request_behavior_applied` event:

```sh
curl -X POST "$BASE_URL/openid4vp/sessions" \
  -H 'Content-Type: application/json' \
  -d '{"request_behavior":{"signature":"corrupt"}}'
```

`{"signature":"corrupt"}` delivers a Request Object whose signature does not verify. The request is
signed by the normal Credo path first and the signature value is then invalidated, so the JWS stays
well formed and a Wallet rejects it on the signature rather than on the encoding. The invalid
signature is what the Wallet receives from both `request_uri` retrieval and a `by_value` deeplink,
including after a `wallet_nonce` re-sign, while the verifier keeps the valid request it generated.
It requires a signed request, so it is refused with the `redirect_uri` client identifier prefix.

`{"signing_key":"unrelated"}` signs the Request Object with a key that is not the one bound to the
advertised client identifier, leaving the certificate in `x5c` and the DID document untouched, so
the key-to-identifier mismatch is the only defect.

`{"certificate_chain":"…"}` presents a different X.509 chain in `x5c`. The certificates are
generated through the same Credo X.509 path the service uses for its own material, the request is
signed by that chain's leaf key, and the `x509_hash` Client Identifier is recomputed from the new
leaf — so the chain is the only defect rather than also disagreeing with the identifier. It
requires the `x509_hash` prefix.

| `certificate_chain` | `x5c` |
| --- | --- |
| `unrelated_self_signed` | One self-signed leaf for `unrelated-verifier.invalid` |
| `untrusted_root` | `[leaf, root]` where the root is a generated CA no wallet trusts |
| `incomplete_chain` | `[leaf]` only, whose issuing CA is absent from the chain |
| `with_trust_anchor` | `[deployed verifier certificate, configured CA certificate]` |

Because the delivered Client Identifier changes, a wallet that answers anyway produces a
presentation bound to it, which then fails audience verification. That is expected: these are
negative scenarios in which no presentation should arrive.

`with_trust_anchor` generates nothing. It delivers the deployed verifier certificate followed by
the CA certificate the operator placed at `data/verifier/verifier-ca-certificate.pem`, signed by
the normal verifier key. This is still a negative scenario: `WS_RP_SM_RpIntegrity__025` expects a
Wallet to reject a request whose `x5c` contains the trust anchor. The leaf is unchanged, so the
`x509_hash` Client Identifier is too; the anchor's presence is the only defect, and a presentation
a Wallet sends anyway still verifies. To keep it the only defect, the CA must have issued the
deployed certificate: Credo's X.509 chain validation (signature, validity, basic constraints, key
usage) checks this at session creation. A missing file is refused with
`verifier_ca_certificate_not_configured`; a file that does not parse or does not validate the
deployed certificate with `verifier_ca_certificate_invalid`, whose `error_description` gives the
reason.

`{"wallet_nonce":"mismatch"}` and `{"wallet_nonce":"omit"}` change how the POST Request URI flow
answers the `wallet_nonce` the Wallet supplied: `mismatch` returns a fresh unrelated value and
`omit` leaves the parameter out. `echo` is the normal behaviour and the default. The received and
returned values are both recorded in the `vp_request_retrieved` event, so an assertion can show
which one the Wallet acted on. Answering a `wallet_nonce` re-signs the Request Object, which
otherwise stays the one originally delivered: same signer and Client Identifier, same mutations,
and same withheld `dcql_query`.

`{"request_object_encryption":"none"}` serves the signed Request Object unencrypted even when the
Wallet's POST Request URI `wallet_metadata` asks for encryption, recorded as a
`vp_request_object_encryption_skipped` event.

`{"request_uri_response":{"status":404,"content_type":"text/plain","body":"..."}}` serves the
Request URI with a deliberately wrong retrieval response. Every member is optional and defaults to
the normal one. The signed Request Object is still generated and kept in
`raw.authorization_request_jwt`; what the endpoint actually returned is recorded in
`raw.request_uri_response_http`.

#### Verifier response scenarios

Some tests turn on what the verifier answers after the Wallet submits its Authorization Response.
`response_scenario` controls that response and is gated by the same `FCAF_SCENARIOS_ENABLED` flag:

```sh
curl -X POST "$BASE_URL/openid4vp/sessions" \
  -H 'Content-Type: application/json' \
  -d '{"response_scenario":{"status":400,"extra_parameters":{"error":"invalid_request"}}}'
```

`status`, `content_type`, and `body` replace the delivered status, media type, and body;
`extra_parameters` are merged into the normal JSON body, which is how an unrecognised response
parameter or an error member is added. Every member is optional.

The scenario applies at the HTTP boundary only. The recorded verification result, the session
status, and `checks` are unaffected, so a test-selected `400` never marks a valid presentation
invalid and a test-selected `200` never marks an invalid one verified. The response actually
delivered is recorded in `raw.presentation_response_verifier_http`, and the selection in
`response_scenario` with a `vp_response_scenario_selected` event.

#### Digital Credentials API presentation

`"response_mode": "dc_api.jwt"` (encrypted response) or `"dc_api"` (unencrypted) present over the
W3C Digital Credentials API, as defined in OpenID4VP 1.0 Appendix A. No new transport parameter
exists: the response mode alone selects the flow.

A DC API session carries no `request_uri`, `response_uri`, `request_uri_method`, `scheme`, or
`state`, so those members are absent from the 201 response. `request_delivery` keeps its meaning
but now decides how the request reaches the browser: `by_value` (the default for DC API) produces a
signed Request Object, `plain` produces unsigned request parameters, and `by_reference` is
rejected. The `redirect_uri` client identifier prefix is also rejected, because a signed DC API
request requires a `client_id`.

```sh
curl -X POST "$BASE_URL/openid4vp/sessions" \
  -H 'Content-Type: application/json' \
  -d '{"response_mode":"dc_api.jwt"}'
```

```json
{
  "session_id": "sess_123",
  "request_delivery": "by_value",
  "response_mode": "dc_api.jwt",
  "deeplink": "https://capture-wallet.credimi.io/ui/openid4vp/sessions/sess_123/dc_api_presentation",
  "dc_api_request": {
    "protocol": "openid4vp-v1-signed",
    "data": { "request": "eyJhbGciOiJFUzI1NiIsInR5cCI6Im9hdXRoLWF1dGh6LXJlcStqd3QiLC..." }
  },
  "authorization_request": {
    "client_id": "x509_hash:...",
    "response_type": "vp_token",
    "response_mode": "dc_api.jwt",
    "expected_origins": ["https://capture-wallet.credimi.io"]
  },
  "status": "created"
}
```

For `plain` request delivery the protocol is `openid4vp-v1-unsigned` and `data` holds the
Authorization Request parameters themselves, without `client_id` or `expected_origins`.

`multisigned` request delivery (DC API only) produces an `openid4vp-v1-multisigned` request
(OpenID4VP Appendix A.3.2.2): `data.request` is a JWS JSON Serialization object whose `payload`
omits `client_id` and whose two `signatures` carry it in their protected headers, one signed by the
`x509_hash` verifier certificate key (`x5c`) and one by the `decentralized_identifier` did:web key
(`kid`). It is rejected outside the DC API response modes
(`multisigned_request_delivery_requires_dc_api`), with a `client_id_scheme` other than `x509_hash`,
with `verifier_info` (which Appendix A.3.2.2 binds to a single signature), and with
signature-altering request behaviours.

`deeplink` keeps its name and type for compatibility, but for DC API it is **not** a wallet
deeplink: it is the HTTPS URL of this service's presentation page,
`/ui/openid4vp/sessions/{sessionId}/dc_api_presentation`, built from the configured public base
URL. The operator UI renders the same QR code for it. Scanning that code with the phone's camera
opens the page in a browser; the wallet is invoked only when the End-User presses **Present
credential** there, because the browser API requires user activation. The page then forwards the
wallet's Authorization Response to `POST /openid4vp/sessions/{sessionId}/response`, which needs no
`state` for DC API.

An invocation that returns no Authorization Response is reported to
`POST /openid4vp/sessions/{sessionId}/dc_api_invocation` and captured under `dc_api.invocation`
with the outcome, the `DOMException` name and message, whether a response object came back at all,
and whether it contained a `vp_token`. This is the evidence a HAIP wallet leaves when it refuses
the unencrypted `dc_api` response mode, and it is kept distinct from a verification failure over a
real response. A wallet refusal and an End-User cancellation are not distinguishable through the
browser API, so the `rejected` outcome records what the browser reported without asserting which
of the two happened; deciding that remains an operator judgement.

DC API verification is origin-bound rather than `client_id`-bound: the expected SD-JWT VC Key
Binding JWT audience is `origin:<origin>` and the mdoc session transcript uses the
`OpenID4VPDCAPIHandover` over the bare origin, the request nonce, and — for `dc_api.jwt` only —
the thumbprint of the verifier's response-encryption key. The origin comes from trusted
configuration, never from a request header or a JSON body member; a submission whose browser
`Origin` header disagrees with it is refused with HTTP 403.

A DC API presentation window lasts 10 minutes. Once a session holds a presentation, a further
submission is refused with HTTP 409 and the original capture is kept; after the window closes the
page stops offering the button and a submission is refused with HTTP 400. Redirect sessions are
unaffected and still record repeated wallet submissions as evidence.

Two deployment constraints bound this flow: the Digital Credentials API is only available in a
secure context, so `public_base_url` must be HTTPS for anything but local testing, and in-app
browsers, webviews, and iOS Safari do not expose `navigator.credentials.get({ digital: ... })`.
The presentation page is served by the operator UI, so it requires `GUI_ENABLED` to be true.

### 🧩 Attestbook-defined credentials (experimental)

The opt-in `attestbook-experimental` issuer subscribes to one
[Attestbook](https://github.com/ForkbombEu/credimi-attestbook) rulebook and issues the SD-JWT VC
credential types its published versions define, without a restart. Attestbook supplies the
credential *definitions*; this service keeps the claim values, signing keys, proof policy and the
OpenID4VCI execution, all through the existing Credo-TS issuer. The PID issuers are untouched.

**Setup.** `pnpm capture-services init` provisions material for this issuer too, so enabling it
needs no further initialization. Set `ATTESTBOOK_ENABLED=true`, `ATTESTBOOK_BASE_URL` and
`ATTESTBOOK_RULEBOOK_ID` (see [Configuration](#️-configuration)). Like `eu-pid-device-bound`, the
issuer requires key attestation: it advertises `jwt` and `attestation` proofs, both with
`key_attestations_required`, which is what EUDI Wallets following the ETSI profile accept. It
serves imported credentials only: until a rulebook version has been activated it advertises an
empty `credential_configurations_supported`.

**One-time subscription.** With the service deployed at `PUBLIC_BASE_URL`:

```sh
# 1. Register the callback ${PUBLIC_BASE_URL}/integrations/attestbook/webhook. Attestbook
#    returns managementToken and webhookSecret exactly once; --output writes them to a new
#    0600 file instead of stdout.
pnpm capture-services attestbook-subscribe --output ./attestbook-subscription.json
# 2. Configure ATTESTBOOK_WEBHOOK_SECRET=<webhookSecret> and restart the service.
# 3. Have Attestbook send the verification challenge; the service answers it.
ATTESTBOOK_MANAGEMENT_TOKEN=<managementToken> \
  pnpm capture-services attestbook-verify --subscription-id <id>
# 4. Confirm the subscription is active.
ATTESTBOOK_MANAGEMENT_TOKEN=<managementToken> \
  pnpm capture-services attestbook-subscription --subscription-id <id>
```

Keep the management token in deployment secrets; the service never needs it. Registration is
never repeated at startup. For a Coolify deployment whose public URL changed,
`scripts/attestbook-resubscribe.sh` runs the same steps through the Attestbook and Coolify APIs
(see its header for the required variables); each run creates a new subscription. Attestbook's
own `SUBSCRIPTION_WEBHOOK_SIGNING_KEY` is a different value from the per-subscription
`webhookSecret`.

**Synchronization.** A `rulebook.published` webhook is verified (HMAC-SHA-256 over
`attestbook.webhook-signing-input@1`, compared in constant time; timestamp within 300 seconds;
header and body event id agree; configured rulebook only), recorded atomically under
`data/attestbook/state.json` with its exact body, and acknowledged with `202` before any download.
Duplicates answer `200`. The service then reconciles against the authoritative public event feed
and activates its latest publication only, so a late or older notification never downgrades.
Activation requires, in order: the exported bytes match the published SHA-256 digest; the schema
references match those frozen in the bytes; every schema document matches its digest and SRI pin;
the rulebook compiles; synthetic values can be generated for each credential; and a dry-run Credo-TS signature
succeeds. The Credo-TS issuer record, its metadata and the chained OAuth scope mapping are then
updated together and read back; any failure restores the last-known-good catalogue. At startup the
persisted catalogue is restored without contacting Attestbook, then the feed is read to catch up on
missed publications. There is no polling; a failed download of an accepted notification is retried
with bounded backoff.

**Supported definitions.** An attestation type is imported once per format its `supportedFormats`
lists among `dc+sd-jwt` and `mso_mdoc`; a type with neither is skipped with an informational
diagnostic. It needs `bindingType: "key"` and, per imported format, exactly one JSON Schema 2020-12
reference with that `formatIdentifier`. For `dc+sd-jwt` the schema root's members are the claims.
For `mso_mdoc` they are the namespaces (ISO/IEC 18013-5): every root member is an object schema
whose members are that namespace's data elements, e.g. `{"org.iso.18013.5.1": {"type": "object",
"properties": {"family_name": …}}}`; a root that lists data elements directly is rejected. Claims
are `string`, `integer`, `number` or `boolean` values (with `enum`, `const`, `minLength`,
`maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`), nested objects
(`properties`, `required`, a boolean `additionalProperties`, `minProperties`) and arrays (one
`items` schema, `minItems`, `maxItems`), at most five path segments below the root or namespace;
`title` and `description` are allowed everywhere. A claim's `type` may be an array: scalar types may be
combined (each bound constrains only values of its own type), and any one type may be combined
with `"null"`; `object` and `array` cannot be combined with other types. A claim with a `const`
or `enum` of scalar values may omit `type`: the values fix it (`"issuing_country": {"const":
"IT"}`). A string may carry `format: "date"` (RFC 3339 full-date), `format: "date-time"` or
`contentEncoding: "base64"` (optionally with `contentMediaType`). In an mdoc these are encoded as the
ISO/IEC 18013-5 CBOR types `full-date` (tag 1004), `tdate` (tag 0) and `bstr`; every other string is a
`tstr`. In an SD-JWT VC they stay JSON strings. Other `format` values, `pattern`,
`$ref`, combinators, tuple `items`, Type Metadata `extends`, and claims named after protocol
members (`iss`, `sub`, `iat`, `nbf`, `exp`, `cnf`, `status` at the top level, `_sd…` and `...`
anywhere) are rejected. Every SD-JWT VC object member and every array
element is individually selectively disclosable unless Type Metadata says `sd: "never"` for its
path (use `null` for "every element", e.g. `["degrees", null, "level"]`); an mdoc discloses each
data element as a whole, and Type Metadata does not apply to it. Schema documents must be
hosted by the trusted Attestbook origin, or come from an `ATTESTBOOK_ALLOWED_SCHEMA_ORIGINS`
origin with an SRI pin. Any error rejects the whole publication.

**Credential type.** A top-level `vct` property (SD-JWT VC) or `docType` property (mdoc, beside the
namespaces) describes the credential type, not a claim: it must be a non-nullable `string`, and its
`const` (or one-value `enum`) is the issued `vct` or doctype (`vct_source` / `doctype_source:
"json_schema"`). It is never generated or disclosed as a claim. Without a pinned value the type is
derived from the attestation name (`"attestation_name"`): `urn:attestbook:<slug>`, where the slug is
the name in lowercase ASCII with diacritics dropped and every other run of characters turned into
`-` (`Membership Card` → `urn:attestbook:membership-card`). The credential configuration id and
OAuth scope are always that identifier with the format appended: `urn:attestbook:<slug>:sd_jwt` or
`urn:attestbook:<slug>:mso_mdoc`. The suffix avoids `+`, which form encoding reads as a space. They
are the same across rulebook versions and change if the attestation is renamed. They do not include
the rulebook, so two rulebooks with alike-named types share them. The issued type must satisfy the
schema's `vct` or `docType` constraints. An optional SD-JWT VC Type Metadata reference may refine
display names and disclosure, but its `vct` must equal the issued one or the publication is
rejected. Two types of one rulebook with the same `vct`, the same doctype, or names that slug alike
are rejected. The display name advertised in issuer metadata is the Type Metadata name (SD-JWT VC
only) or the attestation name, followed by the format, so the two formats of one type are told
apart: `Italian PID (SD-JWT VC)`, `Italian PID (MDOC)`.

**Claim values.** A schema constrains claims; it does not supply identity data. Every session
gets synthetic values generated with [faker-js](https://fakerjs.dev), seeded by the session id, for
every claim, optional ones included. Values follow the claim name where it suggests a kind of
data (`given_name`, `email`, `birthdate`, `country`, `locality`, …) and always satisfy the schema:
`const`, a random `enum` member, string lengths, numeric bounds, array sizes, RFC 3339 dates (past,
or future for an expiry) and base64 content (the sample JPEG portrait for `image/jpeg`). The session
records them in their JSON form with the generator version, seed and reference date
(`generated_claims`, one object per namespace for an mdoc), which regenerate them exactly. A schema
whose constraints no value can meet is rejected at activation.
`fixture_id`, `status_list_enabled`, `status_reference` and `document_number` are refused for
imported credentials.

**Inspecting and recovering.** `GET /issuers` lists the active imported ids. Each credential's
configuration id and OAuth scope are derived from its attestation name and format
(`urn:attestbook:membership-card:sd_jwt`), so they stay the same across versions and only the active
version is advertised. The verifier page requests an imported credential by its `vct` or doctype;
for an mdoc its DCQL claims are the `[namespace, data element]` paths (OpenID4VP Section 7.2). A
session keeps the version it was
offered with (`credential_definition` on the session); if a newer version is activated before
the Wallet requests the credential, the Credential Endpoint refuses that request with
`invalid_credential_request` and the Wallet must start again from a new offer.
`GET /integrations/attestbook/status` reports the active version and digest, the last observed
event, the last successful synchronization, and the state (`idle`, `fetching`, `validating`,
`activating`, `failed`). A failure names its stage: `fetch` (Attestbook unreachable or no event),
`verify` (digest, pin or schema integrity), `compile` (unsupported credential, with per-attestation
diagnostics), `issuability` (value generation or dry-run signing), `activate` (Credo-TS rejected the
update) or `persist`. The status endpoint and logs never carry a secret, token or claim value. Structured
`component: "attestbook"` log lines record receipt, verification, compilation, activation, rollback
and recovery. With `ATTESTBOOK_ADMIN_TOKEN` set, an operator can force a reconciliation:

```sh
curl -X POST "$BASE_URL/integrations/attestbook/sync" -H "Authorization: Bearer $ATTESTBOOK_ADMIN_TOKEN"
```

**[🔝 back to top](#toc)**

---

## ⚙️ Configuration

Runtime configuration comes from generated services config and environment variables.

`pnpm capture-services init` is the only way to initialize service material; the running HTTP service has no initialization endpoint. The command is idempotent and writes generated issuer, verifier, and config files below `./data`, which is ignored by Git. Use `--force` to replace existing generated state.

After upgrading an existing installation, rerun the command without `--force` to
provision the two issuer-specific material directories without rotating material that
already exists there. Legacy root issuer files are ignored; they are not served and
are not deleted automatically.

Startup validates that every served issuer directory is complete, that certificates match
their signing keys and exact issuer URI SANs, and that signing, encryption, and
access-token public keys are not reused between issuer roles. A deployment-hostname
`dNSName` SAN is optional and is not checked, allowing externally issued certificates
that bind the path-based issuer through the URI SAN only.

For issuer signing material, `issuer-private-jwk.json` is the source of truth for the
key ID. Initialization rebuilds the derived `jwks.json` without rotating an existing
private key and copies its exact `kid`; Credo imports the signing key under that same
ID. An externally supplied private JWK must therefore contain a non-empty `kid`.

Issuer material is stored independently for each issuer:

```text
data/issuers/eu-pid-device-bound/
├── access-token-private-jwk.json
├── issuer-certificate.pem
├── issuer-encryption-private-jwk.json
├── issuer-private-jwk.json
└── jwks.json

data/issuers/eu-pid-jwt-key-attestation/
├── access-token-private-jwk.json
├── issuer-certificate.pem
├── issuer-encryption-private-jwk.json
├── issuer-private-jwk.json
└── jwks.json

data/issuers/eu-pid-jwt-proof-only/
├── access-token-private-jwk.json
├── issuer-certificate.pem
├── issuer-encryption-private-jwk.json
├── issuer-private-jwk.json
└── jwks.json

data/issuers/eu-pid-device-bound-batch/     (same files)
data/issuers/eu-pid-jwt-proof-only-batch/   (same files)
data/issuers/eu-pid-attestation-only/       (same files)
data/issuers/eu-pid-di-vp-only/             (same files)
data/issuers/eu-pid-request-encryption-required/   (same files)
data/issuers/eu-pid-no-request-encryption/  (same files)

data/issuers/attestbook-experimental/   (same files; served only with ATTESTBOOK_ENABLED)
```

OpenID4VP verifier material:

```text
data/verifier/verifier-private-jwk.json
data/verifier/verifier-certificate.pem
data/verifier/verifier-jwks.json
data/verifier/verifier-ca-certificate.pem   (optional, operator-supplied)
data/verifier/verifier-rsa-private-jwk.json   (only with FCAF_SCENARIOS_ENABLED)
data/verifier/verifier-rsa-certificate.pem    (only with FCAF_SCENARIOS_ENABLED)
```

The two RSA files are created by `init` only when `FCAF_SCENARIOS_ENABLED` is set. They back
`request_behavior.signing_algorithm: "PS384"`, which signs a Request Object with an RSA key instead of
the ES256 verifier key; a Wallet has to be configured to trust the RSA certificate once. On an
existing FCAF deployment run `init` without `--force` to create them.

To use a specific verifier key, replace `data/verifier/verifier-private-jwk.json`
with an ES256 private JWK and replace
`data/verifier/verifier-certificate.pem` with a certificate for the matching public
key. Do not use `init --force` after replacing verifier or issuer material unless you
want all generated material regenerated. The verifier `x509_hash` client identifier
is derived from its certificate, and signed request objects are signed with its
private JWK.

`data/verifier/verifier-ca-certificate.pem` is optional, never generated, and never fetched. Place
there, as PEM, the CA certificate that issued `verifier-certificate.pem` — for a registry-issued
access certificate, the issuing CA the Wallet under test trusts. It is read on each session that
selects `request_behavior.certificate_chain: "with_trust_anchor"`, so replacing it needs no
restart.

From env file `.env`, that is loaded automatically when present, you can set:
- `GUI_ENABLED`: enables or disables browser GUI routes. Defaults to `true`.
- `PORT`: overrides the configured listen port.
- `PUBLIC_BASE_URL`: public base URL the operator UI is served from. It defaults to the configured
  `issuer_base_url`, and can also be set as `public_base_url` in `config.yaml`. The DC API
  presentation page URL and the `expected_origins` of a signed DC API request are derived from it,
  never from a request `Host` header, so a cross-device DC API deployment behind a proxy must set
  it to the HTTPS URL the End-User's browser actually reaches.
- `FCAF_SCENARIOS_ENABLED`: enables the FCAF scenario inputs that deliberately produce malformed
  protocol material, unredacted evidence, or test-only state changes: `request_mutation`,
  `request_behavior`, `response_scenario`, a non-`valid` `status_reference`,
  `evidence_mode: "full"`, `issuance_response_scenario`, `offer_mutation`,
  `POST /sessions/{sessionId}/status`, and the `GET /fcaf` issuer catalogue. Defaults to `false`,
  so an ordinary deployment refuses them with `request_mutation_not_enabled`,
  `request_behavior_not_enabled`, `response_scenario_not_enabled`, `status_reference_not_enabled`,
  `evidence_mode_not_enabled`, `issuance_response_scenario_not_enabled`,
  `offer_mutation_not_enabled`, or `status_update_not_enabled`, and does not serve `/fcaf`.
- `OID4VCI_NOTIFICATIONS_ENABLED`: enables the OpenID4VCI 1.0 Notification Endpoint on every
  enabled Credential Issuer: `notification_endpoint` in its metadata, a `notification_id` in each
  successful Credential Response, and `POST /issuers/{issuerConfigurationId}/notification`. See
  [Wallet notifications](#wallet-notifications). Defaults to `false`.
- `FEDERATION_ENABLED`: enables OpenID Federation 1.0 Entity Configurations for enabled Credential
  Issuers and the OpenID4VP Verifier. Defaults to `false`.
- `FEDERATION_AUTHORITY_HINTS`: required non-empty JSON array of HTTPS Trust Anchor Entity
  Identifiers when federation is enabled. It is not read from `config.yaml`.
- `STATUS_LIST_BASE_URL`: overrides the configured Status List endpoint.
- `STATUS_LIST_API_KEY`: overrides the configured Status List management API key.
- `ATTESTBOOK_ENABLED`: serves the experimental `attestbook-experimental` issuer and its
  Attestbook routes. Defaults to `false`, in which case nothing below is read and the service
  behaves as without the integration (only `GET /integrations/attestbook/status` answers
  `{"enabled":false}`).
- `ATTESTBOOK_BASE_URL`: the trusted public Attestbook API origin. HTTPS, or plain HTTP on a
  loopback host for local fixtures; no path, query or credentials. Required when enabled.
- `ATTESTBOOK_RULEBOOK_ID`: the one subscribed rulebook. Required when enabled.
- `ATTESTBOOK_WEBHOOK_SECRET`: the subscription's `webhookSecret`. Without it, publication
  notifications are refused with `503` (Attestbook retries them) and only startup and manual
  reconciliation run.
- `ATTESTBOOK_ADMIN_TOKEN`: optional bearer token that enables
  `POST /integrations/attestbook/sync`.
- `ATTESTBOOK_ALLOWED_SCHEMA_ORIGINS`: optional comma-separated HTTPS origins from which pinned
  external schema documents may be fetched. Without it, only Attestbook-hosted documents are used.

The webhook callback URL is always derived from `PUBLIC_BASE_URL`, never from request headers.
The last-known-good imported catalogue and the received notifications are kept in
`data/attestbook/state.json`, written atomically; it holds no secret.

To trust a Status List service that signs with a certificate separate from the credential
issuer, configure its trust anchor in `config.yaml` as a base64-DER or PEM certificate:

```yaml
status_list_trusted_certificates: ["MIIB..."]
```

When configured, the verifier validates a presented Status List JWT `x5c` chain against
this value. Without it, the verifier requires the Status List signer chain to match the
credential issuer chain.

### OpenID Federation issuers and verifier

OpenID Federation 1.0 leaf-entity support is disabled by default. Enable it only on an HTTPS
deployment:

```sh
FEDERATION_ENABLED=true
FEDERATION_AUTHORITY_HINTS='["https://federation.credimi.io"]'
pnpm capture-services init --services-base-url https://capture-wallet.example --data-dir ./data
pnpm capture-services serve --data-dir ./data
```

On an existing installation, run `pnpm capture-services init --data-dir ./data` **without
`--force`** before enabling federation. This adds the verifier's federation signing key under
`data/verifier/federation/` and its persistent `verifier-encryption-private-jwk.json` under
`data/verifier/`, without rotating existing keys. Both service and public base URLs must use HTTPS.

The verifier is a separate leaf at `{public_base_url}/openid4vp`. Serve its self-signed
`/openid4vp/.well-known/openid-federation` on that public URL and register its top-level
`jwks` with the same Trust Anchor. Its
[openid_credential_verifier](https://openid.net/specs/openid-federation-wallet-1_0-06.html#section-6.4)
metadata publishes the existing ES256 Request Object key and a separate ECDH-ES response key.
The Wallet resolves the Trust Chain via `authority_hints`; the request does not embed a chain.
This lets Wallets authenticate the verifier, not the reverse: credential issuer trust checks
are unchanged. Federations requiring pre-registered static request or response URLs must
account for this service's session-specific endpoints.

Every enabled issuer configuration automatically publishes a self-signed Entity Configuration at
`/issuers/{issuerConfigurationId}/.well-known/openid-federation`. Its `iss` and `sub` are that
issuer's existing identifier. It carries live Credo-backed `openid_credential_issuer` and
`oauth_authorization_server` metadata, and publishing fails if either metadata identifier differs
from that Entity Identifier. The internal chained OAuth server is not a separate federation entity.

Each issuer's Entity Configuration holds four distinct key sets, never merged:

| Location | Keys | Purpose |
| --- | --- | --- |
| top-level `jwks` | the issuer's federation key | signs the Entity Configuration; registered with the Trust Anchor |
| `metadata.openid_credential_issuer.jwks` | the issuer's credential signing key, with its `kid` and `x5c` | verifies issued SD-JWT VC and mdoc credentials and the signed OpenID4VCI metadata |
| `metadata.openid_credential_issuer.credential_request_encryption.jwks` | the issuer's encryption key | encrypts Credential Requests, as in ordinary OpenID4VCI metadata |
| `metadata.oauth_authorization_server.jwks` | the issuer's access-token signing key, with its thumbprint `kid` | verifies access tokens, the same set Credo serves at `/issuers/{issuerConfigurationId}/jwks.json` |

The credential signing JWKS is the issuer's own public `jwks.json`, the same set served at
`/issuers/{issuerConfigurationId}/credential-jwks.json`; publishing fails if it is empty or carries
private key members. OpenID Federation for Wallet Architectures 1.0, draft 06, §6.3.1 defines this
`jwks` parameter, and §8.7 requires a Credential Verifier that trusts an issuer through federation
to check that the key that signed a credential is listed there. It is a federation-specific
parameter, so it appears only in the Entity Configuration: the unsigned and signed OpenID4VCI
metadata at `/.well-known/openid-credential-issuer/issuers/{issuerConfigurationId}` keep their
existing shape, with no `jwks`.

The access-token JWKS is published by value as OpenID Federation 1.0 §5.2.1 `jwks`, so the
keys that verify access tokens are recorded in the Trust Chain. As §5.2.1.1 recommends a single
JWK Set representation, it replaces the `jwks_uri` of Credo's metadata in the Entity
Configuration; publishing fails if the set is empty or carries private key members. The ordinary
Authorization Server metadata at
`/.well-known/oauth-authorization-server/issuers/{issuerConfigurationId}` is unchanged and keeps
its `jwks_uri`.

`init` provisions a dedicated ES256/P-256 federation key for every registry issuer, including the
feature-gated Attestbook issuer, at `data/issuers/<routeSlug>/federation/private.jwk`. It derives
the public `jwks.json` beside it and uses an RFC 7638 thumbprint as `kid`. Server startup fails if
federation is enabled and served issuers have missing, invalid, reused, or mismatched federation
material. Ordinary startup never generates or rotates keys. Do not run `init --force` after
registration unless the Trust Anchor rotation procedure below is in progress.

Export public keys for every configured issuer and the verifier, or filter to one issuer.
The verifier entry has `entity_id` and `jwks`, but no `issuer_configuration_id`:

```sh
pnpm capture-services federation-jwks --data-dir ./data
pnpm capture-services federation-jwks --data-dir ./data --issuer-configuration-id eu-pid-device-bound
```

With federation enabled, export Credimi Federation registry-ready subordinate entries for all
enabled issuers and the verifier:

```sh
FEDERATION_ENABLED=true FEDERATION_AUTHORITY_HINTS='["https://federation.credimi.io"]' \
  pnpm --silent capture-services federation-registration --data-dir ./data > issuers.json
curl -sS https://capture-wallet.example/issuers/eu-pid-device-bound/.well-known/openid-federation \
  -H 'Accept: application/entity-statement+jwt'
```

Split the JSON array into the Trust Anchor registry's one-entry files, verify every exported key
contains no private member, deploy the endpoint, and follow
[Credimi Federation registration](https://github.com/ForkbombEu/credimi-federation/blob/main/registry/README.md)
to submit the public JWKS. Validate the resulting chain against the Trust Anchor JWKS received
out of band; successful registration is not EUDI Wallet or IT-Wallet accreditation.

For key rotation, publish old and new public keys together, register both with the Trust Anchor,
then switch signing and remove the old key in a second registration after the Trust Anchor serves
the new statement. The current CLI provisions one key and does not automate this coordinated
operation. Attestbook metadata changes are reflected on the next Entity Configuration fetch while
its issuer is enabled; when disabled, it has no federation endpoint. Local HTTP development cannot
publish a conformant Federation Entity Identifier: use an HTTPS reverse proxy or a TLS-enabled test
host.

**[🔝 back to top](#toc)**

---

## 🚧 Known limitations

These are deliberate gaps, not bugs. Each names what is missing and what would close it.

**COSE status-list structures.** The malformed `status_reference` fixtures apply to mdocs as
well as SD-JWT VCs. Normal mdoc issuance remains on Credo. For an explicitly enabled malformed
fixture only, the service reconstructs the signed Mobile Security Object with `@owf/cose`, changing
only the status structure and retaining Credo's KMS for the issuer signature. This deliberate
exception is limited to conformance fixtures that Credo's
`MdocSignOptions.statusInfo` correctly refuses to construct.

**Credentials without cryptographic holder binding.** Credo-TS cannot issue one
([credo-ts#2936](https://github.com/openwallet-foundation/credo-ts/pull/2936)), so a test-only
`claim_edits: {"omit": ["cnf"]}` strips `cnf` from the SD-JWT VC Credo-TS signed and re-issues it with
`@sd-jwt/core`. The Wallet still proves possession of a key to get it, and the credential configuration
still advertises `jwk` binding, so a Wallet that checks `cnf` against its proof key may refuse the
credential; no such Wallet has been probed. The verifier accepts a presentation without a Key Binding
JWT only for a session whose own DCQL query sets `require_cryptographic_holder_binding: false` on a
credential entry, and records it with `holder_binding_verified: false` and `nonce_verified: false`.
mdoc is unchanged: every mdoc this service issues is device-bound.

**The `x509_san_dns` happy path.** Not exercised. A wallet trusts a verifier certificate through
the [EUDI service-provider registry](https://registry.serviceproviders.eudiw.dev/guide), which
does not issue a certificate carrying a `dNSName` SAN, so a registry-trusted request cannot use
the `x509_san_dns` Client Identifier Prefix. The prefix itself is implemented and a request can be
created with it, but a wallet-accepted `x509_san_dns` request cannot be produced. The negative
`x509_san_dns` cases do not need it: a mismatching DNS name is a `request_mutation` on `client_id`.

**SD-JWT VC JSON serialization.** The service issues and verifies the compact serialization only.
A test requiring a presentation in JSON serialization needs both wallet support and a verifier
that accepts it; neither is in place.

**Digital Credentials API on iOS and in webviews.** `navigator.credentials.get({ digital: … })`
is not exposed there, so the DC API presentation page cannot drive those wallets. It also requires
a secure context, so `PUBLIC_BASE_URL` must be HTTPS outside local testing.

**Attestbook-defined credentials.** Experimental, `dc+sd-jwt` and `mso_mdoc` with key-attested proofs
only, for one rulebook, in a single issuer process. Issuance success says nothing about EUDI trust or
interoperability compliance. Status lists are not supported for imported types, and no
issuance policy is inferred from a rulebook. Issuance sessions are in memory, so sessions started
before a restart do not survive it, even though the imported catalogue does. Generated values are
reproducible only with the same faker-js version, which is pinned.

**Wallet-initiated issuance.** One Credential Configuration per session, requested by `scope`
through PAR, with the default claim values and without a Token Status List reference.
`authorization_details`, the Authorization Challenge endpoint, and fixture or status-list
selection are not supported for it, since no session-creation call carries those options.

**Wallet refusal versus End-User cancellation.** The browser reports both as a `DOMException`
with deliberately sparse detail, so the `rejected` invocation outcome records what the browser
said without asserting which occurred. Deciding between them is an operator judgement.

**Notification Requests with a repeated parameter.** A JSON body that names `notification_id`,
`event`, or `event_description` twice is parsed with the last value winning, as Express's JSON
parser does, rather than refused with `invalid_notification_request` as OpenID4VCI 1.0
Section 11.3 lists. Detecting it would need a separate duplicate-aware JSON parser. The raw body is
kept in `full` evidence, so a consumer can still see the repetition. DPoP proofs at the Notification
Endpoint, like at Credo-TS's Credential endpoint, are not checked for `jti` replay or a server
`nonce`.

---

## 💼 License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
