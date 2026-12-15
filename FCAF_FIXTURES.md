# FCAF credential fixture catalogue

Every credential this service issues is reproducible: the claim values come from a named fixture,
there is no caller-supplied claim override, and the signing path is always the normal Credo one.
This file records what can be issued, how it is selected, and which FCAF relying-party tests it is
there to serve. Test identifiers are the file names on the `submitted` branch of
[eudi-doc-functional-conformance-assessment](https://github.com/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment/tree/submitted/docs/fcaf/suts/wallet_solution/relying_party).

## Credentials

| Credential configuration | Format | Type | Holder binding | Signing |
| --- | --- | --- | --- | --- |
| `urn:eu.europa.ec.eudi:pid:1.sd-jwt.key-attestation-required` | `dc+sd-jwt` | `vct` `urn:eudi:pid:1` | Device-bound to the wallet's proof key; key attestation required | ES256, issuer certificate in `x5c` |
| `urn:eu.europa.ec.eudi:pid:1.mdoc.key-attestation-required` | `mso_mdoc` | doctype `eu.europa.ec.eudi.pid.1` | Device-bound; key attestation required | ES256, issuer certificate in the MSO |
| `urn:credimi:degree:1.sd-jwt.key-attestation-required` | `dc+sd-jwt` | `vct` `urn:credimi:degree:1` | Device-bound; key attestation required | ES256, issuer certificate in `x5c` |
| `urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof` | `dc+sd-jwt` | `vct` `urn:eudi:pid:1` | Device-bound; plain JWT proof accepted | ES256, issuer certificate in `x5c` |
| `urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof` | `mso_mdoc` | doctype `eu.europa.ec.eudi.pid.1` | Device-bound; plain JWT proof accepted | ES256, issuer certificate in the MSO |
| `urn:credimi:degree:1.sd-jwt.jwt-proof` | `dc+sd-jwt` | `vct` `urn:credimi:degree:1` | Device-bound; plain JWT proof accepted | ES256, issuer certificate in `x5c` |

The `key-attestation-required` configurations belong to issuer `eu-pid-device-bound`, the
`jwt-proof` ones to `eu-pid-jwt-proof-only`. No configuration advertises a credential without
cryptographic holder binding. A test can strip `cnf` from an SD-JWT VC with
`claim_edits: {"omit": ["cnf"]}`; see the limitation at the end.

## PID claim-set fixtures

Selected with `fixture_id` on `POST /sessions`. Each is a fully valid PID that differs from the
baseline along exactly one value axis, so a DCQL query constraining that axis matches the baseline
and withholds the fixture. Each carries a distinct `document_number`, so two credentials are never
byte-identical. Applies to both the SD-JWT VC and mdoc PID configurations.

| `fixture_id` | Axis | Claim values | Serves |
| --- | --- | --- | --- |
| `pid_default` | — | Mario Rossi, Roma, `age_over_18: true`, `nationalities: ["IT"]`, `date_of_expiry: 2031-01-01` | Baseline for every value-matching test |
| `pid_person_b` | Distinct identity | Giulia Bianchi, Milano, `1985-07-14` | `WS_RP_IA_MainInteraction__040`, `__041`, `WS_RP_MS_ProtocolMessages__013`, `WS_RP_MS_CredentialFormats__041` |
| `pid_under_18` | Boolean constraint | `age_over_18: false`, `birthdate: 2012-03-04` | `WS_RP_IA_MainInteraction__032`, age axis of `__033` |
| `pid_family_name_uppercase` | Letter case | `family_name: "ROSSI"` | Case axis of `WS_RP_IA_MainInteraction__033` |
| `pid_family_name_trailing_space` | Whitespace | `family_name: "Rossi "` | Whitespace axis of `WS_RP_IA_MainInteraction__033` |
| `pid_locality_diacritics` | Diacritics, present | Locality `"München"` | Encoding axis of `WS_RP_IA_MainInteraction__033` |
| `pid_locality_no_diacritics` | Diacritics, absent | Locality `"Munchen"` | Encoding axis of `WS_RP_IA_MainInteraction__033` |
| `pid_multiple_nationalities` | Array cardinality | `nationalities: ["FR", "DE"]` | Array axis of `WS_RP_IA_MainInteraction__033` |
| `pid_expiry_2032` | Upper bound | `date_of_expiry: "2032-01-01"` | Expiry-boundary axis of `WS_RP_IA_MainInteraction__033` |

The PID attribute `age_over_18` exists in both encodings so a DCQL query can constrain it.

`WS_RP_IA_MainInteraction__033` also has a numeric data-type axis, a float where an integer is
expected. The test-only SD-JWT VC `urn:credimi:numeric-claims:1` carries `kg: 70.5`; it is not a
PID claim or a PID schema version.

To give a wallet several credentials of the same type, issue one session per fixture.

## Status-list fixtures

`status_list_enabled` allocates a real reference from the configured Status List service.
`status_reference` then reshapes that allocation in the issued SD-JWT VC or mdoc; anything other
than `valid` requires `FCAF_SCENARIOS_ENABLED` and `status_list_enabled: true`.

| Configuration | Issued status structure | Serves |
| --- | --- | --- |
| `status_list_enabled: false` | claim absent | `WS_RP_MS_Metadata__082` |
| `status_reference: "valid"` | `{"status_list":{"uri","idx"}}` | `WS_RP_MS_CredentialFormats__029`, `__030`, `__031`, `__044`, `WS_RP_MS_Metadata__081`, `__083`, `__085`, `__088` |
| `status_without_status_list` | `{}` | `WS_RP_MS_Metadata__084` |
| `negative_index` | `idx: -1` | `WS_RP_MS_Metadata__086` |
| `missing_index` | only `uri` | `WS_RP_MS_Metadata__087` |
| `malformed_uri` | unparseable `uri` | `WS_RP_MS_Metadata__089` |
| `missing_uri` | only `idx` | `WS_RP_MS_Metadata__090` |
| `uri_missing_scheme` | allocated `uri` without `scheme:` | `WS_RP_MS_Metadata__089` step 1 |
| `uri_space_in_host` | allocated `uri` with a space in the middle of the host | `WS_RP_MS_Metadata__089` step 2 |
| `uri_invalid_percent_encoding` | allocated `uri` + `%GG` | `WS_RP_MS_Metadata__089` step 3 |
| `uri_illegal_characters` | allocated `uri` + `<token>\|1` | `WS_RP_MS_Metadata__089` step 4 |
| `uri_empty` | `uri: ""` | `WS_RP_MS_Metadata__089` step 5 |
| mdoc configuration with `status_list_enabled: true` and `status_reference: "valid"` | valid COSE status | `WS_RP_MS_CredentialFormats__032`, `__033`, `WS_RP_MS_Metadata__091`, `__093`, `__095`, `__098`, `__101`, `__103` |
| mdoc configuration with a non-`valid` `status_reference` | corresponding malformed, issuer-signed COSE status; the five `uri_*` shapes serve the five steps of `__099` | `WS_RP_MS_Metadata__092`, `__094`, `__096`, `__097`, `__099`, `__100`, `__102` |
| mdoc configuration with `status_list_enabled: true`, then `POST /sessions/{sessionId}/status` `{"status":"revoked"}` once the wallet holds it | valid COSE status whose allocated entry the Status List service marks revoked (`status=1`); the list's 12-hour `max-age` can delay when a cached copy shows it | `WS_RP_SM_IssuerIntegrity__012` |

Every allocated reference is recorded in the issuance capture as `status_list_references`, and each
revocation call with its per-reference result in `status_list_updates`.

## Degree credential structure

The degree SD-JWT VC carries the exact claim structure the textual-encoding cases describe:
`name`, an `address` object, a `degrees` array of objects including one without `type`, a nested
`academic_programmes` array, and a `nationalities` array. Object and array interiors are
individually disclosable, so a wallet can reveal `address.locality` alone, or `degrees[0..1].type`
while withholding `degrees[2].university`. It supports DCQL claim paths such as
`["degrees", null, "type"]` and `["academic_programmes", null, 1]`.

Serves `WS_RP_SH_Encoding_TextualEncoding002` and `WS_RP_SH_Encoding_TextualEncoding003`. No
issuer change was needed for these; the structure is asserted in `tests/degree-credential.test.ts`.

## Request-signing and certificate fixtures

Selected with `request_behavior` on `POST /openid4vp/sessions`, gated by `FCAF_SCENARIOS_ENABLED`.
These are verifier-side request fixtures rather than credential fixtures, and are listed here so
the whole set is in one place.

| Control | Effect | Serves |
| --- | --- | --- |
| `signature: "corrupt"` | Signature does not verify | `WS_RP_SM_RpIntegrity__027` |
| `signing_key: "unrelated"` | Signed by a key that is not the certificate's or the DID's | `WS_RP_MS_Metadata__132`, `WS_RP_SM_RpIntegrity__015`, `WS_RP_SM_RpIntegrity__007` (with `client_id_scheme: "decentralized_identifier"`) |
| `certificate_chain: "unrelated_self_signed"` | Self-signed leaf for `unrelated-verifier.invalid` | `WS_RP_SM_RpIntegrity__026` |
| `certificate_chain: "untrusted_root"` | `[leaf, generated root]` | `WS_RP_SM_RpIntegrity__017`, `__019` |
| `certificate_chain: "incomplete_chain"` | `[leaf]` with its issuer absent | `WS_RP_SM_RpIntegrity__017`, `__019` |
| `certificate_chain: "with_trust_anchor"` | `[deployed leaf, configured CA]`, normal key, `x509_hash` Client Identifier unchanged, so the anchor inside `x5c` is the only defect and the Wallet is expected to reject it; needs `verifier/verifier-ca-certificate.pem`, which Credo must validate as the leaf's issuer | `WS_RP_SM_RpIntegrity__025` |

Three more cases need no new control, because the mechanisms from Phase 2 already express them:

| Case | How |
| --- | --- |
| `x5c` header missing — `WS_RP_SM_RpIntegrity__014` | `request_mutation.request_object_header.unset: ["/x5c"]` |
| Client Identifier does not match the leaf hash — `WS_RP_MS_Metadata__130` | `request_mutation.request_object.set: {"/client_id": "x509_hash:…"}` |
| DNS name does not match the certificate SAN — `WS_RP_MS_Metadata__126` | `request_mutation.request_object.set` on `/client_id` |

The happy paths `WS_RP_MS_Metadata__129` and `__131` are the service's default behaviour with the
`x509_hash` prefix and need no fixture.

## Verifier attestation and verifier info

`client_id_scheme: "verifier_attestation"` signs the request under the Section 5.10 prefix, with the
attestation JWT in the `jwt` JOSE header. The `verifier_attestation` object changes one binding at a
time, and two cases reuse mechanisms that already existed.

| Control | Effect | Serves |
| --- | --- | --- |
| `client_id_scheme: "verifier_attestation"` | Valid attestation: `sub` equal to the Client Identifier, `cnf` holding the request signing key, no `redirect_uris` | `WS_RP_MS_Metadata__116`, `__118`, `__122`, `__124`, `WS_RP_SM_RpIntegrity__008` |
| `verifier_attestation.subject` | Attestation `sub` disagrees with the Client Identifier | `WS_RP_MS_Metadata__117` |
| `verifier_attestation.issuer` | Attestation `iss` outside the wallet's trusted list | `WS_RP_SM_RpIntegrity__011` |
| `verifier_attestation.redirect_uris` | Adds the claim, matching or not matching the request; the entry `{{response_uri}}` becomes the session's own `response_uri`, so the matching case needs no URI known in advance | `WS_RP_MS_Metadata__120`, `__121` |
| `verifier_attestation.signature: "corrupt"` | Attestation signature invalid, request object still validly signed | `WS_RP_SM_RpIntegrity__012` |
| `request_behavior.signing_key: "unrelated"` | Request object signed by a key that is not the one in `cnf` | `WS_RP_SM_RpIntegrity__009` |
| `request_mutation.request_object_header.unset: ["/jwt"]` | No attestation in the JOSE header | `WS_RP_MS_Metadata__119` |

None of these depend on the verifier certificate's Subject Alternative Names, so a deployed
certificate with only a URI SAN serves them; `tests/server-verifier-attestation.test.ts` exercises that certificate.

`WS_RP_MS_Metadata__123` adds non-key verifier metadata outside `client_metadata`, which is a
`request_mutation` on the request object rather than a new control.

Verifier info attestations — `WS_RP_SM_RpIntegrity__001` and `WS_RP_SM_DeviceBinding__002` through
`__006` — are caller-supplied. OpenID4VP Section 5.11 leaves their format and semantics to
ecosystems and profiles, and in the EUDI ecosystem the concrete type is the Relying Party
Registration Certificate, whose attachment structure TS5 does not define; this service therefore
signs no verifier info attestation of its own. A caller reads the Client Identifier from
`/openid4vp/client-identifiers`, chooses the request `nonce`, signs the attestation and its proof of
possession over both, and supplies the whole `verifier_info` array, which is delivered verbatim.
Dropping the `nonce` or `client_id` from the proof, breaking a signature, and declaring an
unrecognised format are all differences in what the caller signs.

## Hash algorithms

| Test | How |
| --- | --- |
| `WS_RP_SH_Cryptography_CryptographicHash_006` | Capture only: the wallet metadata recorded by the POST `request_uri` flow |
| `WS_RP_SH_Cryptography_CryptographicHash_007` | Default behaviour: the generated client metadata advertises SHA-256 only, and each decoded presentation records the `digest_algorithm` the wallet actually used |
| `WS_RP_SH_Cryptography_CryptographicHash_008` | A transaction data entry declaring `transaction_data_hashes_alg: ["sha-512"]` while the client metadata advertises nothing else |
| `WS_RP_SH_Cryptography_CryptographicHash_010` | `digest_algorithm: "sha-384"` or `"sha-512"` on `POST /sessions`, which sets the `_sd_alg` of the issued SD-JWT VC while the issuer metadata keeps advertising SHA-256 only |
| `WS_RP_SH_Cryptography_Encryption_002` | `client_metadata: {"encrypted_response_enc_values_supported": ["A128GCM"]}` |

## Request Object encryption

A POST Request URI whose `wallet_metadata` carries `jwks` is answered with the signed Request
Object encrypted to that key (OpenID4VP Section 5.10). By maintainer decision `alg` and `enc` are
each taken from the `request_object_encryption_*` list, else the `authorization_encryption_*` list,
else the default `ECDH-ES` with `A128GCM`; the source of each is recorded as `alg_source` and
`enc_source` in `request_object_encryption` and the `vp_request_object_encrypted` event.

| Test | How |
| --- | --- |
| `WS_RP_MS_Metadata__134` | Default behaviour; a Wallet advertising only the source's `authorization_encryption_*` lists is served from them, with `alg_source`/`enc_source` `authorization_encryption` as evidence |
| `WS_RP_MS_Metadata__135` | `request_behavior.request_object_encryption: "none"` serves the plain JWS anyway |

## Reference-wallet compatibility

Not established here. Every fixture above is verified against the credential this service actually
issues, in `tests/pid-fixtures.test.ts`, `tests/status-reference-fixtures.test.ts`, and
`tests/degree-credential.test.ts`. Whether a given reference wallet stores, selects, or rejects
one is a wallet-profile question that the FCAF harness answers by running the test.

## Fixtures that are not available

| Requirement | Blocked by |
| --- | --- |
| A credential without cryptographic holder binding, issued by a configuration that does not advertise binding — `WS_RP_IA_MainInteraction__006`, `__008`, `__010`, `WS_RP_MS_CredentialFormats__046` | [credo-ts#2936](https://github.com/openwallet-foundation/credo-ts/pull/2936). `claim_edits: {"omit": ["cnf"]}` strips `cnf` from an SD-JWT VC of a configuration that still advertises `jwk` binding; whether the reference Wallet accepts it is untested |
| A presentation in SD-JWT VC JSON serialization — `WS_RP_MS_CredentialFormats__048` | Compact serialization only, on both the issuing and the verifying side |
| A numeric data-type mismatch — the `kg` axis of `WS_RP_IA_MainInteraction__033` | No issued credential carries a numeric claim |
| A wallet-accepted verifier attestation — `WS_RP_SM_RpIntegrity__010` | The attestation issuer is a fixture key published at `/openid4vp/verifier-attestation-issuer/jwks.json`; a wallet accepts it only once an operator configures that key as a trusted attestation issuer |
| A wallet-accepted `x509_san_dns` request — `WS_RP_MS_Metadata__125`, `__127`, `__128` | The EUDI service-provider registry does not issue a certificate with a `dNSName` SAN, so a registry-trusted request cannot use that prefix |
| RS384 or PS384 signed requests — `WS_RP_SM_RpIntegrity__032`, `WS_RP_SM_RpIntegrity_CryptographicSignature_002` | The KMS backend generates EC keys only, and an RSA certificate would need a non-Credo path; signing with an RSA key under the existing certificate would add a second defect |
| COSE algorithm identifiers −7 versus −9 — `WS_RP_SM_RpIntegrity__033`, `__034`, `CryptographicSignature_003`, `_004` | Both describe ECDSA P-256 with SHA-256, which a JOSE `alg` header expresses only as `ES256`; the COSE identifier distinction is not expressible in a JAR request object |
