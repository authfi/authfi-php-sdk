# Changelog

All notable changes to this package. It follows [Semantic Versioning](https://semver.org): before 1.0 a minor
version may break, but only with an entry here.

## Unreleased

### Changed

- **APIs using this version refuse AI agent tokens** (`AuthFIException::$errorCode` `token_dpop_proof_required`). Agent tokens
  are bound to a key. Any token carrying `cnf` or `authfi_mandate` is refused when presented as a Bearer token.

### Added

- Opt-in verification of ML-DSA-87 agent tokens: `new AuthFI(..., acceptMlDsa87AgentTokens: true)` (default `false`,
  so nothing changes for an existing app). Same rules as ML-DSA-44: the key comes by `kid` from the post-quantum key
  set (`AKP`, `alg` ML-DSA-87, 2,592-byte key), the header `alg` must equal the key's, the 4,627-byte signature is pure
  ML-DSA-87 with an empty context, and the post-quantum refusal codes are unchanged. A key-bound agent token is
  refused with this option on or off (see Changed). Needs PHP 8.4 or later on
  OpenSSL 3.5 or later; the constructor throws a `RuntimeException` without them.
- Verification of ML-DSA-44 (FIPS 204) access tokens through `ext-openssl`, with `algorithms:` naming your API's
  algorithms (RS256, ES256 and EdDSA by default). The token never chooses: once ML-DSA-44 is named only the ones named
  pass. Keys are read by `kid` from the post-quantum key set only (`authfi_pq_jwks_uri` in discovery, else
  `<issuer>/.well-known/jwks-pq.json`); a key set that cannot be read refuses the token (`AuthFIException::$errorCode`
  `keyset_unavailable`). Needs PHP 8.4 or later on OpenSSL 3.5 or later; naming ML-DSA-44 without them throws a
  `RuntimeException`. The composite ML-DSA-44-Ed25519 is not verified: a token that names it is refused
  (`composite_unsupported`) and naming it is an `InvalidArgumentException`. RS256, ES256 and EdDSA verify exactly as
  before.
- Verification of ES256 access tokens beside RS256 and EdDSA. The key is an EC JWK on P-256 with its point on
  the curve, and the signature is the 64-byte `r||s` JWS form. The algorithm is chosen by the published key, and
  the token's header `alg` must equal it.

## 0.2.0

The first version published to Packagist. Earlier versions were installed from git.

### Added

- Verification of EdDSA access tokens, which is how AuthFI signs an AI agent's token, beside RS256. Each algorithm
  is accepted only with a key of the matching type.
- Key discovery from the issuer: the key set is read from the `jwks_uri` in
  `<issuer>/.well-known/openid-configuration` (falling back to `oauth-authorization-server`), and the issuer in
  the document must match the one you configured.

### Changed

- **Verification is strict.** A token is accepted only when its `typ` is `at+jwt`, its `iss` matches exactly, its
  `aud` contains an audience you configured (with none configured, every token is refused) and `exp` is present.
  ID tokens and tokens minted for another API are refused. **Breaking** for code that relied on the earlier,
  looser checks.
- Keys with private members, `use=enc`, an `alg` that does not match the key, or an RSA modulus under 2048 bits
  are refused. An unknown `kid` refetches the key set at most once every 30 seconds.
- The package requires `firebase/php-jwt` 7, because 6.x is under a security advisory.
- The `firebase/php-jwt` global leeway is restored after each call.
- The client no longer prints its API key (`var_dump`, `print_r`, `var_export`, `serialize`, stack traces), and a
  refusal never carries the token.
- PHP 8.1 or later is required, with the `curl`, `json`, `openssl` and `sodium` extensions.

### Removed

- The cloud credentials section of the README, which described a method the SDK does not have.
