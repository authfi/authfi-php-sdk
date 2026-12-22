# AuthFI PHP SDK

Official PHP SDK for [AuthFI](https://authfi.io) — the identity control plane.

It verifies the Bearer access tokens AuthFI issues, and checks
roles and permissions on the claims.

**An API built on this SDK refuses AI agent tokens** (`token_dpop_proof_required`): an agent token is bound to a key,
so it is not a Bearer token.

## Install

The SDK is installed from git. It is not published to Packagist yet.

```json
{
  "repositories": [
    { "type": "vcs", "url": "https://github.com/authfi/authfi-php-sdk" }
  ],
  "require": { "authfi/authfi": "dev-main#<commit>" }
}
```

Then run `composer update authfi/authfi`. Pin `<commit>` to a commit so installs are
reproducible. Requires PHP 8.1 or later with the openssl, sodium and curl extensions.

## Quick Start (Laravel)

```php
// app/Providers/AppServiceProvider.php
$this->app->singleton(AuthFI::class, fn() =>
    new AuthFI(
        'acme',
        issuer: 'https://acme.authfi.io',  // your project's issuer
        audience: 'app_xxxxxxxx',          // the client id(s) your API accepts
    )
);

// routes/api.php
Route::get('/api/users', function (Request $request) {
    $auth = app(AuthFI::class);
    $user = $auth->authenticate($request);
    $auth->requirePermissions($user, ['read:users']);
    return User::all();
});
```

Any framework can use `verifyToken($token)` with the bearer token it already reads.

## Token verification

```php
$claims = $auth->verifyToken($token);
// $claims->sub, $claims->email, $claims->roles, $claims->permissions
```

`verifyToken` accepts a token only when all of these hold. Otherwise it throws
`AuthFIException` (status 401) with a fixed message that never contains the token.

- The signature verifies against the project's published keys. The keys are found by
  discovery: the SDK reads `<issuer>/.well-known/openid-configuration` and fetches the
  `jwks_uri` it names. RS256, ES256 (P-256) and EdDSA (Ed25519) are accepted. The published
  key for the token's `kid` decides the algorithm, and the header `alg` must be the one that
  key implies. ES256 signatures are the 64-byte `r||s` form.
- The header `typ` is `at+jwt`. An ID token is refused.
- `iss` equals the issuer exactly.
- `aud` contains one of the configured audiences. With no `audience` configured, every
  token is refused. The issuer itself, and anything under it such as `<issuer>/gateway/mcp`, is
  refused as an audience.
- `exp` is present and in the future, with `leeway` seconds of clock skew (default 60).
- `sub` is present.
- The token is not bound to a key. One that carries `cnf` or `authfi_mandate` is not a Bearer token and is refused
  (`AuthFIException::$errorCode` `token_dpop_proof_required`).

Algorithms this SDK verifies: RS256, ES256, EdDSA and ML-DSA-44 (FIPS 204). It does **not** verify the composite
ML-DSA-44-Ed25519: a token that names it is refused with `AuthFIException::$errorCode` `composite_unsupported`, and
naming it in `algorithms` is an `InvalidArgumentException`. `algorithms` names the ones your API's tokens use
(default RS256, ES256 and EdDSA); the token never chooses:

```php
$auth = new AuthFI(tenant: 'acme', audience: 'app_xxxxxxxx', algorithms: ['ML-DSA-44', 'RS256']);
```

Once you name ML-DSA-44 only the ones you name pass, so name RS256 too while classical tokens still arrive. The
ML-DSA-44 keys are read by `kid` from the post-quantum key set (`authfi_pq_jwks_uri` in discovery, else
`<issuer>/.well-known/jwks-pq.json`), never from the classical one, and a token whose key set cannot be read is
refused (`keyset_unavailable`; `alg_not_allowed` for an algorithm you did not name). ML-DSA-44 is verified by
`ext-openssl` and needs PHP 8.4 or later on OpenSSL 3.5 or later (`openssl version`); on an older PHP or OpenSSL naming
it throws a `RuntimeException`. Apps verified by PHP on the default algorithms are unaffected.

ML-DSA-87, the algorithm of a project's ML-DSA-87 key, is verified when you ask with
`acceptMlDsa87AgentTokens: true` (default `false`). A key-bound agent token is refused
(`token_dpop_proof_required`) with the option on or off:

```php
$auth = new AuthFI(tenant: 'acme', audience: 'app_xxxxxxxx', algorithms: ['ES256'], acceptMlDsa87AgentTokens: true);
```

On, `ML-DSA-87` is added to the algorithms you named (or to the default ones). The key is read by `kid` from the
post-quantum key set, must be an `AKP` key whose `alg` is `ML-DSA-87` (2,592-byte public key), and the 4,627-byte
signature is pure ML-DSA-87 over the JWS signing input with an empty context. An ML-DSA-87 key never verifies an
ML-DSA-44 token and the reverse; every refusal uses the codes above. Off, an ML-DSA-87 token is refused as an
unsupported algorithm and no ML-DSA-87 key is read. It needs PHP 8.4 or later on OpenSSL 3.5 or later, like ML-DSA-44.

A custom domain is set with `issuer`. Without it the issuer is `https://<tenant>.authfi.io`.
The keys are cached for `jwksTtl` seconds (default 300). A token naming an unknown key
refetches them at most once every 30 seconds.

## Keeping secrets out of logs

The token and the API key are marked `#[\SensitiveParameter]`, so a stack trace on PHP 8.2 or
later shows them redacted. On PHP 8.1 the attribute does not exist: keep
`zend.exception_ignore_args=On`, which is the `php.ini-production` default, so traces carry no
arguments.

## Roles and permissions

```php
$auth->requirePermissions($claims, ['read:users']);  // all of them, else 403
$auth->requireRole($claims, ['admin', 'editor']);    // any of them, else 403
```

## Running tests

```bash
composer install
php test_authfi.php
```

## License

Apache-2.0
