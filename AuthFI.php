<?php
/**
 * AuthFI PHP SDK
 *
 * Usage (Laravel):
 *   $auth = new AuthFI(
 *       'acme',
 *       env('AUTHFI_API_KEY'),                 // only needed for sync()
 *       issuer: 'https://acme.authfi.io',      // your project's issuer
 *       audience: 'app_xxxxxxxx',              // the client id(s) your API accepts
 *   );
 *
 *   // Middleware
 *   Route::get('/api/users', function (Request $request) use ($auth) {
 *       $user = $auth->authenticate($request);
 *       $auth->requirePermissions($user, ['read:users']);
 *       return User::all();
 *   });
 *
 *   // On startup
 *   $auth->sync();
 */

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

class AuthFI {
    /** The only signing algorithms a token may use: RS256, ES256 and EdDSA. The issuer's key for the token's kid decides which one applies. */
    public const ALLOWED_ALGS = ['RS256', 'ES256', 'EdDSA'];
    /** Post-quantum pure ML-DSA-44 (FIPS 204, RFC 9964): verified through ext-openssl on OpenSSL 3.5 or later and PHP 8.4 or later. */
    public const MLDSA44 = 'ML-DSA-44';
    /** AuthFIException::$errorCode of a key-bound token (`cnf` or `authfi_mandate`) presented as a Bearer token. */
    public const DPOP_PROOF_REQUIRED = 'token_dpop_proof_required';
    /** The composite ML-DSA-44 + Ed25519. This SDK does not verify it: a token that names it is refused with COMPOSITE_UNSUPPORTED. */
    public const COMPOSITE = 'ML-DSA-44-Ed25519';
    /** Post-quantum pure ML-DSA-87 (FIPS 204, RFC 9964): the project's agent-token key. Verified only when `acceptMlDsa87AgentTokens` is on. */
    public const MLDSA87 = 'ML-DSA-87';
    /** The algorithms an app may name with `algorithms`. */
    public const VERIFIED_ALGS = ['RS256', 'ES256', 'EdDSA', 'ML-DSA-44'];
    /** AuthFIException::$errorCode of a composite token (an `alg` this SDK recognises and does not verify). */
    public const COMPOSITE_UNSUPPORTED = 'composite_unsupported';
    /** AuthFIException::$errorCode of a token whose alg the app did not name. */
    public const ALG_NOT_ALLOWED = 'alg_not_allowed';
    /** AuthFIException::$errorCode of a post-quantum token whose key set could not be read. */
    public const KEYSET_UNAVAILABLE = 'keyset_unavailable';
    public const PQ_JWKS_PATH = '/.well-known/jwks-pq.json';
    private const MLDSA44_PUBLIC_BYTES = 1312;
    private const MLDSA44_SIGNATURE_BYTES = 2420;
    /** DER SubjectPublicKeyInfo prefix of an ML-DSA-44 public key (OID 2.16.840.1.101.3.4.3.17); the 1312 key bytes follow. */
    private const MLDSA44_SPKI_PREFIX = '30820532300b06096086480165030403110382052100';
    private const MLDSA87_PUBLIC_BYTES = 2592;
    private const MLDSA87_SIGNATURE_BYTES = 4627;
    /** DER SubjectPublicKeyInfo prefix of an ML-DSA-87 public key (OID 2.16.840.1.101.3.4.3.19); the 2592 key bytes follow. */
    private const MLDSA87_SPKI_PREFIX = '30820a32300b060960864801650304031303820a2100';
    /** DER SubjectPublicKeyInfo prefix of an uncompressed P-256 public key (id-ecPublicKey, prime256v1). */
    private const P256_SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';
    /** An access token's `typ` header (RFC 9068). An ID token carries `JWT`, so it is never accepted. */
    public const ACCESS_TOKEN_TYPES = ['at+jwt', 'application/at+jwt'];
    public const VERSION = '0.2.0';
    public const MAX_TOKEN_BYTES = 16384;
    public const MAX_DOC_BYTES = 262144;
    /** An unknown `kid` triggers at most one JWKS refetch per this many seconds. */
    public const JWKS_MIN_REFETCH_SECONDS = 30;
    private const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv'];

    private string $tenant;
    /**
     * The api keys, by key holder. The key is kept outside the instance, so var_dump, var_export,
     * print_r, (array) casts, serialize and the debug dumpers of an instance never show it. The
     * holder is an empty object that a clone shares, so a clone keeps the key; it is dropped with
     * the last client that uses it.
     *
     * @var \WeakMap<object, ?string>|null
     */
    private static ?\WeakMap $apiKeys = null;
    private object $keyHolder;
    private string $apiUrl;
    private ?string $applicationId;
    private array $registeredPermissions = [];

    /** Seconds to cache discovery and the JWKS in-memory before refetching. */
    private int $jwksTtl;
    /** Clock-skew tolerance (seconds) applied to exp/nbf/iat. */
    private int $leeway;
    private string $issuer;
    /** @var string[] */
    private array $audiences;
    /** @var string[] the algorithms this API's tokens may use. */
    private array $algorithms;

    private ?array $jwks = null;
    private int $jwksFetchedAt = 0;
    private ?string $jwksUri = null;
    private int $jwksUriFetchedAt = 0;
    private ?string $pqJwksUri = null;
    private ?array $pqJwks = null;
    private int $pqJwksFetchedAt = 0;
    private bool $acceptMlDsa87 = false;

    /**
     * @param string               $tenant   the project slug
     * @param string|null          $apiKey   only needed for sync()
     * @param string|null          $issuer   the project's issuer URL; defaults to https://<tenant>.authfi.io.
     *                                       Discovery, the JWKS and the expected `iss` all come from it.
     * @param string|string[]|null $audience the `aud` value(s) your API accepts. Required to verify tokens:
     *                                       with none configured every token is refused.
     * @param string[]|null        $algorithms the signature algorithms your API's tokens use, from RS256, ES256, EdDSA
     *                                       and ML-DSA-44. Null means RS256, ES256 and EdDSA. The token never chooses:
     *                                       once ML-DSA-44 is named only the named ones pass. Naming ML-DSA-44 needs
     *                                       PHP 8.4+ on OpenSSL 3.5+ (\RuntimeException otherwise); the composite
     *                                       ML-DSA-44-Ed25519 is not verified (\InvalidArgumentException).
     * @param bool                 $acceptMlDsa87AgentTokens opt-in, default false: also accept access tokens signed with the
     *                                       project's ML-DSA-87 key (`alg` ML-DSA-87), read by `kid` from the post-quantum
     *                                       key set. It adds ML-DSA-87 to the algorithms above; off, an ML-DSA-87 token is
     *                                       refused as an unsupported algorithm. Needs PHP 8.4+ on OpenSSL 3.5+
     *                                       (\RuntimeException otherwise).
     */
    public function __construct(
        string $tenant,
        #[\SensitiveParameter] ?string $apiKey = null,
        string $apiUrl = 'https://api.authfi.io',
        ?string $applicationId = null,
        int $jwksTtl = 300,
        int $leeway = 60,
        ?string $issuer = null,
        string|array|null $audience = null,
        ?array $algorithms = null,
        bool $acceptMlDsa87AgentTokens = false
    ) {
        $this->tenant = $tenant;
        self::$apiKeys ??= new \WeakMap();
        $this->keyHolder = new \stdClass();
        self::$apiKeys[$this->keyHolder] = $apiKey;
        $this->apiUrl = $apiUrl;
        $this->applicationId = $applicationId;
        $this->jwksTtl = $jwksTtl;
        $this->leeway = $leeway;
        $this->issuer = $this->validateIssuer($issuer ?? "https://{$tenant}.authfi.io");
        $this->audiences = $this->validateAudiences($audience);
        $this->acceptMlDsa87 = $acceptMlDsa87AgentTokens;
        $this->algorithms = $this->validateAlgorithms($algorithms);
    }

    /** A configuration object never prints its secret. */
    public function __debugInfo(): array {
        return ['tenant' => $this->tenant, 'issuer' => $this->issuer];
    }

    public function __serialize(): array {
        throw new \LogicException('AuthFI holds credentials and cannot be serialized');
    }

    /**
     * Authenticate request and return decoded claims.
     */
    public function authenticate($request = null): object {
        $token = $this->extractToken($request);
        if (!$token) {
            throw new AuthFIException('Missing authorization', 401);
        }
        return $this->verifyToken($token);
    }

    /**
     * Verify an access token and return its claims.
     *
     * Requires: a compact JWS of three parts; alg one of the configured algorithms (RS256, ES256 and EdDSA by
     * default; ML-DSA-44 when named; ML-DSA-87 when `acceptMlDsa87AgentTokens`), matching the issuer's
     * published key for the token's kid; typ at+jwt; a valid signature; iss equal to the
     * configured issuer; aud containing a configured audience; exp present and not past;
     * sub present; neither `cnf` nor `authfi_mandate` (a key-bound token is not a Bearer token). Any failure throws AuthFIException (401) with a fixed message that
     * never contains the token.
     *
     * @return object decoded claims (stdClass).
     * @throws AuthFIException on any verification failure.
     */
    public function verifyToken(#[\SensitiveParameter] string $token): object {
        if (strlen($token) > self::MAX_TOKEN_BYTES) {
            throw new AuthFIException('Invalid token', 401);
        }
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new AuthFIException('Invalid token', 401);
        }
        // Every segment is base64url without padding; the standard alphabet is not accepted.
        foreach ($parts as $part) {
            if (!preg_match('/\A[A-Za-z0-9_-]+\z/', $part)) {
                throw new AuthFIException('Invalid token', 401);
            }
        }

        $header = $this->decodeSegment($parts[0]);
        $alg = $header['alg'] ?? null;
        if ($alg === self::COMPOSITE) {
            throw new AuthFIException('Composite tokens are not supported', 401, self::COMPOSITE_UNSUPPORTED);
        }
        if (!is_string($alg) || !(in_array($alg, self::VERIFIED_ALGS, true) || ($this->acceptMlDsa87 && $alg === self::MLDSA87))) {
            throw new AuthFIException('Unsupported token algorithm', 401);
        }
        if (!in_array($alg, $this->algorithms, true)) {
            throw new AuthFIException('Token algorithm not allowed', 401, self::ALG_NOT_ALLOWED);
        }
        $typ = $header['typ'] ?? null;
        if (!is_string($typ) || !in_array(strtolower($typ), self::ACCESS_TOKEN_TYPES, true)) {
            throw new AuthFIException('Token is not an access token', 401);
        }
        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw new AuthFIException('Invalid token header', 401);
        }
        if (array_key_exists('crit', $header)) {
            throw new AuthFIException('Unsupported token header', 401);
        }

        if ($alg === self::MLDSA44 || $alg === self::MLDSA87) {
            $payload = $this->verifyMlDsa($alg, $parts, $kid);
            $this->validateClaims($payload);
            return $payload;
        }

        $key = $this->signingKey($kid, $alg);

        if ($alg === 'ES256') {
            $payload = $this->verifyEs256($parts, $key);
            $this->validateClaims($payload);
            return $payload;
        }

        // firebase/php-jwt verifies the signature against exactly this key and algorithm
        // and enforces exp/nbf/iat with the leeway; the claims below are ours.
        $previousLeeway = JWT::$leeway;
        JWT::$leeway = $this->leeway;
        try {
            $payload = JWT::decode($token, $key);
        } catch (\Throwable $e) {
            throw new AuthFIException($this->decodeFailure($e), 401);
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        $this->validateClaims($payload);
        return $payload;
    }

    /**
     * Verify an ML-DSA-44 or ML-DSA-87 token: the signature is over `header.payload` with an empty context
     * (RFC 9964), 2420 or 4627 bytes, checked by openssl against the key published by `kid` in the post-quantum key
     * set only. The key must carry the header's own `alg`: there is no fallback to another key or algorithm.
     *
     * @param string[] $parts the three compact segments.
     */
    private function verifyMlDsa(string $alg, array $parts, string $kid): object {
        $jwk = $this->findJwk($this->readablePqJwks(false), $kid) ?? $this->findJwk($this->readablePqJwks(true), $kid);
        if ($jwk === null) {
            throw new AuthFIException('Unknown signing key', 401);
        }
        if (!$this->mlDsaValid($alg, $this->mlDsaPem($alg, $jwk), $this->b64urlDecode($parts[2]), $parts[0] . '.' . $parts[1])) {
            throw new AuthFIException('Invalid token signature', 401);
        }
        $json = base64_decode(strtr($parts[1], '-_', '+/'), true);
        $payload = $json === false ? null : json_decode($json, false);
        if (!is_object($payload)) {
            throw new AuthFIException('Invalid token', 401);
        }
        $this->checkTimes($payload);
        return $payload;
    }

    /** One ML-DSA check with an empty context: false for a wrong length, a key openssl cannot load, or a signature that does not verify. */
    private function mlDsaValid(string $alg, string $pem, string $sig, string $message): bool {
        if (strlen($sig) !== ($alg === self::MLDSA87 ? self::MLDSA87_SIGNATURE_BYTES : self::MLDSA44_SIGNATURE_BYTES)) {
            return false;
        }
        $key = @openssl_pkey_get_public($pem);
        $ok = $key !== false && @openssl_verify($message, $sig, $key, 0) === 1;
        $this->drainOpensslErrors();
        return $ok;
    }

    /** The PEM of an AKP (RFC 9964) JWK for `$alg`; a key that is not one for exactly this alg is refused. */
    private function mlDsaPem(string $alg, array $jwk): string {
        if (($jwk['kty'] ?? null) !== 'AKP' || ($jwk['alg'] ?? null) !== $alg) {
            throw new AuthFIException('Signing key does not match token algorithm', 401);
        }
        $is87 = $alg === self::MLDSA87;
        $raw = $this->b64urlDecode((string) ($jwk['pub'] ?? ''));
        if (strlen($raw) !== ($is87 ? self::MLDSA87_PUBLIC_BYTES : self::MLDSA44_PUBLIC_BYTES)) {
            throw new AuthFIException('Signing key does not match token algorithm', 401);
        }
        return self::spkiPem(hex2bin($is87 ? self::MLDSA87_SPKI_PREFIX : self::MLDSA44_SPKI_PREFIX) . $raw);
    }

    private static function spkiPem(string $der): string {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    /** Empty openssl's error queue, so a refused signature leaves nothing for a later call to read. */
    private function drainOpensslErrors(): void {
        while (openssl_error_string() !== false) {
        }
    }

    /** The post-quantum key set, or a refusal that names it: a set that cannot be read refuses the token. */
    private function readablePqJwks(bool $force): array {
        try {
            return $this->fetchPqJwks($force);
        } catch (AuthFIException $e) {
            throw new AuthFIException('Post-quantum key set unavailable', 401, self::KEYSET_UNAVAILABLE);
        }
    }

    /**
     * Verify an ES256 token: the 64-byte raw r||s JWS signature is converted to DER and checked
     * with openssl over SHA-256 against the P-256 key. Any other signature length is refused,
     * which includes a DER-encoded signature.
     *
     * @param string[] $parts the three compact segments.
     */
    private function verifyEs256(array $parts, Key $key): object {
        $sig = $this->b64urlDecode($parts[2]);
        if (strlen($sig) !== 64) {
            throw new AuthFIException('Invalid token signature', 401);
        }
        $der = $this->rawEcSignatureToDer($sig);
        $ok = openssl_verify($parts[0] . '.' . $parts[1], $der, $key->getKeyMaterial(), OPENSSL_ALGO_SHA256);
        if ($ok !== 1) {
            throw new AuthFIException('Invalid token signature', 401);
        }
        $json = base64_decode(strtr($parts[1], '-_', '+/'), true);
        $payload = $json === false ? null : json_decode($json, false);
        if (!is_object($payload)) {
            throw new AuthFIException('Invalid token', 401);
        }
        $this->checkTimes($payload);
        return $payload;
    }

    /** exp, nbf and iat against the clock and the leeway. */
    private function checkTimes(object $payload): void {
        $now = $this->now();
        if (isset($payload->nbf) && is_numeric($payload->nbf) && $payload->nbf > $now + $this->leeway) {
            throw new AuthFIException('Token not yet valid', 401);
        }
        if (isset($payload->iat) && is_numeric($payload->iat) && $payload->iat > $now + $this->leeway) {
            throw new AuthFIException('Token not yet valid', 401);
        }
        if (isset($payload->exp) && is_numeric($payload->exp) && $now - $this->leeway >= $payload->exp) {
            throw new AuthFIException('Token expired', 401);
        }
    }

    /** Encode a raw 64-byte r||s ECDSA signature as an ASN.1 DER SEQUENCE of two INTEGERs. */
    private function rawEcSignatureToDer(string $sig): string {
        $int = static function (string $v): string {
            $v = ltrim($v, "\0");
            if ($v === '' || ord($v[0]) >= 0x80) {
                $v = "\0" . $v;
            }
            return "\x02" . chr(strlen($v)) . $v;
        };
        $body = $int(substr($sig, 0, 32)) . $int(substr($sig, 32, 32));
        return "\x30" . chr(strlen($body)) . $body;
    }

    private function decodeFailure(\Throwable $e): string {
        return match (true) {
            $e instanceof \Firebase\JWT\ExpiredException => 'Token expired',
            $e instanceof \Firebase\JWT\BeforeValidException => 'Token not yet valid',
            $e instanceof \Firebase\JWT\SignatureInvalidException => 'Invalid token signature',
            default => 'Invalid token',
        };
    }

    private function validateClaims(object $claims): void {
        if (($claims->iss ?? null) !== $this->issuer) {
            throw new AuthFIException('Invalid token issuer', 401);
        }

        if ($this->audiences === []) {
            throw new AuthFIException('Token audience not configured', 401);
        }
        $aud = $claims->aud ?? null;
        $aud = is_string($aud) ? [$aud] : $aud;
        if (!is_array($aud) || array_intersect($this->audiences, array_filter($aud, 'is_string')) === []) {
            throw new AuthFIException('Invalid token audience', 401);
        }

        $exp = $claims->exp ?? null;
        if (!is_int($exp) && !is_float($exp)) {
            throw new AuthFIException('Invalid token expiry', 401);
        }

        $sub = $claims->sub ?? null;
        if (!is_string($sub) || $sub === '') {
            throw new AuthFIException('Invalid token subject', 401);
        }

        if (($claims->cnf ?? null) !== null || ($claims->authfi_mandate ?? null) !== null) {
            throw new AuthFIException('A sender-constrained token was presented as a Bearer token.', 401, self::DPOP_PROOF_REQUIRED);
        }
    }

    private function isLoopback(string $host): bool {
        return in_array($host, ['localhost', '127.0.0.1', '::1', '[::1]'], true);
    }

    private function validateIssuer(string $value): string {
        $u = parse_url($value);
        $ok = is_array($u) && isset($u['scheme'], $u['host'])
            && !isset($u['query']) && !isset($u['fragment']) && !isset($u['user']) && !isset($u['pass'])
            && ($u['path'] ?? '') === '' && !str_ends_with($value, '/')
            && ($u['scheme'] === 'https' || ($u['scheme'] === 'http' && $this->isLoopback($u['host'])));
        if (!$ok) {
            throw new \InvalidArgumentException('issuer must be an https URL (http only for localhost) with no path, query or trailing slash');
        }
        return $value;
    }

    /**
     * @param string[]|null $value
     * @return string[]
     */
    private function validateAlgorithms(?array $value): array {
        if ($value === null && !$this->acceptMlDsa87) {
            return self::ALLOWED_ALGS;
        }
        $names = $value === null ? self::ALLOWED_ALGS : array_values(array_unique($value));
        if ($names === [] || array_filter($names, 'is_string') !== $names) {
            throw new \InvalidArgumentException('algorithms is empty or not a list of names: omit it for the default, or name the algorithms of your API');
        }
        if (in_array(self::COMPOSITE, $names, true)) {
            throw new \InvalidArgumentException('algorithms names ML-DSA-44-Ed25519, which the PHP SDK does not verify (' . self::COMPOSITE_UNSUPPORTED . ')');
        }
        $unknown = array_diff($names, $this->acceptMlDsa87 ? [...self::VERIFIED_ALGS, self::MLDSA87] : self::VERIFIED_ALGS);
        if ($unknown !== []) {
            throw new \InvalidArgumentException('algorithms names ' . implode(', ', $unknown) . ', which this SDK does not verify (' . implode(', ', self::VERIFIED_ALGS) . ')');
        }
        if ($this->acceptMlDsa87) {
            $names[] = self::MLDSA87;
            $names = array_values(array_unique($names));
        }
        foreach ([self::MLDSA44, self::MLDSA87] as $pq) {
            if (in_array($pq, $names, true) && !$this->mlDsaAvailable($pq)) {
                throw new \RuntimeException($pq . ' needs PHP 8.4 or later on OpenSSL 3.5 or later (this is PHP ' . PHP_VERSION . ', ' . OPENSSL_VERSION_TEXT . ')');
            }
        }
        return $names;
    }

    /** The seam the constructor asks whether `$alg` (ML-DSA-44 or ML-DSA-87) can be verified here. */
    protected function mlDsaAvailable(string $alg = self::MLDSA44): bool {
        return self::mlDsaSupported($alg);
    }

    /** Whether this PHP and its OpenSSL can verify `$alg`: PHP 8.4+ (a digest-less openssl_verify), found by loading a key. */
    public static function mlDsaSupported(string $alg = self::MLDSA44): bool {
        if (PHP_VERSION_ID < 80400) {
            return false;
        }
        $pem = $alg === self::MLDSA87
            ? self::spkiPem(hex2bin(self::MLDSA87_SPKI_PREFIX) . str_repeat("\0", self::MLDSA87_PUBLIC_BYTES))
            : self::spkiPem(hex2bin(self::MLDSA44_SPKI_PREFIX) . str_repeat("\0", self::MLDSA44_PUBLIC_BYTES));
        $ok = @openssl_pkey_get_public($pem) !== false;
        while (openssl_error_string() !== false) {
        }
        return $ok;
    }

    /**
     * AuthFI's own audiences name the gateway, not your API. Accepting one would let a
     * token minted for the gateway be replayed at your API.
     *
     * @param string|string[]|null $value
     * @return string[]
     */
    private function validateAudiences(string|array|null $value): array {
        $list = array_values(array_filter(array_map('strval', (array) $value), fn($a) => $a !== ''));
        foreach ($list as $a) {
            if ($this->isOwnAudience($a)) {
                throw new \InvalidArgumentException("audience $a is AuthFI's own; use your API's client id");
            }
        }
        return $list;
    }

    /**
     * An audience is AuthFI's own when it is the issuer or a URL under it, compared after the
     * scheme and host are lower-cased and a default port is dropped.
     */
    private function isOwnAudience(string $audience): bool {
        $issuer = $this->normalizeUrl($this->issuer);
        $candidate = $this->normalizeUrl($audience);
        return $candidate === $issuer || str_starts_with($candidate, $issuer . '/');
    }

    private function normalizeUrl(string $value): string {
        $u = parse_url($value);
        if (!is_array($u) || !isset($u['scheme'], $u['host']) || !in_array(strtolower($u['scheme']), ['http', 'https'], true)) {
            return $value;
        }
        $scheme = strtolower($u['scheme']);
        $port = $u['port'] ?? ($scheme === 'https' ? 443 : 80);
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . rtrim(strtolower($u['host']), '.') . ($port === $default ? '' : ':' . $port) . ($u['path'] ?? '');
    }

    private function decodeSegment(string $segment): array {
        $json = base64_decode(strtr($segment, '-_', '+/'), true);
        $obj = $json === false ? null : json_decode($json, true);
        if (!is_array($obj) || array_is_list($obj)) {
            throw new AuthFIException('Invalid token', 401);
        }
        return $obj;
    }

    /** The key published for $kid as a php-jwt Key, for the token's alg. */
    private function signingKey(string $kid, string $alg): Key {
        $jwk = $this->findJwk($this->fetchJwks(), $kid)
            ?? $this->findJwk($this->fetchJwks(true), $kid);
        if ($jwk === null) {
            throw new AuthFIException('Unknown signing key', 401);
        }
        if (isset($jwk['alg']) && $jwk['alg'] !== $alg) {
            throw new AuthFIException('Signing key does not match token algorithm', 401);
        }
        $kty = $jwk['kty'] ?? null;
        if ($alg === 'RS256') {
            // RSA keys must be at least 2048 bits.
            if ($kty !== 'RSA' || $this->bitLength($this->b64urlDecode((string) ($jwk['n'] ?? ''))) < 2048) {
                throw new AuthFIException('Signing key does not match token algorithm', 401);
            }
        } elseif ($alg === 'ES256') {
            return $this->es256Key($jwk, $kty);
        } elseif ($kty !== 'OKP' || ($jwk['crv'] ?? null) !== 'Ed25519'
            || strlen($this->b64urlDecode((string) ($jwk['x'] ?? ''))) !== 32) {
            throw new AuthFIException('Signing key does not match token algorithm', 401);
        }
        try {
            $key = JWK::parseKey($jwk, $alg);
        } catch (\Throwable $e) {
            throw new AuthFIException('Invalid signing key', 401);
        }
        if ($key === null) {
            throw new AuthFIException('Invalid signing key', 401);
        }
        return $key;
    }

    /** A P-256 key from an EC JWK, as a PEM public key. A point off the curve is refused by openssl. */
    private function es256Key(array $jwk, mixed $kty): Key {
        $x = $this->b64urlDecode((string) ($jwk['x'] ?? ''));
        $y = $this->b64urlDecode((string) ($jwk['y'] ?? ''));
        if ($kty !== 'EC' || ($jwk['crv'] ?? null) !== 'P-256' || strlen($x) !== 32 || strlen($y) !== 32) {
            throw new AuthFIException('Signing key does not match token algorithm', 401);
        }
        $der = hex2bin(self::P256_SPKI_PREFIX) . "\x04" . $x . $y;
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        if (openssl_pkey_get_public($pem) === false) {
            throw new AuthFIException('Invalid signing key', 401);
        }
        return new Key($pem, 'ES256');
    }

    /** The bit length of a big-endian unsigned integer. */
    private function bitLength(string $bytes): int {
        $bytes = ltrim($bytes, "\0");
        return $bytes === '' ? 0 : (strlen($bytes) - 1) * 8 + strlen(decbin(ord($bytes[0])));
    }

    private function b64urlDecode(string $s): string {
        $d = base64_decode(strtr($s, '-_', '+/'), false);
        return $d === false ? '' : $d;
    }

    private function findJwk(array $doc, string $kid): ?array {
        foreach ($doc['keys'] ?? [] as $k) {
            if (!is_array($k) || ($k['kid'] ?? null) !== $kid) {
                continue;
            }
            if (isset($k['use']) && $k['use'] !== 'sig') {
                continue;
            }
            foreach (self::PRIVATE_JWK_MEMBERS as $m) {
                if (array_key_exists($m, $k)) {
                    continue 2;
                }
            }
            return $k;
        }
        return null;
    }

    protected function now(): int {
        return time();
    }

    /**
     * The issuer's JWKS, at the jwks_uri its discovery document names. Cached for $jwksTtl
     * seconds. $force (an unknown kid) bypasses the cache, but only once per
     * JWKS_MIN_REFETCH_SECONDS. A failure is never cached.
     *
     * @throws AuthFIException if the JWKS cannot be fetched or parsed.
     */
    private function fetchJwks(bool $force = false): array {
        $now = $this->now();
        $age = $now - $this->jwksFetchedAt;
        if ($this->jwks !== null) {
            if (!$force && $age < $this->jwksTtl) {
                return $this->jwks;
            }
            if ($force && $age < self::JWKS_MIN_REFETCH_SECONDS) {
                return $this->jwks;
            }
        }
        $doc = $this->fetchJwksDocument($this->discoverJwksUri($now));
        $this->jwks = $doc;
        $this->jwksFetchedAt = $now;
        return $doc;
    }

    /**
     * The post-quantum JWKS: cached and refetched on the same rules as the classical one, kept apart from it.
     *
     * @throws AuthFIException if it cannot be fetched or parsed.
     */
    private function fetchPqJwks(bool $force = false): array {
        $now = $this->now();
        $age = $now - $this->pqJwksFetchedAt;
        if ($this->pqJwks !== null) {
            if (!$force && $age < $this->jwksTtl) {
                return $this->pqJwks;
            }
            if ($force && $age < self::JWKS_MIN_REFETCH_SECONDS) {
                return $this->pqJwks;
            }
        }
        $this->discoverJwksUri($now);
        if ($this->pqJwksUri === null) {
            throw new AuthFIException('Discovery document has no valid authfi_pq_jwks_uri', 401);
        }
        $doc = $this->fetchJwksDocument($this->pqJwksUri);
        $this->pqJwks = $doc;
        $this->pqJwksFetchedAt = $now;
        return $doc;
    }

    private function fetchJwksDocument(string $uri): array {
        $doc = $this->fetchJson($uri);
        if (!isset($doc['keys']) || !is_array($doc['keys'])) {
            throw new AuthFIException('Invalid JWKS response', 401);
        }
        return $doc;
    }

    /**
     * The jwks_uri from <issuer>/.well-known/openid-configuration, falling back to
     * oauth-authorization-server. The document's issuer must equal ours. The post-quantum key
     * set's URI is learned from the same document: `authfi_pq_jwks_uri`, else
     * <issuer>/.well-known/jwks-pq.json; an unusable one leaves it null and refuses only
     * post-quantum tokens.
     */
    private function discoverJwksUri(int $now): string {
        if ($this->jwksUri !== null && ($now - $this->jwksUriFetchedAt) < $this->jwksTtl) {
            return $this->jwksUri;
        }
        $doc = null;
        foreach (['openid-configuration', 'oauth-authorization-server'] as $name) {
            try {
                $candidate = $this->fetchJson("{$this->issuer}/.well-known/{$name}");
                if ($candidate !== [] && !array_is_list($candidate)) {
                    $doc = $candidate;
                    break;
                }
            } catch (AuthFIException $e) {
                continue;
            }
        }
        if ($doc === null) {
            throw new AuthFIException('Discovery failed', 401);
        }
        if (($doc['issuer'] ?? null) !== $this->issuer) {
            throw new AuthFIException('Discovery issuer mismatch', 401);
        }
        $uri = $this->checkedJwksUri($doc['jwks_uri'] ?? null);
        if ($uri === null) {
            throw new AuthFIException('Discovery document has no valid jwks_uri', 401);
        }
        $this->pqJwksUri = $this->checkedJwksUri($doc['authfi_pq_jwks_uri'] ?? $this->issuer . self::PQ_JWKS_PATH);
        $this->jwksUri = $uri;
        $this->jwksUriFetchedAt = $now;
        return $uri;
    }

    private function checkedJwksUri(mixed $uri): ?string {
        $u = is_string($uri) ? parse_url($uri) : false;
        // Plain http is allowed only for a loopback jwks_uri of a loopback http issuer, so a remote
        // issuer cannot point the SDK at a service on this host.
        $localHttp = is_array($u) && ($u['scheme'] ?? '') === 'http' && $this->isLoopback($u['host'] ?? '')
            && str_starts_with($this->issuer, 'http://');
        if (!is_array($u) || !isset($u['scheme'], $u['host']) || !($u['scheme'] === 'https' || $localHttp)) {
            return null;
        }
        return $uri;
    }

    private function fetchJson(string $url): array {
        [$status, $body] = $this->httpGet($url);
        if ($status !== 200) {
            throw new AuthFIException("Fetch failed: HTTP $status", 401);
        }
        $data = json_decode($body, true);
        if (!is_array($data)) {
            throw new AuthFIException('Fetch failed: not JSON', 401);
        }
        return $data;
    }

    /**
     * One GET: no redirects followed, bounded time and size.
     *
     * @return array{0:int,1:string} status and body
     */
    protected function httpGet(string $url): array {
        $ch = curl_init($url);
        $body = '';
        $tooLarge = false;
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 10,
            // The edge refuses requests that carry no recognisable User-Agent.
            CURLOPT_USERAGENT => 'authfi-php/' . self::VERSION . ' (php ' . PHP_VERSION . ')',
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$body, &$tooLarge) {
                $body .= $chunk;
                if (strlen($body) > self::MAX_DOC_BYTES) {
                    $tooLarge = true;
                    return -1;
                }
                return strlen($chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($tooLarge) {
            throw new AuthFIException('Fetch failed: response too large', 401);
        }
        if ($ok === false) {
            throw new AuthFIException('Fetch failed: transport error', 401);
        }
        return [$status, $body];
    }

    /**
     * Check ALL permissions are present.
     */
    public function requirePermissions(object $claims, array $permissions): void {
        $userPerms = $claims->permissions ?? [];
        $missing = array_diff($permissions, $userPerms);

        foreach ($permissions as $p) {
            $this->registerPermission($p);
        }

        if (!empty($missing)) {
            throw new AuthFIException('Missing permissions: ' . implode(', ', $missing), 403);
        }
    }

    /**
     * Check ANY role matches.
     */
    public function requireRole(object $claims, array $roles): void {
        $userRoles = $claims->roles ?? [];
        foreach ($roles as $r) {
            if (in_array($r, $userRoles)) return;
        }
        throw new AuthFIException('Insufficient role', 403);
    }

    public function registerPermission(string $name, ?string $description = null): void {
        $this->registeredPermissions[$name] = $description;
    }

    /**
     * Sync registered permissions with AuthFI. Call on deployment/startup.
     */
    public function sync(): void {
        if (empty($this->registeredPermissions)) return;
        $apiKey = self::$apiKeys[$this->keyHolder] ?? null;
        if ($apiKey === null || $apiKey === '') {
            throw new AuthFIException('apiKey is required to sync permissions', 500);
        }

        $perms = [];
        foreach ($this->registeredPermissions as $name => $desc) {
            $p = ['name' => $name];
            if ($desc) $p['description'] = $desc;
            $perms[] = $p;
        }

        $body = ['permissions' => $perms];
        if ($this->applicationId) $body['application_id'] = $this->applicationId;

        // No /manage/ prefix exists on the platform; those routes are /v1/*.
        $url = "{$this->apiUrl}/{$this->tenant}/v1/permissions/sync";
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => 'PUT',
            CURLOPT_POSTFIELDS => json_encode($body),
            CURLOPT_HTTPHEADER => [
                'X-API-Key: ' . $apiKey,
                'Content-Type: application/json',
            ],
            CURLOPT_RETURNTRANSFER => true,
        ]);

        $response = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($status < 400) {
            $data = json_decode($response);
            error_log("[authfi] Synced {$data->synced} permissions ({$data->total} total)");
        } else {
            error_log("[authfi] Sync failed: HTTP $status");
        }
    }

    private function extractToken($request): ?string {
        // Laravel Request
        if ($request && method_exists($request, 'bearerToken')) {
            return $request->bearerToken();
        }
        // Raw PHP
        $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if (str_starts_with($auth, 'Bearer ')) {
            return substr($auth, 7);
        }
        return null;
    }
}

class AuthFIException extends \RuntimeException {
    public int $status;
    /** A stable name for the refusals a caller may act on (AuthFI::ALG_NOT_ALLOWED, KEYSET_UNAVAILABLE, COMPOSITE_UNSUPPORTED); null for the rest. */
    public ?string $errorCode;
    public function __construct(string $message, int $status = 401, ?string $errorCode = null) {
        parent::__construct($message);
        $this->status = $status;
        $this->errorCode = $errorCode;
    }
}
