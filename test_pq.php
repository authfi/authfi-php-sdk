<?php
/**
 * AuthFI PHP SDK: ML-DSA-44 verification against the shared vectors in testdata/pq.
 * Run: php test_pq.php
 *
 * ML-DSA-44 needs PHP 8.4+ on OpenSSL 3.5+. Where it is older the vector tests skip and the refusal tests
 * run; AUTHFI_REQUIRE_PQ=1 (set by the OpenSSL 3.5 CI job) turns a skip into a failure. The composite
 * ML-DSA-44-Ed25519 is not verified by this SDK: every composite vector must be refused.
 */

if (is_file(__DIR__ . '/vendor/autoload.php')) {
    require_once __DIR__ . '/vendor/autoload.php';
}
require_once __DIR__ . '/AuthFI.php';

$passed = 0;
$failed = 0;
$skipped = 0;
const PQ_ISSUER = 'https://vectors.authfi.test';
const PQ_AUDIENCE = 'vectors-api';
const CLASSICAL_URI = PQ_ISSUER . '/jwks';
const PQ_URI = PQ_ISSUER . '/.well-known/jwks-pq.json';
const PQ_PIN = ['ES256', 'ML-DSA-44'];

function test(string $name, callable $fn, bool $needsPq = false): void {
    global $passed, $failed, $skipped;
    if ($needsPq && !AuthFI::mlDsaSupported()) {
        if (getenv('AUTHFI_REQUIRE_PQ') === '1') {
            echo "  ✗ $name — AUTHFI_REQUIRE_PQ is set but this PHP and OpenSSL cannot verify ML-DSA-44\n";
            $failed++;
        } else {
            echo "  - $name (skipped: needs PHP 8.4+ on OpenSSL 3.5+)\n";
            $skipped++;
        }
        return;
    }
    try {
        $fn();
        echo "  ✓ $name\n";
        $passed++;
    } catch (PqUnavailable $e) {
        if (getenv('AUTHFI_REQUIRE_PQ') === '1') {
            echo "  ✗ $name — AUTHFI_REQUIRE_PQ is set but this PHP and OpenSSL cannot verify ML-DSA-44\n";
            $failed++;
        } else {
            echo "  - $name (skipped: needs PHP 8.4+ on OpenSSL 3.5+)\n";
            $skipped++;
        }
    } catch (Throwable $e) {
        echo "  ✗ $name — {$e->getMessage()}\n";
        $failed++;
    }
}

function eq(mixed $expected, mixed $actual, string $msg = ''): void {
    if ($expected !== $actual) {
        throw new RuntimeException('Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . " $msg");
    }
}

function vec(string $name): array {
    return json_decode(file_get_contents(__DIR__ . '/testdata/pq/' . $name), true, 512, JSON_THROW_ON_ERROR);
}

/** Raised by sdk() when a test pins ML-DSA-44 on a PHP that cannot verify it. */
class PqUnavailable extends RuntimeException {
}

class PqAuthFI extends AuthFI {
    /** @var callable */
    public $web;
    public array $calls = [];
    public int $clock = 0;
    public bool $pqAvailable = true;
    protected function httpGet(string $url): array {
        $this->calls[] = $url;
        return ($this->web)($url);
    }
    protected function now(): int {
        return $this->clock ?: time();
    }
    protected function mlDsaAvailable(string $alg = AuthFI::MLDSA44): bool {
        return $this->pqAvailable && parent::mlDsaAvailable($alg);
    }
}

function web(?array $classical = null, ?array $pq = null, array $discovery = [], bool $pqMissing = false, array $extraClassical = []): callable {
    $classical ??= vec('jwks-classical.json');
    $classical['keys'] = array_merge($classical['keys'], $extraClassical);
    $routes = [
        PQ_ISSUER . '/.well-known/openid-configuration' => $discovery + ['issuer' => PQ_ISSUER, 'jwks_uri' => CLASSICAL_URI],
        CLASSICAL_URI => $classical,
    ];
    if (!$pqMissing) {
        $routes[PQ_URI] = $pq ?? vec('jwks-pq.json');
    }
    if (isset($discovery['authfi_pq_jwks_uri']) && !$pqMissing) {
        $routes[$discovery['authfi_pq_jwks_uri']] = $pq ?? vec('jwks-pq.json');
    }
    return function (string $url) use ($routes) {
        $r = $routes[$url] ?? null;
        return $r === null ? [404, 'not found'] : [200, json_encode($r)];
    };
}

function sdk(?callable $web = null, ?array $algorithms = PQ_PIN): PqAuthFI {
    if ($algorithms !== null && in_array(AuthFI::MLDSA44, $algorithms, true) && !AuthFI::mlDsaSupported()) {
        throw new PqUnavailable();
    }
    $a = new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $algorithms);
    $a->web = $web ?? web();
    return $a;
}

function code_of(PqAuthFI $a, string $token): ?string {
    try {
        $a->verifyToken($token);
    } catch (AuthFIException $e) {
        eq(401, $e->status);
        return $e->errorCode ?? $e->getMessage();
    }
    return null;
}

function token_named(string $name): string {
    foreach (vec('tokens.json')['tokens'] as $t) {
        if ($t['name'] === $name) {
            return $t['token'];
        }
    }
    throw new RuntimeException("no vector $name");
}

echo "\nShared token vectors\n";

test('the vector set is whole', function () {
    eq(30, count(vec('tokens.json')['tokens']));
}, false);

$messages = [
    'mldsa44_expired' => 'Token expired',
    'mldsa44_kid_not_in_pq_jwks' => 'Unknown signing key',
    'mldsa44_alg_names_composite_key' => 'Signing key does not match token algorithm',
    'mldsa44_tampered_payload' => 'Invalid token signature',
    'mldsa44_tampered_signature' => 'Invalid token signature',
    'mldsa44_truncated_signature' => 'Invalid token signature',
    'mldsa44_wrong_key' => 'Invalid token signature',
    'mldsa44_only_in_classical_jwks' => AuthFI::KEYSET_UNAVAILABLE,
    'mldsa44_header_with_composite_signature' => 'Invalid token signature',
    'alg_none' => 'Invalid token',
    'alg_mldsa65_not_allowed' => 'Unsupported token algorithm',
    'alg_hs256' => 'Unsupported token algorithm',
    'alg_lowercase' => 'Unsupported token algorithm',
    'alg_composite_es256_not_allowed' => 'Unsupported token algorithm',
];
foreach (vec('tokens.json')['tokens'] as $v) {
    $headerAlg = json_decode(base64_decode(strtr(explode('.', $v['token'])[0], '-_', '+/')), true)['alg'] ?? null;
    test($v['name'], function () use ($v, $messages, $headerAlg) {
        $a = sdk(web(pqMissing: $v['jwks'] === 'classical'));
        if ($headerAlg === AuthFI::COMPOSITE) {
            // This SDK does not verify the composite: even a valid one is refused, with the documented code.
            eq(AuthFI::COMPOSITE_UNSUPPORTED, code_of($a, $v['token']));
            return;
        }
        if ($v['valid']) {
            eq('user-1', $a->verifyToken($v['token'])->sub);
            return;
        }
        $code = code_of($a, $v['token']);
        if ($code === null) {
            throw new RuntimeException('a vector marked invalid was accepted');
        }
        if (isset($messages[$v['name']])) {
            eq($messages[$v['name']], $code);
        }
    }, $headerAlg === AuthFI::MLDSA44 && $v['jwks'] !== 'classical' || $v['name'] === 'mldsa44_valid');
}

echo "\nPinning\n";

foreach (vec('pinning.json')['cases'] as $c) {
    test('pin: ' . $c['name'], function () use ($c) {
        $pin = $c['pin'];
        $extra = vec('pinning.json')['extra_classical_keys'];
        if ($pin !== null && in_array(AuthFI::COMPOSITE, $pin, true)) {
            // The composite cannot be named: that is a configuration error here.
            try {
                new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $pin);
            } catch (InvalidArgumentException $e) {
                return;
            }
            throw new RuntimeException('naming the composite did not fail');
        }
        $a = sdk(web(extraClassical: $extra), $pin);
        $headerAlg = json_decode(base64_decode(strtr(explode('.', $c['token'])[0], '-_', '+/')), true)['alg'] ?? null;
        if ($headerAlg === AuthFI::COMPOSITE) {
            eq(AuthFI::COMPOSITE_UNSUPPORTED, code_of($a, $c['token']));
        } elseif ($c['valid']) {
            eq('user-1', $a->verifyToken($c['token'])->sub);
        } else {
            eq(AuthFI::ALG_NOT_ALLOWED, code_of($a, $c['token']));
        }
    }, ($c['pin'] !== null && in_array('ML-DSA-44', $c['pin'], true)));
}

foreach (vec('pinning.json')['invalid_pins'] as $c) {
    test('invalid pin: ' . $c['name'], function () use ($c) {
        try {
            new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $c['pin']);
        } catch (InvalidArgumentException $e) {
            return;
        }
        throw new RuntimeException('the pin was accepted');
    });
}

test('a composite pin is a configuration error and says why', function () {
    try {
        new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: ['ML-DSA-44-Ed25519']);
    } catch (InvalidArgumentException $e) {
        eq(true, str_contains($e->getMessage(), AuthFI::COMPOSITE_UNSUPPORTED));
        return;
    }
    throw new RuntimeException('accepted');
});

test('the default pin refuses an ML-DSA-44 token before any key fetch', function () {
    $a = sdk(null, null);
    eq(AuthFI::ALG_NOT_ALLOWED, code_of($a, token_named('mldsa44_valid')));
    eq([], $a->calls);
});

test('a composite token is refused before any key fetch, whatever the pin', function () {
    foreach ([null, PQ_PIN] as $pin) {
        $a = sdk(null, $pin);
        eq(AuthFI::COMPOSITE_UNSUPPORTED, code_of($a, token_named('composite_valid')));
        eq([], $a->calls);
    }
});

test('naming ML-DSA-44 where it cannot be verified is a configuration error', function () {
    $a = new class(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE) extends PqAuthFI {
    };
    $refused = false;
    try {
        $b = new class(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: ['ML-DSA-44']) extends PqAuthFI {
            protected function mlDsaAvailable(string $alg = AuthFI::MLDSA44): bool {
                return false;
            }
        };
    } catch (RuntimeException $e) {
        $refused = str_contains($e->getMessage(), 'OpenSSL 3.5');
    }
    eq(true, $refused);
    eq(true, $a instanceof AuthFI);
});

test('unknown or malformed algorithm lists are configuration errors', function () {
    foreach ([['none'], ['ML-DSA-65'], [], [5]] as $bad) {
        try {
            new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $bad);
            throw new RuntimeException('accepted ' . json_encode($bad));
        } catch (InvalidArgumentException $e) {
        }
    }
});

echo "\nKey sets\n";

test('a classical token never fetches the post-quantum set', function () {
    $a = sdk();
    eq('user-1', $a->verifyToken(token_named('es256_valid'))->sub);
    eq(false, in_array(PQ_URI, $a->calls, true));
});

test('an ML-DSA-44 token fetches only the post-quantum set', function () {
    $a = sdk();
    $a->verifyToken(token_named('mldsa44_valid'));
    eq(true, in_array(PQ_URI, $a->calls, true));
    eq(false, in_array(CLASSICAL_URI, $a->calls, true));
}, true);

test('discovery names the post-quantum key set', function () {
    $other = PQ_ISSUER . '/keys/pq.json';
    $routes = web(discovery: ['authfi_pq_jwks_uri' => $other]);
    $a = sdk($routes);
    eq('user-1', $a->verifyToken(token_named('mldsa44_valid'))->sub);
    eq(true, in_array($other, $a->calls, true));
}, true);

test('a bad post-quantum uri refuses only post-quantum tokens', function () {
    $a = sdk(web(discovery: ['authfi_pq_jwks_uri' => 'http://evil.example/pq'], pqMissing: true));
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($a, token_named('mldsa44_valid')));
    eq('user-1', $a->verifyToken(token_named('es256_valid'))->sub);
});

test('a post-quantum set that fails refuses the token and is not cached', function () {
    $a = sdk(web(pqMissing: true));
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($a, token_named('mldsa44_valid')));
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($a, token_named('mldsa44_valid')));
    eq(true, count(array_filter($a->calls, fn($u) => $u === PQ_URI)) >= 2);
});

test('a post-quantum set that is not a JWKS document refuses the token', function () {
    $a = sdk(web(pq: ['nope' => 1]));
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($a, token_named('mldsa44_valid')));
});

test('an unknown kid refetches the post-quantum set at most once per window', function () {
    $a = sdk();
    $a->clock = 1_800_000_000;
    $a->verifyToken(token_named('mldsa44_valid'));
    for ($i = 0; $i < 5; $i++) {
        eq('Unknown signing key', code_of($a, token_named('mldsa44_kid_not_in_pq_jwks')));
    }
    eq(1, count(array_filter($a->calls, fn($u) => $u === PQ_URI)));
    $a->clock += 31;
    code_of($a, token_named('mldsa44_kid_not_in_pq_jwks'));
    eq(2, count(array_filter($a->calls, fn($u) => $u === PQ_URI)));
}, true);

test('a post-quantum key that carries priv is not used', function () {
    $leaky = vec('jwks-pq.json');
    $leaky['keys'] = array_map(fn($k) => $k + ['priv' => 'AAAA'], $leaky['keys']);
    eq('Unknown signing key', code_of(sdk(web(pq: $leaky)), token_named('mldsa44_valid')));
});

test('a post-quantum key in the classical set is never used', function () {
    $mixed = vec('jwks-classical.json');
    $mixed['keys'] = array_merge($mixed['keys'], vec('jwks-pq.json')['keys']);
    $a = sdk(web(classical: $mixed, pqMissing: true));
    eq('user-1', $a->verifyToken(token_named('es256_valid'))->sub);
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($a, token_named('mldsa44_valid')));
});

test('a malformed post-quantum key is unusable', function () {
    foreach ([['pub' => 'AAAA'], ['pub' => '!!!'], ['kty' => 'OKP'], ['use' => 'enc'], ['alg' => 'ML-DSA-65']] as $bad) {
        $set = vec('jwks-pq.json');
        $set['keys'] = array_map(fn($k) => $bad + $k, $set['keys']);
        if (code_of(sdk(web(pq: $set)), token_named('mldsa44_valid')) === null) {
            throw new RuntimeException('accepted with ' . json_encode($bad));
        }
    }
});

echo "\nPrimitive\n";

test('wycheproof ML-DSA-44: empty-context cases match, a context makes a valid signature fail', function () {
    $a = sdk();
    $valid = new ReflectionMethod(AuthFI::class, 'mlDsaValid');
    $seen = 0;
    foreach (vec('kat-wycheproof-mldsa44-verify.json')['groups'] as $g) {
        $raw = hex2bin($g['publicKey']);
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(hex2bin('30820532300b06096086480165030403110382052100') . $raw), 64, "\n") . "-----END PUBLIC KEY-----\n";
        foreach ($g['tests'] as $t) {
            $ok = strlen($raw) === 1312 && $valid->invoke($a, 'ML-DSA-44', $pem, hex2bin($t['sig']), hex2bin($t['msg']));
            if ($t['ctx'] === '') {
                eq($t['result'] === 'valid', $ok, 'tcId ' . $t['tcId'] . ': ' . $t['comment']);
            } elseif ($ok) {
                throw new RuntimeException('a signature made under a context verified without it, tcId ' . $t['tcId']);
            }
            $seen++;
        }
    }
    eq(true, $seen >= 20);
}, true);

test('kernel-generated ML-DSA-44 vectors: the plain signature verifies, the context one does not', function () {
    $d = vec('kat-kernel-generated.json')['mldsa44'];
    $a = sdk();
    $valid = new ReflectionMethod(AuthFI::class, 'mlDsaValid');
    $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(hex2bin('30820532300b06096086480165030403110382052100') . hex2bin($d['public_key'])), 64, "\n") . "-----END PUBLIC KEY-----\n";
    eq(true, $valid->invoke($a, 'ML-DSA-44', $pem, hex2bin($d['signature']), hex2bin($d['message'])));
    eq(false, $valid->invoke($a, 'ML-DSA-44', $pem, hex2bin($d['ctx_signature']), hex2bin($d['message'])));
    eq(false, $valid->invoke($a, 'ML-DSA-44', $pem, 'short', hex2bin($d['message'])));
}, true);

echo "\nML-DSA-87 agent tokens (opt-in)\n";

const PQ87_PIN = ['ES256', 'ML-DSA-87'];

function web87(?array $pq = null, bool $pqMissing = false): callable {
    return web(pq: $pq ?? vec('jwks-pq-87.json'), pqMissing: $pqMissing);
}

/** An SDK with acceptMlDsa87AgentTokens on, over the ML-DSA-87 key set. */
function sdk87(?callable $web = null, ?array $algorithms = PQ87_PIN, bool $optIn = true): PqAuthFI {
    if (!AuthFI::mlDsaSupported(AuthFI::MLDSA87)) {
        throw new PqUnavailable();
    }
    $a = new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $algorithms, acceptMlDsa87AgentTokens: $optIn);
    $a->web = $web ?? web87();
    return $a;
}

function token87(string $name): string {
    foreach (vec('tokens-87.json')['tokens'] as $t) {
        if ($t['name'] === $name) {
            return $t['token'];
        }
    }
    throw new RuntimeException("no vector $name");
}

/** A compact token with a header and payload of our choosing and a signature of $sigBytes zero bytes. */
function forged(array $header, int $sigBytes): string {
    $b = fn(string $x) => rtrim(strtr(base64_encode($x), '+/', '-_'), '=');
    $payload = ['iss' => PQ_ISSUER, 'aud' => PQ_AUDIENCE, 'sub' => 'user-1', 'exp' => 4102444800, 'iat' => 1700000000];
    return $b(json_encode($header)) . '.' . $b(json_encode($payload)) . '.' . $b(str_repeat("\0", $sigBytes));
}

test('the ML-DSA-87 vector set is whole', function () {
    eq(22, count(vec('tokens-87.json')['tokens']));
    $sig = explode('.', token87('mldsa87_valid'))[2];
    eq(6170, strlen($sig));
    eq(2592, strlen(base64_decode(strtr(vec('jwks-pq-87.json')['keys'][0]['pub'], '-_', '+/'))));
});

$messages87 = [
    'mldsa87_expired' => 'Token expired',
    'mldsa87_kid_not_in_pq_jwks' => 'Unknown signing key',
    'mldsa87_alg_names_mldsa44_key' => 'Signing key does not match token algorithm',
    'mldsa87_tampered_payload' => 'Invalid token signature',
    'mldsa87_tampered_signature' => 'Invalid token signature',
    'mldsa87_truncated_signature' => 'Invalid token signature',
    'mldsa87_extended_signature' => 'Invalid token signature',
    'mldsa87_empty_signature' => 'Invalid token',
    'mldsa87_wrong_audience' => 'Invalid token audience',
    'alg_none_signed_with_87' => 'Unsupported token algorithm',
    'mldsa87_wrong_key' => 'Invalid token signature',
    'mldsa87_header_with_mldsa44_signature' => 'Invalid token signature',
    'mldsa87_only_in_classical_jwks' => AuthFI::KEYSET_UNAVAILABLE,
    'mldsa44_not_on_the_allow_list' => AuthFI::ALG_NOT_ALLOWED,
    'mldsa87_no_kid' => 'Invalid token header',
    'mldsa87_unknown_crit' => 'Unsupported token header',
    'alg_mldsa87_lowercase' => 'Unsupported token algorithm',
    'alg_mldsa87_ed25519_not_a_thing' => 'Unsupported token algorithm',
    'alg_mldsa87_trailing_space' => 'Unsupported token algorithm',
    'alg_hs256_signed_with_87' => 'Unsupported token algorithm',
];
foreach (vec('tokens-87.json')['tokens'] as $v) {
    test('87 vector: ' . $v['name'], function () use ($v, $messages87) {
        $a = sdk87(web87(pqMissing: $v['jwks'] === 'classical'));
        if ($v['valid']) {
            eq('user-1', $a->verifyToken($v['token'])->sub);
            return;
        }
        $code = code_of($a, $v['token']);
        if ($code === null) {
            throw new RuntimeException('a vector marked invalid was accepted');
        }
        if (isset($messages87[$v['name']])) {
            eq($messages87[$v['name']], $code);
        } else {
            throw new RuntimeException('no expected refusal for ' . $v['name'] . ': ' . $code);
        }
    }, true);
}

test('off: an ML-DSA-87 token is an unsupported algorithm and no key set is fetched, whatever the pin', function () {
    foreach ([null, ['ES256'], PQ_PIN] as $pin) {
        $a = sdk87(null, $pin, false);
        eq('Unsupported token algorithm', code_of($a, token87('mldsa87_valid')));
        eq([], $a->calls);
    }
}, true);

test('off: naming ML-DSA-87 in algorithms is a configuration error', function () {
    try {
        new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: PQ87_PIN);
    } catch (InvalidArgumentException $e) {
        return;
    }
    throw new RuntimeException('accepted');
});

test('off: the allow-list stays as it was', function () {
    eq(['RS256', 'ES256', 'EdDSA'], AuthFI::ALLOWED_ALGS);
    eq(['RS256', 'ES256', 'EdDSA', 'ML-DSA-44'], AuthFI::VERIFIED_ALGS);
});

test('on with no algorithms named: classical and ML-DSA-87 pass, ML-DSA-44 does not', function () {
    $a = sdk87(null, null);
    eq('user-1', $a->verifyToken(token87('mldsa87_valid'))->sub);
    eq('user-1', $a->verifyToken(token87('es256_valid'))->sub);
    eq(AuthFI::ALG_NOT_ALLOWED, code_of($a, token87('mldsa44_not_on_the_allow_list')));
}, true);

test('on beside ML-DSA-44: both verify, each against its own key', function () {
    $a = sdk87(null, ['ML-DSA-44']);
    eq('user-1', $a->verifyToken(token87('mldsa87_valid'))->sub);
    $a44 = sdk87(web(pq: vec('jwks-pq-87.json')), ['ML-DSA-44']);
    eq('user-1', $a44->verifyToken(token87('mldsa44_not_on_the_allow_list'))->sub);
}, true);

test('on: the ML-DSA-87 key is read from the post-quantum set only, never the classical one', function () {
    $a = sdk87(web87());
    $a->verifyToken(token87('mldsa87_valid'));
    eq(true, in_array(PQ_URI, $a->calls, true));
    eq(false, in_array(CLASSICAL_URI, $a->calls, true));
    $mixed = vec('jwks-classical.json');
    $mixed['keys'] = array_merge($mixed['keys'], vec('jwks-pq-87.json')['keys']);
    $b = sdk87(web(classical: $mixed, pqMissing: true));
    eq(AuthFI::KEYSET_UNAVAILABLE, code_of($b, token87('mldsa87_valid')));
}, true);

test('on: a classical key under the same kid is refused', function () {
    $set = vec('jwks-pq-87.json');
    $classical = vec('jwks-classical.json')['keys'][0];
    $set['keys'] = [['kid' => 'pq-87'] + $classical];
    eq('Signing key does not match token algorithm', code_of(sdk87(web87($set)), token87('mldsa87_valid')));
}, true);

test('on: an ML-DSA-44 token never verifies against the ML-DSA-87 key under its kid, nor the reverse', function () {
    $a = sdk87(null, ['ML-DSA-44']);
    $h44 = forged(['alg' => 'ML-DSA-44', 'kid' => 'pq-87', 'typ' => 'at+jwt'], 2420);
    eq('Signing key does not match token algorithm', code_of($a, $h44));
    $h87 = forged(['alg' => 'ML-DSA-87', 'kid' => 'pq-44', 'typ' => 'at+jwt'], 4627);
    eq('Signing key does not match token algorithm', code_of($a, $h87));
}, true);

test('on: a key that is not 2,592 bytes is refused', function () {
    foreach (['AAAA', vec('jwks-pq-87.json')['keys'][1]['pub'], '!!!', ''] as $pub) {
        $set = vec('jwks-pq-87.json');
        $set['keys'][0]['pub'] = $pub;
        eq('Signing key does not match token algorithm', code_of(sdk87(web87($set)), token87('mldsa87_valid')));
    }
}, true);

test('on: a key that does not say ML-DSA-87 is refused, so the header never picks the algorithm', function () {
    foreach ([['alg' => 'ML-DSA-44'], ['alg' => 'ML-DSA-65'], ['kty' => 'OKP'], ['use' => 'enc']] as $bad) {
        $set = vec('jwks-pq-87.json');
        $set['keys'][0] = $bad + $set['keys'][0];
        if (code_of(sdk87(web87($set)), token87('mldsa87_valid')) === null) {
            throw new RuntimeException('accepted with ' . json_encode($bad));
        }
    }
}, true);

test('on: a key that carries priv is not used', function () {
    $set = vec('jwks-pq-87.json');
    $set['keys'][0]['priv'] = 'AAAA';
    eq('Unknown signing key', code_of(sdk87(web87($set)), token87('mldsa87_valid')));
}, true);

test('on: a token over the 16 KiB cap is refused', function () {
    eq('Invalid token', code_of(sdk87(), token87('mldsa87_valid') . str_repeat('A', 16384)));
}, true);

test('on: an unknown kid refetches the key set at most once per window', function () {
    $a = sdk87();
    $a->clock = 1_800_000_000;
    $a->verifyToken(token87('mldsa87_valid'));
    for ($i = 0; $i < 5; $i++) {
        eq('Unknown signing key', code_of($a, token87('mldsa87_kid_not_in_pq_jwks')));
    }
    eq(1, count(array_filter($a->calls, fn($u) => $u === PQ_URI)));
}, true);

test('on, where ML-DSA-87 cannot be verified, is a configuration error that says why', function () {
    foreach ([null, PQ87_PIN] as $pin) {
        $a = new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE);
        $refused = false;
        try {
            new class(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: $pin, acceptMlDsa87AgentTokens: true) extends PqAuthFI {
                protected function mlDsaAvailable(string $alg = AuthFI::MLDSA44): bool {
                    return false;
                }
            };
        } catch (RuntimeException $e) {
            $refused = str_contains($e->getMessage(), 'ML-DSA-87') && str_contains($e->getMessage(), 'OpenSSL 3.5');
        }
        eq(true, $refused);
    }
});

test('on does not accept the composite', function () {
    try {
        new PqAuthFI(tenant: 'vectors', issuer: PQ_ISSUER, audience: PQ_AUDIENCE, algorithms: ['ML-DSA-44-Ed25519'], acceptMlDsa87AgentTokens: true);
    } catch (InvalidArgumentException $e) {
        eq(true, str_contains($e->getMessage(), AuthFI::COMPOSITE_UNSUPPORTED));
        return;
    }
    throw new RuntimeException('accepted');
});

echo "\nResults: $passed passed, $failed failed, $skipped skipped\n";
exit($failed > 0 ? 1 : 0);
