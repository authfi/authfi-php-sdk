# ES256 verifier mutants (authfi-php-sdk)

Each mutant was applied one at a time to a throwaway copy of AuthFI.php and `php test_authfi.php` was run (PHP 8.3, 129 tests green unmutated).

| # | Mutant | Result | Test that fails |
|---|---|---|---|
| 1 | Drop the header-vs-key alg compare | killed | an EC key that declares another alg is refused |
| 2 | Skip the EC kty check | killed | an ES256 token against a key of another kty is refused |
| 3 | Skip the EC crv check | killed | an EC key of another curve is refused |
| 4 | Skip the EC coordinate length check | killed | an EC key whose coordinates are not 32 bytes is refused |
| 5 | Skip the on-curve check | killed | an EC key with a point off the curve is refused |
| 6 | Skip the RS256 kty check | killed | an RS256 token against an RSA-shaped key of another kty is refused |
| 7 | Skip the private-member (d, p, q, k) check | killed | an EC key with a private member is skipped; keys carrying p, q or k members are ignored |
| 8 | Accept a DER-form ES256 signature | killed | an ES256 signature in DER form is refused |
| 9 | Accept an ES256 signature longer than 64 bytes | killed | an ES256 signature that is not 64 bytes is refused |
| 10 | Accept alg none | killed | rejects none, HS256, ES384, RS384 and PS256 before any key lookup |
| 11 | Accept alg HS256 | killed | rejects none, HS256, ES384, RS384 and PS256 before any key lookup |
| 12 | Accept an ES384 header | killed | rejects none, HS256, ES384, RS384 and PS256 before any key lookup |
| 13 | Ignore a failed ES256 signature check | killed | ES256 signed by another key is refused (and 2 more) |
| 14 | Verify ES256 over SHA-1 instead of SHA-256 | killed | accepts an ES256 token (and 4 more) |
| 15 | Skip the ES256 exp check | killed | an ES256 token expired beyond the leeway, or not yet valid, is refused |
| 16 | Skip the ES256 nbf check | killed | an ES256 token expired beyond the leeway, or not yet valid, is refused |
| 17 | Skip claim validation on the ES256 path | killed | an ES256 token still passes the claim checks |
| 18 | Skip the use=sig check | killed | encryption keys are ignored |

Killed 18 of 18.
