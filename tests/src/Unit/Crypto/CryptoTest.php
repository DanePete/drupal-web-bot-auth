<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\Crypto;

use Drupal\Tests\UnitTestCase;
use Drupal\Tests\web_bot_auth\RfcVectors;
use Drupal\web_bot_auth\Crypto\Algorithm;
use Drupal\web_bot_auth\Crypto\AlgorithmResolver;
use Drupal\web_bot_auth\Crypto\Base64Url;
use Drupal\web_bot_auth\Crypto\Der;
use Drupal\web_bot_auth\Crypto\Jwk;
use Drupal\web_bot_auth\Crypto\JwkException;
use Drupal\web_bot_auth\Crypto\SignatureVerifier;
use Drupal\web_bot_auth\Crypto\TestKeys;
use Drupal\web_bot_auth\HttpSignature\HttpRequestMessage;
use Drupal\web_bot_auth\HttpSignature\HttpResponseMessage;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\HttpSignature\SignatureInput;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\VerificationFailure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

// cspell:ignore aqab mlrw papi vjcm
/**
 * Tests JWK handling and the signature algorithms against published vectors.
 */
#[Group('web_bot_auth')]
#[CoversClass(Jwk::class)]
#[CoversClass(SignatureVerifier::class)]
#[CoversClass(AlgorithmResolver::class)]
#[CoversClass(Base64Url::class)]
#[CoversClass(Der::class)]
final class CryptoTest extends UnitTestCase {

  /**
   * RFC 7638 section 3.1, RFC 8037 appendix A.3 and the draft's key IDs.
   */
  public function testThumbprints(): void {
    $rfc7638 = Jwk::fromArray([
      'kty' => 'RSA',
      'n' => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
      'e' => 'AQAB',
      'alg' => 'RS256',
      'kid' => '2011-04-29',
    ]);
    $this->assertSame('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', $rfc7638->thumbprint);
    $rfc8037 = Jwk::fromArray(['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo']);
    $this->assertSame('kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k', $rfc8037->thumbprint);
    // Draft-01 appendix E key IDs for the RFC 9421 keys.
    $this->assertSame('poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U', Jwk::fromArray(RfcVectors::KEY_ED25519)->thumbprint);
    $this->assertSame('oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA', Jwk::fromArray(RfcVectors::KEY_RSA_PSS)->thumbprint);
    // Every published test key is on the rejection list.
    foreach ([RfcVectors::KEY_RSA, RfcVectors::KEY_RSA_PSS, RfcVectors::KEY_ECC_P256, RfcVectors::KEY_ED25519] as $key) {
      $this->assertTrue(TestKeys::isTestKey(Jwk::fromArray($key)->thumbprint));
    }
    $this->assertTrue(TestKeys::isTestKey($rfc8037->thumbprint));
  }

  /**
   * Keys that must be refused.
   *
   * @param array<string, mixed> $jwk
   *   The key.
   */
  #[DataProvider('invalidKeys')]
  public function testInvalidKeys(array $jwk): void {
    $this->expectException(JwkException::class);
    Jwk::fromArray($jwk);
  }

  /**
   * Provides keys that must be refused.
   *
   * @return array<string, array{0: array<string, mixed>}>
   *   The keys.
   */
  public static function invalidKeys(): array {
    $ed = RfcVectors::KEY_ED25519;
    return [
      'no kty' => [['crv' => 'Ed25519', 'x' => $ed['x']]],
      'symmetric' => [['kty' => 'oct', 'k' => 'c2VjcmV0']],
      'private member' => [$ed + ['d' => 'n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU']],
      'Ed448' => [['crv' => 'Ed448'] + $ed],
      'short Ed25519 key' => [['x' => 'AAAA'] + $ed],
      'padded base64url' => [['x' => $ed['x'] . '='] + $ed],
      'standard base64 alphabet' => [['x' => strtr($ed['x'], '-_', '+/')] + $ed],
      'non-canonical pad bits' => [['x' => substr($ed['x'], 0, -1) . 't'] + $ed],
      'x not a string' => [['x' => 42] + $ed],
      'encryption key' => [$ed + ['use' => 'enc']],
      'key_ops without verify' => [$ed + ['key_ops' => ['sign']]],
      'alg for another key type' => [$ed + ['alg' => 'ES256']],
      'unknown alg' => [$ed + ['alg' => 'HS256']],
      'unknown curve' => [
        [
          'kty' => 'EC',
          'crv' => 'secp256k1',
          'x' => RfcVectors::KEY_ECC_P256['x'],
          'y' => RfcVectors::KEY_ECC_P256['y'],
        ],
      ],
      'EC coordinate length' => [['x' => 'AAAA'] + RfcVectors::KEY_ECC_P256],
      'RSA under 2048 bits' => [
        ['kty' => 'RSA', 'e' => 'AQAB', 'n' => Base64Url::encode("\xC1" . random_bytes(126) . "\x01")],
      ],
      'RSA even modulus' => [['n' => substr(RfcVectors::KEY_RSA['n'], 0, -1) . 'g'] + RfcVectors::KEY_RSA],
      'RSA exponent of one' => [['e' => 'AQ'] + RfcVectors::KEY_RSA],
      'nbf not a number' => [$ed + ['nbf' => 'soon']],
      'exp out of range' => [$ed + ['exp' => 1e30]],
      // RFC 7518 section 6.3.1: minimal encodings only. A zero-padded key
      // is the same key under another thumbprint (review finding L4).
      'RSA modulus with a leading zero octet' => [
        ['n' => Base64Url::encode("\x00" . Base64Url::decode(RfcVectors::KEY_RSA_PSS['n']))] + RfcVectors::KEY_RSA_PSS,
      ],
      'RSA exponent with a leading zero octet' => [['e' => Base64Url::encode("\x00\x01\x00\x01")] + RfcVectors::KEY_RSA_PSS],
    ];
  }

  /**
   * The published test keys cannot be renamed by re-encoding them.
   */
  public function testTestKeysCanonical(): void {
    $this->assertTrue(TestKeys::isTestKey(Jwk::fromArray(RfcVectors::KEY_RSA_PSS)->thumbprint));
    $this->expectException(JwkException::class);
    Jwk::fromArray(['n' => Base64Url::encode("\x00" . Base64Url::decode(RfcVectors::KEY_RSA_PSS['n']))] + RfcVectors::KEY_RSA_PSS);
  }

  /**
   * The JWK "nbf" and "exp" members, including millisecond values.
   */
  public function testKeyValidity(): void {
    $key = Jwk::fromArray(RfcVectors::KEY_ED25519 + ['nbf' => 1000, 'exp' => 2000]);
    $this->assertFalse($key->isActiveAt(999));
    $this->assertTrue($key->isActiveAt(999, 1));
    $this->assertTrue($key->isActiveAt(2000));
    $this->assertFalse($key->isActiveAt(2001));
    // A deployed demonstration directory publishes milliseconds.
    $milliseconds = Jwk::fromArray(RfcVectors::KEY_ED25519 + ['nbf' => 1743465600000]);
    $this->assertSame(1743465600, $milliseconds->notBefore);
  }

  /**
   * The RFC 9421 request signatures verify, and fail when tampered with.
   *
   * @param string $input
   *   The Signature-Input value.
   * @param string $signature
   *   The signature, base64.
   * @param array<string, string> $key
   *   The public JWK.
   * @param string $algorithm
   *   The algorithm.
   */
  #[DataProvider('requestSignatures')]
  public function testRequestSignatures(string $input, string $signature, array $key, string $algorithm): void {
    $label = (string) array_key_first(Parser::parseDictionary($input));
    $base = (new SignatureBaseBuilder())->build(SignatureInput::fromMember($label, Parser::parseDictionary($input)[$label]), RfcVectors::testRequest());
    $jwk = Jwk::fromArray($key);
    $verifier = new SignatureVerifier();
    $bytes = (string) base64_decode($signature, TRUE);
    $this->assertTrue($verifier->verify(Algorithm::from($algorithm), $jwk, $base, $bytes));
    $this->assertFalse($verifier->verify(Algorithm::from($algorithm), $jwk, $base . ' ', $bytes));
    $flipped = $bytes;
    $flipped[10] = pack('C', ord($flipped[10]) ^ 1);
    $this->assertFalse($verifier->verify(Algorithm::from($algorithm), $jwk, $base, $flipped));
    $this->assertFalse($verifier->verify(Algorithm::from($algorithm), $jwk, $base, substr($bytes, 1)));
  }

  /**
   * Provides the RFC 9421 request signatures.
   *
   * @return array<string, array{0: string, 1: string, 2: array<string, string>, 3: string}>
   *   Input, signature, key and algorithm.
   */
  public static function requestSignatures(): array {
    return array_map(static fn (array $case): array => array_slice($case, 0, 4), RfcVectors::REQUEST_SIGNATURES);
  }

  /**
   * B.2.4 response, B.3 proxy, the 4.3 proxy and 2.4 req examples.
   */
  public function testOtherRfcSignatures(): void {
    $builder = new SignatureBaseBuilder();
    $verifier = new SignatureVerifier();
    $base = static function (string $input, HttpRequestMessage|HttpResponseMessage $message) use ($builder): string {
      $dictionary = Parser::parseDictionary($input);
      $label = (string) array_key_first($dictionary);
      return $builder->build(SignatureInput::fromMember($label, $dictionary[$label]), $message);
    };
    $ecc = Jwk::fromArray(RfcVectors::KEY_ECC_P256);

    $this->assertTrue($verifier->verify(Algorithm::EcdsaP256Sha256, $ecc,
      $base('sig-b24=("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256"', RfcVectors::testResponse()),
      (string) base64_decode('wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==')));

    $proxied = new HttpRequestMessage('POST', 'https', 'service.internal.example', '/foo?param=Value&Pet=dog', [
      'Client-Cert' => ':MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=:',
    ]);
    $this->assertTrue($verifier->verify(Algorithm::EcdsaP256Sha256, $ecc,
      $base('ttrp=("@path" "@query" "@method" "@authority" "client-cert");created=1618884473;keyid="test-key-ecc-p256"', $proxied),
      (string) base64_decode('xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4JHRwMLOgmizw==')));

    $forwarded = new HttpRequestMessage('POST', 'https', 'origin.host.internal.example', '/foo?param=Value&Pet=dog', [
      'Content-Type' => 'application/json',
      'Content-Length' => '18',
      'Forwarded' => 'for=192.0.2.123;host=example.com;proto=https',
      'Content-Digest' => 'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:',
    ]);
    $this->assertTrue($verifier->verify(Algorithm::RsaV15Sha256, Jwk::fromArray(RfcVectors::KEY_RSA),
      $base('proxy_sig=("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded");created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540', $forwarded),
      (string) base64_decode('S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy+CM5g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11sx3G2gxI8S0jnxQB+Pu68U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFnIm9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6CMfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR6WfgS9ddzirrswsE1w5o0LV/g==')));

    $response = new HttpResponseMessage(503, [
      'Content-Type' => 'application/json',
      'Content-Digest' => 'sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:',
    ], RfcVectors::testRequest());
    $this->assertTrue($verifier->verify(Algorithm::EcdsaP256Sha256, $ecc,
      $base('reqres=("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req);created=1618884479;keyid="test-key-ecc-p256"', $response),
      (string) base64_decode('dMT/A/76ehrdBTD/2Xx8QuKV6FoyzEP/I9hdzKN8LQJLNgzU4W767HK05rx1i8meNQQgQPgQp8wq2ive3tV5Ag==')));
  }

  /**
   * RFC 9421 appendix B.4: allowed transformations keep the signature valid.
   */
  public function testMessageTransformations(): void {
    $input = 'transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"';
    $signature = (string) base64_decode('ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==');
    $member = SignatureInput::fromMember('transform', Parser::parseDictionary($input)['transform']);
    $key = Jwk::fromArray(RfcVectors::KEY_ED25519);
    $cases = [
      'original' => [
        new HttpRequestMessage('GET', 'https', 'example.org', '/demo?name1=Value1&Name2=value2', [
          'Accept' => ['application/json', '*/*'],
        ]),
        TRUE,
      ],
      'unsigned query and header added' => [
        new HttpRequestMessage('GET', 'https', 'example.org', '/demo?name1=Value1&Name2=value2&param=added', [
          'Accept' => ['application/json', '*/*'],
          'Accept-Language' => 'en-US,en;q=0.5',
        ]),
        TRUE,
      ],
      'accept collapsed into one line' => [
        new HttpRequestMessage('GET', 'https', 'example.org', '/demo?name1=Value1&Name2=value2', ['Accept' => 'application/json, */*']),
        TRUE,
      ],
      'method and authority changed' => [
        new HttpRequestMessage('POST', 'https', 'example.com', '/demo?name1=Value1&Name2=value2', [
          'Accept' => ['application/json', '*/*'],
        ]),
        FALSE,
      ],
      'accept lines reordered' => [
        new HttpRequestMessage('GET', 'https', 'example.org', '/demo?name1=Value1&Name2=value2', [
          'Accept' => ['*/*', 'application/json'],
        ]),
        FALSE,
      ],
    ];
    foreach ($cases as $name => [$message, $valid]) {
      $base = (new SignatureBaseBuilder())->build($member, $message);
      $this->assertSame($valid, (new SignatureVerifier())->verify(Algorithm::Ed25519, $key, $base, $signature), $name);
    }
  }

  /**
   * ECDSA P-384, which RFC 9421 gives no vector for, round-trips.
   */
  public function testEcdsaP384(): void {
    $private = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
    $this->assertNotFalse($private);
    $details = openssl_pkey_get_details($private);
    $this->assertIsArray($details);
    $jwk = Jwk::fromArray([
      'kty' => 'EC',
      'crv' => 'P-384',
      'x' => Base64Url::encode(str_pad($details['ec']['x'], 48, "\x00", STR_PAD_LEFT)),
      'y' => Base64Url::encode(str_pad($details['ec']['y'], 48, "\x00", STR_PAD_LEFT)),
    ]);
    $this->assertTrue(openssl_sign('signature base', $der, $private, OPENSSL_ALGO_SHA384));
    // Convert the DER signature to the raw r||s form RFC 9421 uses.
    $offset = 2 + (ord($der[1]) & 0x80 ? ord($der[1]) & 0x7F : 0);
    $parts = [];
    for ($i = 0; $i < 2; $i++) {
      $length = ord($der[$offset + 1]);
      $parts[] = str_pad(ltrim(substr($der, $offset + 2, $length), "\x00"), 48, "\x00", STR_PAD_LEFT);
      $offset += 2 + $length;
    }
    $raw = implode('', $parts);
    $verifier = new SignatureVerifier();
    $this->assertTrue($verifier->verify(Algorithm::EcdsaP384Sha384, $jwk, 'signature base', $raw));
    $this->assertFalse($verifier->verify(Algorithm::EcdsaP384Sha384, $jwk, 'signature basf', $raw));
    $this->assertFalse($verifier->verify(Algorithm::EcdsaP384Sha384, $jwk, 'signature base', str_repeat("\x00", 96)));
    $this->assertFalse($verifier->verify(Algorithm::EcdsaP256Sha256, $jwk, 'signature base', $raw));
  }

  /**
   * An EC point that is not on the curve is refused.
   */
  public function testPointNotOnCurve(): void {
    $key = Jwk::fromArray(['y' => Base64Url::encode(str_repeat("\x01", 32))] + RfcVectors::KEY_ECC_P256);
    $this->assertFalse((new SignatureVerifier())->verify(Algorithm::EcdsaP256Sha256, $key, 'x', str_repeat("\x01", 64)));
  }

  /**
   * Algorithm selection (RFC 9421 section 3.2 step 6).
   */
  public function testAlgorithmResolution(): void {
    $ed = Jwk::fromArray(RfcVectors::KEY_ED25519);
    $rsa = Jwk::fromArray(RfcVectors::KEY_RSA_PSS);
    $pinned = Jwk::fromArray(RfcVectors::KEY_RSA_PSS + ['alg' => 'PS512']);
    $this->assertSame(Algorithm::Ed25519, AlgorithmResolver::resolve(NULL, $ed));
    $this->assertSame(Algorithm::Ed25519, AlgorithmResolver::resolve('ed25519', $ed));
    $this->assertSame(Algorithm::RsaPssSha512, AlgorithmResolver::resolve('rsa-pss-sha512', $rsa));
    $this->assertSame(Algorithm::RsaPssSha512, AlgorithmResolver::resolve(NULL, $pinned));
    $failures = [
      ['rsa-pss-sha512', $ed, Reason::AlgorithmMismatch],
      ['rsa-v1_5-sha256', $pinned, Reason::AlgorithmMismatch],
      [NULL, $rsa, Reason::AlgorithmUndetermined],
      ['hmac-sha256', $ed, Reason::SymmetricAlgorithm],
      ['ed448', $ed, Reason::UnsupportedAlgorithm],
    ];
    foreach ($failures as [$alg, $key, $reason]) {
      try {
        AlgorithmResolver::resolve($alg, $key);
        $this->fail('Resolution should fail.');
      }
      catch (VerificationFailure $failure) {
        $this->assertSame($reason, $failure->reason);
      }
    }
  }

  /**
   * The verifier holds a key to its own algorithm, whatever it is asked.
   *
   * A JWK pinned to PS512 must not verify an RSASSA-PKCS1-v1_5 signature
   * made with the same key, even when a caller names that algorithm.
   */
  public function testKeyAlgorithmIsEnforced(): void {
    $private = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $this->assertNotFalse($private);
    $details = openssl_pkey_get_details($private);
    $this->assertIsArray($details);
    $jwk = [
      'kty' => 'RSA',
      'n' => Base64Url::encode($details['rsa']['n']),
      'e' => Base64Url::encode($details['rsa']['e']),
    ];
    $this->assertTrue(openssl_sign('message', $signature, $private, OPENSSL_ALGO_SHA256));
    $verifier = new SignatureVerifier();
    $this->assertTrue($verifier->verify(Algorithm::RsaV15Sha256, Jwk::fromArray($jwk), 'message', $signature));
    $this->assertFalse($verifier->verify(Algorithm::RsaV15Sha256, Jwk::fromArray($jwk + ['alg' => 'PS512']), 'message', $signature));
  }

  /**
   * EMSA-PSS-VERIFY checks every fixed part of the encoding (RFC 8017 9.1.2).
   *
   * Each case is signed with the private key, so only the encoding check can
   * refuse it: the trailer field, the zero padding and the 0x01 separator.
   */
  public function testPssEncodingIsChecked(): void {
    $private = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $this->assertNotFalse($private);
    $details = openssl_pkey_get_details($private);
    $this->assertIsArray($details);
    $key = Jwk::fromArray([
      'kty' => 'RSA',
      'n' => Base64Url::encode($details['rsa']['n']),
      'e' => Base64Url::encode($details['rsa']['e']),
      'alg' => 'PS512',
    ]);
    $mgf1 = static function (string $seed, int $length): string {
      $mask = '';
      for ($counter = 0; strlen($mask) < $length; $counter++) {
        $mask .= hash('sha512', $seed . pack('N', $counter), TRUE);
      }
      return substr($mask, 0, $length);
    };
    // A 2048-bit modulus: emBits 2047, so emLen is 256 and one top bit is
    // cleared.
    $sign = static function (string $padding, string $separator, string $trailer) use ($private, $mgf1): string {
      $salt = str_repeat("\x5A", 64);
      $h = hash('sha512', str_repeat("\x00", 8) . hash('sha512', 'message', TRUE) . $salt, TRUE);
      $db = $padding . $separator . $salt;
      $masked = $db ^ $mgf1($h, strlen($db));
      $masked[0] = chr(ord($masked[0]) & 0x7F);
      openssl_private_encrypt($masked . $h . $trailer, $signature, $private, OPENSSL_NO_PADDING);
      return (string) $signature;
    };
    $zeros = str_repeat("\x00", 256 - 64 - 64 - 2);
    $verifier = new SignatureVerifier();
    $this->assertTrue($verifier->verify(Algorithm::RsaPssSha512, $key, 'message', $sign($zeros, "\x01", "\xBC")));
    $this->assertFalse($verifier->verify(Algorithm::RsaPssSha512, $key, 'message', $sign($zeros, "\x01", "\xBB")), 'trailer');
    $this->assertFalse($verifier->verify(Algorithm::RsaPssSha512, $key, 'message', $sign(substr($zeros, 1) . "\x01", "\x01", "\xBC")), 'padding');
    $this->assertFalse($verifier->verify(Algorithm::RsaPssSha512, $key, 'message', $sign($zeros, "\x02", "\xBC")), 'separator');
  }

  /**
   * DER lengths over 127 bytes use the long form.
   */
  public function testDerLongLength(): void {
    $encoded = Der::sequence(str_repeat('a', 300));
    $this->assertSame("\x30\x82\x01\x2C", substr($encoded, 0, 4));
    $this->assertSame("\x02\x01\x00", Der::integer("\x00\x00"));
    $this->assertSame("\x02\x02\x00\x80", Der::integer("\x80"));
  }

}
