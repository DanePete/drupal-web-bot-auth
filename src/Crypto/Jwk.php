<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * A public JSON Web Key (RFC 7517) usable for HTTP message signatures.
 *
 * Key directories are fetched from URLs named in request headers, so every
 * member is validated before the key can be used: wrong types, private key
 * material, symmetric keys, undersized RSA moduli and unknown curves are all
 * rejected here rather than reaching OpenSSL or sodium.
 */
final class Jwk {

  /**
   * Members whose presence means private or symmetric key material.
   */
  private const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

  /**
   * Smallest RSA modulus accepted, in bits (NIST SP 800-131A).
   */
  public const RSA_MIN_BITS = 2048;

  /**
   * Largest RSA modulus accepted, in bits; bounds verification cost.
   */
  public const RSA_MAX_BITS = 8192;

  /**
   * Timestamps above this are taken to be milliseconds (see ::timestamp()).
   */
  private const MILLISECONDS_THRESHOLD = 100_000_000_000;

  /**
   * Constructs a key; use ::fromArray() for untrusted input.
   *
   * @param string $kty
   *   The key type: "OKP", "EC" or "RSA".
   * @param array<string, string> $material
   *   The public members that define the key (crv/x/y or n/e), as given.
   * @param string $thumbprint
   *   The RFC 7638 SHA-256 thumbprint, base64url encoded.
   * @param \Drupal\web_bot_auth\Crypto\Algorithm|null $algorithm
   *   The algorithm fixed by the JWK "alg" member, if any.
   * @param string|null $kid
   *   The key ID, if any.
   * @param int|null $notBefore
   *   The "nbf" member in seconds, if any.
   * @param int|null $expires
   *   The "exp" member in seconds, if any.
   */
  public function __construct(
    public readonly string $kty,
    public readonly array $material,
    public readonly string $thumbprint,
    public readonly ?Algorithm $algorithm = NULL,
    public readonly ?string $kid = NULL,
    public readonly ?int $notBefore = NULL,
    public readonly ?int $expires = NULL,
  ) {}

  /**
   * Validates and builds a key from a decoded JWK object.
   *
   * @param array<mixed> $jwk
   *   The decoded JSON object.
   *
   * @throws \Drupal\web_bot_auth\Crypto\JwkException
   */
  public static function fromArray(array $jwk): self {
    foreach (self::PRIVATE_MEMBERS as $member) {
      if (array_key_exists($member, $jwk)) {
        throw new JwkException('The key contains private or symmetric key material.');
      }
    }
    $kty = self::requiredString($jwk, 'kty');
    $material = match ($kty) {
      'OKP' => self::okpMaterial($jwk),
      'EC' => self::ecMaterial($jwk),
      'RSA' => self::rsaMaterial($jwk),
      default => throw new JwkException(sprintf('Unsupported key type "%s".', $kty)),
    };

    $use = self::stringMember($jwk, 'use');
    if ($use !== NULL && $use !== 'sig') {
      throw new JwkException('The key is not for signatures.');
    }
    if (array_key_exists('key_ops', $jwk)) {
      if (!is_array($jwk['key_ops']) || !in_array('verify', $jwk['key_ops'], TRUE)) {
        throw new JwkException('The key operations do not include "verify".');
      }
    }

    $algorithm = NULL;
    $alg = self::stringMember($jwk, 'alg');
    if ($alg !== NULL) {
      $algorithm = Algorithm::fromJose($alg);
      if ($algorithm === NULL || !in_array($algorithm, self::algorithmsFor($kty, $material), TRUE)) {
        throw new JwkException(sprintf('The key algorithm "%s" is not supported for this key.', $alg));
      }
    }

    return new self(
      $kty,
      $material,
      self::computeThumbprint($kty, $material),
      $algorithm,
      self::stringMember($jwk, 'kid'),
      self::timestamp($jwk, 'nbf'),
      self::timestamp($jwk, 'exp'),
    );
  }

  /**
   * Returns the algorithms this key can verify.
   *
   * @return list<\Drupal\web_bot_auth\Crypto\Algorithm>
   *   One algorithm, or both RSA algorithms when no "alg" narrows it.
   */
  public function algorithms(): array {
    return $this->algorithm !== NULL ? [$this->algorithm] : self::algorithmsFor($this->kty, $this->material);
  }

  /**
   * Whether the key's own validity window includes a time.
   */
  public function isActiveAt(int $time, int $skew = 0): bool {
    if ($this->notBefore !== NULL && $time + $skew < $this->notBefore) {
      return FALSE;
    }
    return $this->expires === NULL || $time - $skew <= $this->expires;
  }

  /**
   * Returns the raw public key bytes for Ed25519.
   *
   * @return non-empty-string
   *   The 32-byte public key.
   */
  public function ed25519PublicKey(): string {
    $key = $this->kty === 'OKP' ? Base64Url::decode($this->material['x']) : NULL;
    if ($key === NULL || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
      throw new JwkException('Not an Ed25519 key.');
    }
    return $key;
  }

  /**
   * Returns the key as an OpenSSL public key resource, for RSA and EC.
   */
  public function openSslKey(): \OpenSSLAsymmetricKey {
    $der = match ($this->kty) {
      'RSA' => Der::sequence(
        Der::sequence(Der::RSA_ALGORITHM),
        Der::bitString(Der::sequence(
          Der::integer((string) Base64Url::decode($this->material['n'])),
          Der::integer((string) Base64Url::decode($this->material['e'])),
        )),
      ),
      'EC' => Der::sequence(
        Der::sequence(Der::EC_PUBLIC_KEY, $this->material['crv'] === 'P-256' ? Der::P256 : Der::P384),
        Der::bitString("\x04" . Base64Url::decode($this->material['x']) . Base64Url::decode($this->material['y'])),
      ),
      default => throw new JwkException('OpenSSL keys exist only for RSA and EC.'),
    };
    $key = openssl_pkey_get_public(Der::publicKeyPem($der));
    if ($key === FALSE) {
      // OpenSSL rejects EC points that are not on the curve, among others.
      do {
        $error = openssl_error_string();
      } while ($error !== FALSE);
      throw new JwkException('OpenSSL rejected the public key.');
    }
    return $key;
  }

  /**
   * Returns the RSA modulus length in bytes.
   */
  public function rsaModulusBytes(): int {
    return strlen(ltrim((string) Base64Url::decode($this->material['n'] ?? ''), "\x00"));
  }

  /**
   * Computes the RFC 7638 thumbprint over the required members.
   *
   * @param string $kty
   *   The key type.
   * @param array<string, string> $material
   *   The required public members.
   */
  public static function computeThumbprint(string $kty, array $material): string {
    $members = ['kty' => $kty] + $material;
    // RFC 7638 section 3.2: required members only, in lexicographic order,
    // with no whitespace. Values are base64url, so nothing needs escaping.
    ksort($members, SORT_STRING);
    return Base64Url::encode(hash('sha256', (string) json_encode($members, JSON_UNESCAPED_SLASHES), TRUE));
  }

  /**
   * Validates an OKP key (RFC 8037).
   *
   * @param array<mixed> $jwk
   *   The JWK.
   *
   * @return array<string, string>
   *   The required members.
   */
  private static function okpMaterial(array $jwk): array {
    $crv = self::requiredString($jwk, 'crv');
    if ($crv !== 'Ed25519') {
      throw new JwkException(sprintf('Unsupported OKP curve "%s".', $crv));
    }
    $x = self::requiredString($jwk, 'x');
    if (strlen((string) Base64Url::decode($x)) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
      throw new JwkException('An Ed25519 public key must be 32 bytes.');
    }
    return ['crv' => $crv, 'x' => $x];
  }

  /**
   * Validates an EC key (RFC 7518 section 6.2).
   *
   * @param array<mixed> $jwk
   *   The JWK.
   *
   * @return array<string, string>
   *   The required members.
   */
  private static function ecMaterial(array $jwk): array {
    $crv = self::requiredString($jwk, 'crv');
    $size = match ($crv) {
      'P-256' => 32,
      'P-384' => 48,
      default => throw new JwkException(sprintf('Unsupported EC curve "%s".', $crv)),
    };
    $x = self::requiredString($jwk, 'x');
    $y = self::requiredString($jwk, 'y');
    if (strlen((string) Base64Url::decode($x)) !== $size || strlen((string) Base64Url::decode($y)) !== $size) {
      throw new JwkException('EC coordinates have the wrong length for the curve.');
    }
    return ['crv' => $crv, 'x' => $x, 'y' => $y];
  }

  /**
   * Validates an RSA key (RFC 7518 section 6.3).
   *
   * @param array<mixed> $jwk
   *   The JWK.
   *
   * @return array<string, string>
   *   The required members.
   */
  private static function rsaMaterial(array $jwk): array {
    $n = self::requiredString($jwk, 'n');
    $e = self::requiredString($jwk, 'e');
    $modulus = (string) Base64Url::decode($n);
    $exponent = (string) Base64Url::decode($e);
    // RFC 7518 section 6.3.1: the minimum number of octets. A zero-padded
    // value is the same key under a different thumbprint, which would slip
    // past the test-key list and any thumbprint-based allow list.
    if ($modulus === '' || $exponent === '' || $modulus[0] === "\x00" || $exponent[0] === "\x00") {
      throw new JwkException('RSA modulus and exponent must be non-zero and minimally encoded.');
    }
    $bits = (strlen($modulus) - 1) * 8 + strlen(decbin(ord($modulus[0])));
    if ($bits < self::RSA_MIN_BITS || $bits > self::RSA_MAX_BITS) {
      throw new JwkException(sprintf('RSA modulus of %d bits is outside the accepted range.', $bits));
    }
    if ((ord($modulus[strlen($modulus) - 1]) & 1) === 0) {
      throw new JwkException('RSA modulus must be odd.');
    }
    if (strlen($exponent) > 4 || (ord($exponent[strlen($exponent) - 1]) & 1) === 0 || $exponent === "\x01") {
      throw new JwkException('RSA public exponent is not acceptable.');
    }
    return ['e' => $e, 'n' => $n];
  }

  /**
   * Returns the algorithms a key type and curve allow.
   *
   * @param string $kty
   *   The key type.
   * @param array<string, string> $material
   *   The required members.
   *
   * @return list<\Drupal\web_bot_auth\Crypto\Algorithm>
   *   The algorithms.
   */
  private static function algorithmsFor(string $kty, array $material): array {
    return match ($kty) {
      'OKP' => [Algorithm::Ed25519],
      'EC' => [$material['crv'] === 'P-256' ? Algorithm::EcdsaP256Sha256 : Algorithm::EcdsaP384Sha384],
      'RSA' => [Algorithm::RsaPssSha512, Algorithm::RsaV15Sha256],
      default => [],
    };
  }

  /**
   * Reads a required string member.
   *
   * @param array<mixed> $jwk
   *   The JWK.
   * @param string $name
   *   The member name.
   */
  private static function requiredString(array $jwk, string $name): string {
    $value = self::stringMember($jwk, $name);
    if ($value === NULL) {
      throw new JwkException(sprintf('The key has no "%s" member.', $name));
    }
    return $value;
  }

  /**
   * Reads an optional string member.
   *
   * @param array<mixed> $jwk
   *   The JWK.
   * @param string $name
   *   The member name.
   */
  private static function stringMember(array $jwk, string $name): ?string {
    if (!array_key_exists($name, $jwk)) {
      return NULL;
    }
    if (!is_string($jwk[$name])) {
      throw new JwkException(sprintf('The "%s" member must be a string.', $name));
    }
    if (in_array($name, ['x', 'y', 'n', 'e'], TRUE) && Base64Url::decode($jwk[$name]) === NULL) {
      throw new JwkException(sprintf('The "%s" member is not valid base64url.', $name));
    }
    return $jwk[$name];
  }

  /**
   * Reads an optional "nbf" or "exp" member, in seconds.
   *
   * These are JWT claims rather than registered JWK members, but the Web Bot
   * Auth directory examples use them. Some live directories publish them in
   * milliseconds; a value that would be beyond the year 5000 in seconds is
   * read as milliseconds rather than making the key unusable.
   *
   * @param array<mixed> $jwk
   *   The JWK.
   * @param string $name
   *   The member name.
   */
  private static function timestamp(array $jwk, string $name): ?int {
    if (!array_key_exists($name, $jwk)) {
      return NULL;
    }
    $value = $jwk[$name];
    if (!is_int($value) && !is_float($value)) {
      throw new JwkException(sprintf('The "%s" member must be a number.', $name));
    }
    if (!is_finite((float) $value) || $value < 0) {
      throw new JwkException(sprintf('The "%s" member is out of range.', $name));
    }
    if ($value > self::MILLISECONDS_THRESHOLD) {
      $value /= 1000;
    }
    if ($value > self::MILLISECONDS_THRESHOLD) {
      throw new JwkException(sprintf('The "%s" member is out of range.', $name));
    }
    return (int) floor($value);
  }

}
