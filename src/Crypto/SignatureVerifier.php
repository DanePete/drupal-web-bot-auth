<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * The HTTP_VERIFY primitives of RFC 9421 section 3.3.
 *
 * Ed25519 goes through sodium. PHP's OpenSSL binding cannot verify
 * RSASSA-PSS, so PSS is EMSA-PSS-VERIFY from RFC 8017 section 9.1.2 on top
 * of the raw RSA public operation; the RFC 9421 Appendix B vectors pin it.
 */
final class SignatureVerifier {

  /**
   * Verifies a signature over a signature base.
   *
   * Returns FALSE for every failure, including malformed signatures and keys
   * of the wrong type, so a caller can never mistake an error for success.
   */
  public function verify(Algorithm $algorithm, Jwk $key, string $message, string $signature): bool {
    if (!in_array($algorithm, $key->algorithms(), TRUE)) {
      return FALSE;
    }
    try {
      return match ($algorithm) {
        Algorithm::Ed25519 => $this->verifyEd25519($key, $message, $signature),
        Algorithm::RsaPssSha512 => $this->verifyRsaPss($key, $message, $signature),
        Algorithm::RsaV15Sha256 => openssl_verify($message, $signature, $key->openSslKey(), OPENSSL_ALGO_SHA256) === 1,
        Algorithm::EcdsaP256Sha256 => $this->verifyEcdsa($key, $message, $signature, 32, OPENSSL_ALGO_SHA256),
        Algorithm::EcdsaP384Sha384 => $this->verifyEcdsa($key, $message, $signature, 48, OPENSSL_ALGO_SHA384),
      };
    }
    catch (\SodiumException | JwkException) {
      return FALSE;
    }
    finally {
      // Leave no OpenSSL errors queued for unrelated code to trip over.
      do {
        $error = openssl_error_string();
      } while ($error !== FALSE);
    }
  }

  /**
   * Ed25519 (RFC 9421 section 3.3.6), with no prehash.
   */
  private function verifyEd25519(Jwk $key, string $message, string $signature): bool {
    if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
      return FALSE;
    }
    return sodium_crypto_sign_verify_detached($signature, $message, $key->ed25519PublicKey());
  }

  /**
   * ECDSA with a raw r||s signature (RFC 9421 sections 3.3.4 and 3.3.5).
   */
  private function verifyEcdsa(Jwk $key, string $message, string $signature, int $size, int $hash): bool {
    if (strlen($signature) !== 2 * $size) {
      return FALSE;
    }
    $r = substr($signature, 0, $size);
    $s = substr($signature, $size);
    if (ltrim($r, "\x00") === '' || ltrim($s, "\x00") === '') {
      return FALSE;
    }
    // OpenSSL wants the DER SEQUENCE { INTEGER r, INTEGER s } form.
    return openssl_verify($message, Der::sequence(Der::integer($r), Der::integer($s)), $key->openSslKey(), $hash) === 1;
  }

  /**
   * RSASSA-PSS-VERIFY with SHA-512, MGF1-SHA-512 and a 64-byte salt.
   */
  private function verifyRsaPss(Jwk $key, string $message, string $signature): bool {
    $modulusBytes = $key->rsaModulusBytes();
    // RFC 8017 section 8.1.2 step 1: the signature is exactly k octets.
    if (strlen($signature) !== $modulusBytes) {
      return FALSE;
    }
    $decrypted = '';
    // The raw public operation m = s^e mod n; OpenSSL rejects s >= n.
    if (!openssl_public_decrypt($signature, $decrypted, $key->openSslKey(), OPENSSL_NO_PADDING)) {
      return FALSE;
    }
    $decrypted = str_pad($decrypted, $modulusBytes, "\x00", STR_PAD_LEFT);
    $modulus = ltrim((string) Base64Url::decode($key->material['n']), "\x00");
    $modulusBits = ($modulusBytes - 1) * 8 + strlen(decbin(ord($modulus[0])));
    $emBits = $modulusBits - 1;
    $emLength = intdiv($emBits + 7, 8);
    // When emLen is shorter than k the extra leading octet must be zero.
    $leading = substr($decrypted, 0, $modulusBytes - $emLength);
    if ($leading !== '' && ltrim($leading, "\x00") !== '') {
      return FALSE;
    }
    return self::emsaPssVerify($message, substr($decrypted, $modulusBytes - $emLength), $emBits);
  }

  /**
   * EMSA-PSS-VERIFY (RFC 8017 section 9.1.2) with SHA-512 and sLen = 64.
   */
  private static function emsaPssVerify(string $message, string $encoded, int $emBits): bool {
    $hashLength = 64;
    $saltLength = 64;
    $emLength = strlen($encoded);
    $messageHash = hash('sha512', $message, TRUE);
    if ($emLength < $hashLength + $saltLength + 2 || $encoded[$emLength - 1] !== "\xBC") {
      return FALSE;
    }
    $maskedDb = substr($encoded, 0, $emLength - $hashLength - 1);
    $h = substr($encoded, $emLength - $hashLength - 1, $hashLength);
    $unusedBits = 8 * $emLength - $emBits;
    $topMask = (0xFF << (8 - $unusedBits)) & 0xFF;
    if ((ord($maskedDb[0]) & $topMask) !== 0) {
      return FALSE;
    }
    $db = $maskedDb ^ self::mgf1($h, strlen($maskedDb));
    $db[0] = pack('C', ord($db[0]) & ~$topMask & 0xFF);
    $padding = $emLength - $hashLength - $saltLength - 2;
    if (ltrim(substr($db, 0, $padding), "\x00") !== '' || $db[$padding] !== "\x01") {
      return FALSE;
    }
    $salt = substr($db, -$saltLength);
    return hash_equals($h, hash('sha512', str_repeat("\x00", 8) . $messageHash . $salt, TRUE));
  }

  /**
   * MGF1 with SHA-512 (RFC 8017 appendix B.2.1).
   */
  private static function mgf1(string $seed, int $length): string {
    $mask = '';
    for ($counter = 0; strlen($mask) < $length; $counter++) {
      $mask .= hash('sha512', $seed . pack('N', $counter), TRUE);
    }
    return substr($mask, 0, $length);
  }

}
