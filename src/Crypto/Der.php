<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * Minimal ASN.1 DER encoding, enough to hand JWK public keys to OpenSSL.
 *
 * OpenSSL only accepts keys as PEM or DER, and ECDSA signatures as DER,
 * while JWKs and RFC 9421 carry raw integers and points.
 */
final class Der {

  /**
   * DER of OID 1.2.840.113549.1.1.1 (rsaEncryption) followed by NULL.
   */
  public const RSA_ALGORITHM = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01\x05\x00";

  /**
   * DER of OID 1.2.840.10045.2.1 (id-ecPublicKey).
   */
  public const EC_PUBLIC_KEY = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01";

  /**
   * DER of OID 1.2.840.10045.3.1.7 (P-256).
   */
  public const P256 = "\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07";

  /**
   * DER of OID 1.3.132.0.34 (P-384).
   */
  public const P384 = "\x06\x05\x2B\x81\x04\x00\x22";

  /**
   * Encodes a SEQUENCE of already-encoded elements.
   */
  public static function sequence(string ...$elements): string {
    return self::element(0x30, implode('', $elements));
  }

  /**
   * Encodes a non-negative big-endian integer.
   */
  public static function integer(string $bytes): string {
    $bytes = ltrim($bytes, "\x00");
    if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
      $bytes = "\x00" . $bytes;
    }
    return self::element(0x02, $bytes);
  }

  /**
   * Encodes a BIT STRING with no unused bits.
   */
  public static function bitString(string $bytes): string {
    return self::element(0x03, "\x00" . $bytes);
  }

  /**
   * Wraps DER as a PEM public key.
   */
  public static function publicKeyPem(string $der): string {
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
  }

  /**
   * Encodes one tag-length-value element.
   */
  private static function element(int $tag, string $content): string {
    $length = strlen($content);
    if ($length < 0x80) {
      return pack('CC', $tag, $length) . $content;
    }
    $lengthBytes = ltrim(pack('N', $length), "\x00");
    return pack('CC', $tag, 0x80 | strlen($lengthBytes)) . $lengthBytes . $content;
  }

}
