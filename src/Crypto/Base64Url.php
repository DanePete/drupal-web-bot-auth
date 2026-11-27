<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * Unpadded base64url (RFC 7515 section 2), decoded strictly.
 */
final class Base64Url {

  /**
   * Encodes bytes without padding.
   */
  public static function encode(string $bytes): string {
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
  }

  /**
   * Decodes unpadded base64url, or returns NULL when it is not valid.
   */
  public static function decode(string $value): ?string {
    if ($value === '' || strspn($value, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_') !== strlen($value)) {
      return NULL;
    }
    $remainder = strlen($value) % 4;
    if ($remainder === 1) {
      return NULL;
    }
    $padded = strtr($value, '-_', '+/') . ($remainder === 0 ? '' : str_repeat('=', 4 - $remainder));
    $decoded = base64_decode($padded, TRUE);
    if ($decoded === FALSE || self::encode($decoded) !== $value) {
      // Reject non-canonical encodings (non-zero pad bits), so one key has
      // exactly one spelling and one thumbprint.
      return NULL;
    }
    return $decoded;
  }

}
