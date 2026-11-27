<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Drupal\web_bot_auth\StructuredField\ByteSequence;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\ParseException;
use Drupal\web_bot_auth\StructuredField\Parser;

/**
 * Checks a Content-Digest field against the bytes received (RFC 9530).
 *
 * A directory response signature covers Content-Digest, not the body, so the
 * proof means nothing unless the digest is checked too (draft appendix B.1).
 */
final class ContentDigest {

  /**
   * Hash algorithms accepted, by RFC 9530 registry name.
   */
  private const ALGORITHMS = [
    'sha-256' => 'sha256',
    'sha-512' => 'sha512',
  ];

  /**
   * Whether the field value matches the content.
   *
   * At least one supported digest must be present, and every supported
   * digest present must match; unknown and deprecated algorithms are
   * ignored as RFC 9530 allows.
   */
  public static function matches(string $fieldValue, string $content): bool {
    try {
      $dictionary = Parser::parseDictionary($fieldValue);
    }
    catch (ParseException) {
      return FALSE;
    }
    $checked = 0;
    foreach (self::ALGORITHMS as $name => $algorithm) {
      if (!isset($dictionary[$name])) {
        continue;
      }
      $member = $dictionary[$name];
      if (!$member instanceof Item || !$member->value instanceof ByteSequence) {
        return FALSE;
      }
      if (!hash_equals(hash($algorithm, $content, TRUE), $member->value->bytes)) {
        return FALSE;
      }
      $checked++;
    }
    return $checked > 0;
  }

}
