<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * The "@query-param" encoding rules of RFC 9421 section 2.2.8.
 *
 * Parsing follows WHATWG URL application/x-www-form-urlencoded parsing, and
 * values are re-encoded with that standard's percent-encode set and "%20"
 * for spaces. PHP's parse_str() is not usable here: it mangles names
 * containing dots, spaces and brackets.
 */
final class QueryParameters {

  /**
   * Parses a raw query string into decoded (name, value) pairs.
   *
   * @return list<array{0: string, 1: string}>
   *   The pairs, in query order.
   */
  public static function parse(string $query): array {
    $pairs = [];
    foreach (explode('&', $query) as $sequence) {
      if ($sequence === '') {
        continue;
      }
      $equals = strpos($sequence, '=');
      $name = $equals === FALSE ? $sequence : substr($sequence, 0, $equals);
      $value = $equals === FALSE ? '' : substr($sequence, $equals + 1);
      $pairs[] = [self::decode($name), self::decode($value)];
    }
    return $pairs;
  }

  /**
   * Percent-encodes a decoded name or value for the signature base.
   */
  public static function encode(string $value): string {
    // rawurlencode() leaves "~" alone and encodes "*"; the WHATWG
    // application/x-www-form-urlencoded set does the opposite.
    return str_replace(['~', '%2A'], ['%7E', '*'], rawurlencode($value));
  }

  /**
   * Decodes one name or value: "+" to space, percent-decode, then UTF-8.
   */
  private static function decode(string $value): string {
    $bytes = rawurldecode(str_replace('+', ' ', $value));
    if (mb_check_encoding($bytes, 'UTF-8')) {
      return $bytes;
    }
    // WHATWG "UTF-8 decode without BOM" replaces invalid sequences with
    // U+FFFD rather than failing.
    $previous = mb_substitute_character();
    mb_substitute_character(0xFFFD);
    $decoded = mb_convert_encoding($bytes, 'UTF-8', 'UTF-8');
    mb_substitute_character($previous);
    return $decoded;
  }

}
