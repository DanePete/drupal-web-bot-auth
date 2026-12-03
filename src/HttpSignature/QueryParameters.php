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
   * Whether PHP reads a signed parameter with the value that was signed.
   *
   * PHP builds $_GET, and so a request's query bag, with rules of its own: it
   * drops leading spaces from names, turns " " and "." into "_", reads "["
   * as an array and stops a name at a NUL byte. Two names that are distinct
   * here can be one name to PHP, and then the value an application reads is
   * not the one signed ("id=1&+id=2" reads as id=2).
   *
   * @param array<mixed> $parsed
   *   The whole query as parse_str() reads it.
   * @param string $name
   *   The signed name, percent-encoded as in the component identifier.
   * @param string $value
   *   The signed value, percent-encoded as in the signature base.
   */
  public static function phpAgrees(array $parsed, string $name, string $value): bool {
    parse_str($name . '=' . $value, $alone);
    return self::contains($parsed, $alone);
  }

  /**
   * Whether every value in one parse_str() result is in another.
   *
   * @param array<mixed> $whole
   *   The larger result.
   * @param array<mixed> $part
   *   The values that must be in it.
   */
  private static function contains(array $whole, array $part): bool {
    foreach ($part as $key => $value) {
      if (!array_key_exists($key, $whole)) {
        return FALSE;
      }
      $match = is_array($value)
        ? is_array($whole[$key]) && self::contains($whole[$key], $value)
        : $whole[$key] === $value;
      if (!$match) {
        return FALSE;
      }
    }
    return TRUE;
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
