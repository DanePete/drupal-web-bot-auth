<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Syntax-based path normalization (RFC 3986 sections 6.2.2 and 6.2.3).
 *
 * Draft -01 section 5.5 compares agent identifiers after this
 * normalization, so "https://a.example/%7Ekeys/./jwks" and
 * "https://a.example/~keys/jwks" are one agent, not two.
 */
final class UriNormalizer {

  /**
   * Characters RFC 3986 calls unreserved.
   */
  private const UNRESERVED = '/^[A-Za-z0-9\-._~]$/';

  /**
   * Normalizes a URI path: percent-encoding case, unreserved, dot segments.
   */
  public static function normalizePath(string $path): string {
    $path = (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static function (array $matches): string {
      $char = (string) hex2bin($matches[1]);
      return preg_match(self::UNRESERVED, $char) === 1 ? $char : '%' . strtoupper($matches[1]);
    }, $path);
    $path = self::removeDotSegments($path);
    return $path === '' ? '/' : $path;
  }

  /**
   * Removes dot segments (RFC 3986 section 5.2.4).
   */
  public static function removeDotSegments(string $input): string {
    $output = [];
    $segments = explode('/', $input);
    $last = count($segments) - 1;
    foreach ($segments as $index => $segment) {
      if ($segment === '.') {
        if ($index === $last) {
          $output[] = '';
        }
        continue;
      }
      if ($segment === '..') {
        if (count($output) > 1) {
          array_pop($output);
        }
        if ($index === $last) {
          $output[] = '';
        }
        continue;
      }
      $output[] = $segment;
    }
    $result = implode('/', $output);
    if (str_starts_with($input, '/') && !str_starts_with($result, '/')) {
      $result = '/' . $result;
    }
    return $result;
  }

}
