<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Psr\Http\Message\ResponseInterface;

/**
 * Works out how long a fetched directory stays fresh.
 *
 * Draft appendix C.4 asks verifiers to use normal HTTP caching, but the
 * values come from a server the client chose, so they are clamped: a
 * "max-age" of a year would keep a removed (possibly compromised) key valid
 * for a year, and "no-store" taken literally would mean one outbound fetch
 * per signed request, which C.4 also warns against.
 */
final class CacheLifetime {

  /**
   * Returns the freshness lifetime in seconds, within the configured bounds.
   */
  public static function fromResponse(ResponseInterface $response, int $now, int $minimum, int $default, int $maximum): int {
    $lifetime = NULL;
    $directives = self::cacheControl($response->getHeaderLine('Cache-Control'));
    if (isset($directives['no-store']) || isset($directives['no-cache'])) {
      $lifetime = $minimum;
    }
    elseif (isset($directives['max-age']) && preg_match('/^\d{1,10}$/', $directives['max-age']) === 1) {
      $age = preg_match('/^\d{1,10}$/', $response->getHeaderLine('Age')) === 1 ? (int) $response->getHeaderLine('Age') : 0;
      $lifetime = (int) $directives['max-age'] - $age;
    }
    elseif ($response->hasHeader('Expires')) {
      $expires = self::httpDate($response->getHeaderLine('Expires'));
      $date = self::httpDate($response->getHeaderLine('Date')) ?? $now;
      // An invalid Expires value means "already expired" (RFC 9111 5.3).
      $lifetime = $expires === NULL ? 0 : $expires - $date;
    }
    return max($minimum, min($maximum, $lifetime ?? $default));
  }

  /**
   * Parses Retry-After (seconds or an HTTP date) into a delay in seconds.
   */
  public static function retryAfter(ResponseInterface $response, int $now): ?int {
    $value = trim($response->getHeaderLine('Retry-After'));
    if ($value === '') {
      return NULL;
    }
    if (preg_match('/^\d{1,10}$/', $value) === 1) {
      return (int) $value;
    }
    $date = self::httpDate($value);
    return $date === NULL ? NULL : max(0, $date - $now);
  }

  /**
   * Splits a Cache-Control value into lowercased directives.
   *
   * @return array<string, string>
   *   Directive values keyed by name; valueless directives map to ''.
   */
  private static function cacheControl(string $value): array {
    $directives = [];
    foreach (explode(',', $value) as $part) {
      $part = trim($part);
      if ($part === '') {
        continue;
      }
      [$name, $argument] = array_pad(explode('=', $part, 2), 2, '');
      $directives[strtolower(trim($name))] = trim(trim($argument), '"');
    }
    return $directives;
  }

  /**
   * Parses an IMF-fixdate (and the obsolete forms PHP understands).
   */
  private static function httpDate(string $value): ?int {
    if ($value === '' || strlen($value) > 64) {
      return NULL;
    }
    $date = \DateTimeImmutable::createFromFormat('D, d M Y H:i:s \G\M\T', $value, new \DateTimeZone('UTC'));
    if ($date === FALSE) {
      $timestamp = strtotime($value);
      return $timestamp === FALSE ? NULL : $timestamp;
    }
    return $date->getTimestamp();
  }

}
