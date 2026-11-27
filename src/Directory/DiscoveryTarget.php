<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Where to fetch an agent's keys from, and the identifier that results.
 *
 * Draft -01 (section 5.5) fetches a Signature-Agent member value directly as
 * a JWK Set and makes that URL, minus any query, the agent's identifier.
 * Every agent deployed at the time of writing still sends the earlier form:
 * a bare origin such as "https://agent.example", meaning the directory at
 * that origin's well-known URI (draft -00 "directory" type, and the separate
 * directory draft it replaced). A bare origin is resolved that way here, so
 * both generations of signer verify, and both produce the same identifier:
 * the well-known URL that was actually fetched.
 */
final class DiscoveryTarget {

  /**
   * The well-known path registered by the draft (section 8.1).
   */
  public const WELL_KNOWN_PATH = '/.well-known/http-message-signatures-directory';

  /**
   * The directory media type (section 8.2).
   */
  public const MEDIA_TYPE = 'application/http-message-signatures-directory+json';

  /**
   * Longest member value accepted; longer values are treated as hostile.
   */
  public const MAX_URL_LENGTH = 2048;

  private function __construct(
    public readonly string $fetchUrl,
    public readonly string $identifier,
    public readonly string $host,
    public readonly bool $wellKnown,
    public readonly bool $legacyOrigin,
  ) {}

  /**
   * Builds a target from a Signature-Agent member value.
   *
   * @throws \Drupal\web_bot_auth\Directory\InvalidAgentUrlException
   */
  public static function fromMemberValue(string $value): self {
    if ($value === '' || strlen($value) > self::MAX_URL_LENGTH) {
      throw new InvalidAgentUrlException('The agent URL is empty or too long.');
    }
    if (preg_match('/[^\x21-\x7E]/', $value) === 1) {
      throw new InvalidAgentUrlException('The agent URL contains spaces, control or non-ASCII characters.');
    }
    $parts = parse_url($value);
    if ($parts === FALSE || !isset($parts['scheme'], $parts['host'])) {
      throw new InvalidAgentUrlException('The agent URL is not an absolute URL.');
    }
    if (strtolower($parts['scheme']) !== 'https') {
      throw new InvalidAgentUrlException('The agent URL must use https.');
    }
    if (isset($parts['user']) || isset($parts['pass'])) {
      throw new InvalidAgentUrlException('The agent URL must not contain credentials.');
    }
    if (isset($parts['port']) && $parts['port'] !== 443) {
      // Directories are bootstrap material on the standard port; refusing
      // others stops the header being used to probe arbitrary services.
      throw new InvalidAgentUrlException('The agent URL must use the default https port.');
    }
    $host = self::normalizeHost($parts['host']);

    $path = $parts['path'] ?? '';
    $hasQuery = array_key_exists('query', $parts);
    if (($path === '' || $path === '/') && !$hasQuery && !isset($parts['fragment'])) {
      $url = 'https://' . $host . self::WELL_KNOWN_PATH;
      return new self($url, $url, $host, TRUE, TRUE);
    }

    $normalizedPath = UriNormalizer::normalizePath($path);
    $identifier = 'https://' . $host . $normalizedPath;
    // The URL fetched is rebuilt from the canonical host, never passed on as
    // sent: cURL treats "agent.example." as a different name from the
    // "agent.example" that was checked, and would resolve it itself. The
    // identifier drops the query; the fetch keeps it.
    $fetch = $identifier . ($hasQuery ? '?' . $parts['query'] : '');
    return new self(
      $fetch,
      $identifier,
      $host,
      $normalizedPath === self::WELL_KNOWN_PATH,
      FALSE,
    );
  }

  /**
   * Normalizes an identifier typed by an administrator.
   *
   * @throws \Drupal\web_bot_auth\Directory\InvalidAgentUrlException
   */
  public static function normalizeIdentifier(string $value): string {
    return self::fromMemberValue(trim($value))->identifier;
  }

  /**
   * Returns the one spelling of a host that is checked and connected to.
   *
   * Lowercase, without the root label's trailing dot, ASCII only (an
   * internationalized name must arrive in its "xn--" form, which needs no
   * conversion), and never a numeric last label, which inet_aton() and cURL
   * read as an IPv4 address ("127.1", "0x7f.1").
   */
  private static function normalizeHost(string $host): string {
    $host = strtolower($host);
    if (str_starts_with($host, '[')) {
      $address = substr($host, 1, -1);
      if (!str_ends_with($host, ']') || filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === FALSE) {
        throw new InvalidAgentUrlException('The agent URL has an invalid IPv6 host.');
      }
      return '[' . inet_ntop((string) inet_pton($address)) . ']';
    }
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE) {
      return $host;
    }
    if (str_ends_with($host, '.')) {
      $host = substr($host, 0, -1);
    }
    // A DNS name with at least one dot; single-label names only resolve
    // through local search domains, which is never a public directory.
    if (strlen($host) > 253 || preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $host) !== 1) {
      throw new InvalidAgentUrlException('The agent URL host is not a valid public DNS name.');
    }
    if (ctype_digit(substr($host, (int) strrpos($host, '.') + 1))) {
      throw new InvalidAgentUrlException('The agent URL host is a numeric address in a form other than dotted quad.');
    }
    return $host;
  }

}
