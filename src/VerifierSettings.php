<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\Core\Config\ConfigBase;

/**
 * Typed view of web_bot_auth.settings.
 *
 * Read fresh from configuration each time (config is statically cached), so
 * a change applies to the next request without a container rebuild.
 */
final class VerifierSettings {

  /**
   * Constructs the settings.
   *
   * @param bool $enabled
   *   Whether signatures are verified at all.
   * @param bool $allowInsecureTransport
   *   Whether signatures received over plain HTTP are considered.
   * @param int $clockSkew
   *   Seconds of clock difference tolerated on created and expires.
   * @param int $maxValidity
   *   Longest expires minus created accepted, in seconds; 0 for no limit.
   * @param list<string> $requiredComponents
   *   Component names every signature must cover, beyond the protocol's.
   * @param string $replayProtection
   *   One of "none", "nonce" (reject reused nonces) or "nonce_required".
   * @param bool $allowTestKeys
   *   Whether published test keys are accepted (testing only).
   * @param string $discoveryMode
   *   Either "any" (fetch any public directory) or "known" (allowed agents).
   * @param float $timeout
   *   Wall-clock limit for one directory fetch, in seconds.
   * @param float $connectTimeout
   *   Connection limit for one directory fetch, in seconds.
   * @param int $maxBytes
   *   Largest directory accepted, in bytes.
   * @param int $maxKeys
   *   Most keys a directory may hold.
   * @param int $minTtl
   *   Shortest time a directory is cached, in seconds.
   * @param int $defaultTtl
   *   Cache time when the response gives none, in seconds.
   * @param int $maxTtl
   *   Longest time a directory is cached, in seconds.
   * @param int $staleTtl
   *   How long an expired directory stays usable when refetching fails.
   * @param int $negativeTtl
   *   How long a failed fetch is not retried, in seconds.
   * @param int $clientFetchLimit
   *   Directory fetches one client address (an IPv6 /64) may trigger per
   *   window, and fetches of one known agent's directory per window.
   * @param int $globalFetchLimit
   *   Fetches of directories not on the known agents list the whole site
   *   may make per window.
   * @param int $fetchWindow
   *   The fetch limit window, in seconds.
   * @param bool $requireDirectoryProof
   *   Whether every directory must carry a valid response proof for the key
   *   that signed (draft appendix B).
   * @param string $invalidAction
   *   Either "tag" or "block", for requests whose signatures are invalid.
   * @param string $deniedAction
   *   Either "tag" or "block", for requests verified as a denied agent.
   * @param list<string> $floodExemptEvents
   *   Flood event names verified, exempt agents bypass.
   * @param string $logging
   *   One of "off", "daily" (first occurrence of each kind per day) or "all".
   * @param bool $trafficReport
   *   Whether aggregate traffic counts are recorded.
   * @param int $trafficRetention
   *   Days of traffic counts kept.
   */
  public function __construct(
    public readonly bool $enabled = TRUE,
    public readonly bool $allowInsecureTransport = FALSE,
    public readonly int $clockSkew = 60,
    public readonly int $maxValidity = 3600,
    public readonly array $requiredComponents = [],
    public readonly string $replayProtection = 'nonce',
    public readonly bool $allowTestKeys = FALSE,
    public readonly string $discoveryMode = 'any',
    public readonly float $timeout = 3.0,
    public readonly float $connectTimeout = 2.0,
    public readonly int $maxBytes = 65536,
    public readonly int $maxKeys = 32,
    public readonly int $minTtl = 300,
    public readonly int $defaultTtl = 3600,
    public readonly int $maxTtl = 86400,
    public readonly int $staleTtl = 86400,
    public readonly int $negativeTtl = 300,
    public readonly int $clientFetchLimit = 10,
    public readonly int $globalFetchLimit = 60,
    public readonly int $fetchWindow = 60,
    public readonly bool $requireDirectoryProof = FALSE,
    public readonly string $invalidAction = 'tag',
    public readonly string $deniedAction = 'block',
    public readonly array $floodExemptEvents = [],
    public readonly string $logging = 'daily',
    public readonly bool $trafficReport = TRUE,
    public readonly int $trafficRetention = 90,
  ) {}

  /**
   * Builds the settings from configuration, falling back to defaults.
   */
  public static function fromConfig(ConfigBase $config): self {
    $defaults = new self();
    $bool = static fn (string $key, bool $default): bool => is_bool($config->get($key)) ? $config->get($key) : $default;
    $int = static fn (string $key, int $default): int => is_int($config->get($key)) ? $config->get($key) : $default;
    $float = static fn (string $key, float $default): float => is_int($config->get($key)) || is_float($config->get($key)) ? (float) $config->get($key) : $default;
    $string = static fn (string $key, string $default): string => is_string($config->get($key)) ? $config->get($key) : $default;
    $list = static fn (string $key): array => array_values(array_filter((array) $config->get($key), 'is_string'));

    return new self(
      $bool('enabled', $defaults->enabled),
      $bool('allow_insecure_transport', $defaults->allowInsecureTransport),
      $int('clock_skew', $defaults->clockSkew),
      $int('max_validity', $defaults->maxValidity),
      $list('required_components'),
      $string('replay_protection', $defaults->replayProtection),
      $bool('allow_test_keys', $defaults->allowTestKeys),
      $string('discovery.mode', $defaults->discoveryMode),
      $float('discovery.timeout', $defaults->timeout),
      $float('discovery.connect_timeout', $defaults->connectTimeout),
      $int('discovery.max_bytes', $defaults->maxBytes),
      $int('discovery.max_keys', $defaults->maxKeys),
      $int('discovery.min_ttl', $defaults->minTtl),
      $int('discovery.default_ttl', $defaults->defaultTtl),
      $int('discovery.max_ttl', $defaults->maxTtl),
      $int('discovery.stale_ttl', $defaults->staleTtl),
      $int('discovery.negative_ttl', $defaults->negativeTtl),
      $int('discovery.client_fetch_limit', $defaults->clientFetchLimit),
      $int('discovery.global_fetch_limit', $defaults->globalFetchLimit),
      $int('discovery.fetch_window', $defaults->fetchWindow),
      $bool('discovery.require_proof', $defaults->requireDirectoryProof),
      $string('policy.invalid', $defaults->invalidAction),
      $string('policy.denied', $defaults->deniedAction),
      $list('flood_exempt_events'),
      $string('logging', $defaults->logging),
      $bool('traffic_report', $defaults->trafficReport),
      $int('traffic_retention', $defaults->trafficRetention),
    );
  }

}
