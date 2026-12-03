<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Cache\CacheBackendInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\web_bot_auth\Verification\AgentRegistry;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\VerifierSettings;

/**
 * Serves key directories from cache, fetching only when it has to.
 *
 * Follows draft appendix C: directories are cached for their (clamped) HTTP
 * lifetime; a failed refresh never evicts a known agent's cached directory
 * (section 6.10: an outage must not revoke an operator's keys everywhere at
 * once; other directories are dropped once no longer fresh), while a
 * successful refresh always replaces it, which is how a removed key stops
 * verifying; failures are negatively cached for at most five minutes (C.5),
 * per URL and, for failures that belong to the host (DNS, connection,
 * blocked address), per host; one fetch per host runs at a time (C.3).
 *
 * Every fetch costs an outbound connection that a client can trigger at
 * will, so each one is counted before it starts. Directories of known
 * agents have their own counter per agent, so traffic naming made-up
 * directories, which shares the per-client and site-wide counters, can
 * never use up the fetches a known agent needs.
 */
final class KeyDirectoryRepository {

  /**
   * Flood event for directory fetches.
   */
  public const FLOOD_EVENT = 'web_bot_auth.directory_fetch';

  /**
   * Prefix of this module's flood identifiers (for clearByPrefix()).
   */
  public const FLOOD_PREFIX = 'wba';

  /**
   * Cache tag on every cached directory.
   */
  public const CACHE_TAG = 'web_bot_auth_directory';

  /**
   * Upper bound on any negative caching, per appendix C.5.
   */
  private const MAX_NEGATIVE_TTL = 300;

  /**
   * Minimum gap between refetches triggered by an unknown key ID.
   */
  private const UNKNOWN_KEY_REFETCH_INTERVAL = 60;

  /**
   * Cron refreshes a known agent's directory this long before it expires.
   */
  private const WARM_MARGIN = 600;

  /**
   * Failures that say something about the host rather than one URL on it.
   */
  private const HOST_FAILURES = [
    Reason::DnsFailure,
    Reason::ConnectionFailed,
    Reason::BlockedAddress,
  ];

  public function __construct(
    private readonly DirectoryFetcherInterface $fetcher,
    private readonly CacheBackendInterface $cache,
    private readonly LockBackendInterface $lock,
    private readonly FloodInterface $flood,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly TimeInterface $time,
    private readonly AgentRegistry $agents,
  ) {}

  /**
   * Returns a usable directory for a target, fetching if needed.
   *
   * Never waits on another request: when this request has used its fetch,
   * a limit is reached, or another request is fetching the same host, the
   * stale copy is returned if there is one, and otherwise the failure is
   * reported at once, which leaves the signature unverified.
   *
   * @param \Drupal\web_bot_auth\Directory\DiscoveryTarget $target
   *   The directory to get.
   * @param \Drupal\web_bot_auth\Directory\FetchBudget $budget
   *   The fetches this request may still start, and its client address.
   * @param bool $keyMissing
   *   TRUE to refresh a fresh directory early because a signature named a
   *   key it lacks (draft section 5.4), at most once a minute.
   * @param bool $known
   *   Whether the target is a known agent's, whose directory has its own
   *   counter.
   *
   * @throws \Drupal\web_bot_auth\Directory\DirectoryException
   */
  public function get(DiscoveryTarget $target, FetchBudget $budget, bool $keyMissing = FALSE, bool $known = FALSE): KeyDirectory {
    $settings = $this->settings();
    $now = $this->time->getCurrentTime();
    $cached = $this->cached($target);
    if ($cached !== NULL && $cached->isFresh($now) && (!$keyMissing || $now - $cached->fetchedAt < self::UNKNOWN_KEY_REFETCH_INTERVAL)) {
      return $cached;
    }
    $stale = $cached !== NULL && $now < $cached->freshUntil + $this->staleTtl($target, $settings) ? $cached : NULL;

    if ($this->backingOff($target, $now)) {
      return $stale ?? throw new DirectoryException(Reason::DiscoveryBackoff, 'A recent fetch of this directory, or from its host, failed.');
    }
    if (!$budget->take()) {
      return $stale ?? throw new DirectoryException(Reason::FetchDeferred, 'This request has already used its directory fetch.');
    }
    $counters = $this->counters($target, $budget->client, $known, $settings);
    foreach ($counters as [$identifier, $limit]) {
      if (!$this->flood->isAllowed(self::FLOOD_EVENT, $limit, $settings->fetchWindow, $identifier)) {
        return $stale ?? throw new DirectoryException(Reason::FetchRateLimited, 'The directory fetch limit was reached.');
      }
    }

    // The lock outlives the longest fetch, which the fetcher's deadline
    // bounds by the fetch timeout.
    $lockName = 'web_bot_auth:' . hash('sha256', $target->host);
    if (!$this->lock->acquire($lockName, $settings->timeout + 5)) {
      return $stale ?? throw new DirectoryException(Reason::DiscoveryInProgress, 'Another request is fetching from this host.');
    }
    try {
      // Another request may have stored a newer copy since the first read.
      $after = $this->cached($target);
      if ($after !== NULL && $after->fetchedAt > ($cached->fetchedAt ?? PHP_INT_MIN) && $after->isFresh($this->time->getCurrentTime())) {
        return $after;
      }
      foreach ($counters as [$identifier]) {
        $this->flood->register(self::FLOOD_EVENT, $settings->fetchWindow, $identifier);
      }
      return $this->fetchAndStore($target, $settings);
    }
    catch (DirectoryException $e) {
      return $stale ?? throw $e;
    }
    finally {
      $this->lock->release($lockName);
    }
  }

  /**
   * Refreshes directories that are missing or about to expire.
   *
   * Run from cron for known agents, so their directories are already
   * cached when they arrive, after a deploy cleared every cache.
   *
   * @param list<\Drupal\web_bot_auth\Directory\DiscoveryTarget> $targets
   *   The directories to keep warm.
   * @param int $limit
   *   Most fetches to make.
   *
   * @return int
   *   The number of fetches made.
   */
  public function warm(array $targets, int $limit): int {
    $settings = $this->settings();
    $fetches = 0;
    // Stalest first, never-fetched before all: in a fixed order the same
    // few agents would use every run's fetches whenever all of them are due
    // (hourly cron and hour-long directories), and the rest never would.
    $freshUntil = [];
    foreach ($targets as $index => $target) {
      $freshUntil[$index] = $this->cached($target)->freshUntil ?? PHP_INT_MIN;
    }
    asort($freshUntil);
    $targets = array_map(static fn (int $index): DiscoveryTarget => $targets[$index], array_keys($freshUntil));
    foreach ($targets as $target) {
      $now = $this->time->getCurrentTime();
      $cached = $this->cached($target);
      if ($fetches >= $limit || ($cached !== NULL && $cached->freshUntil - $now > self::WARM_MARGIN) || $this->backingOff($target, $now)) {
        continue;
      }
      $lockName = 'web_bot_auth:' . hash('sha256', $target->host);
      if (!$this->lock->acquire($lockName, $settings->timeout + 5)) {
        continue;
      }
      $fetches++;
      try {
        $this->fetchAndStore($target, $settings);
      }
      catch (DirectoryException) {
        // Recorded as a failure; the stale copy, if any, stays.
      }
      finally {
        $this->lock->release($lockName);
      }
    }
    return $fetches;
  }

  /**
   * Fetches a directory now, ignoring the cache and fetch limits.
   *
   * For operators (Drush and the admin check page), never for requests.
   *
   * @throws \Drupal\web_bot_auth\Directory\DirectoryException
   */
  public function refresh(DiscoveryTarget $target): KeyDirectory {
    return $this->fetchAndStore($target, $this->settings());
  }

  /**
   * Returns the cached directory for a target, fresh or stale.
   */
  public function cached(DiscoveryTarget $target): ?KeyDirectory {
    $item = $this->cache->get($this->directoryId($target), TRUE);
    return $item === FALSE ? NULL : KeyDirectory::fromArray($item->data);
  }

  /**
   * Forgets one directory and its failure record.
   */
  public function forget(DiscoveryTarget $target): void {
    $this->cache->deleteMultiple([$this->directoryId($target), $this->failureId($target), $this->hostFailureId($target)]);
  }

  /**
   * Forgets every cached directory and failure record.
   */
  public function clear(): void {
    $this->cache->deleteAll();
  }

  /**
   * Fetches, then caches the result or the failure.
   */
  private function fetchAndStore(DiscoveryTarget $target, VerifierSettings $settings): KeyDirectory {
    try {
      $directory = $this->fetcher->fetch($target);
    }
    catch (DirectoryException $e) {
      $now = $this->time->getCurrentTime();
      $ttl = min(self::MAX_NEGATIVE_TTL, max(1, $settings->negativeTtl, $e->retryAfter ?? 0));
      $record = ['until' => $now + $ttl, 'reason' => $e->reason->value];
      $this->cache->set($this->failureId($target), $record, $now + $ttl, [self::CACHE_TAG]);
      // A transfer that failed after the host answered (a URL that is slow
      // to respond, say) is about that URL: were it held against the host,
      // naming such a URL would keep every directory there from being
      // fetched.
      if (in_array($e->reason, self::HOST_FAILURES, TRUE) && !$e->reachedHost) {
        $this->cache->set($this->hostFailureId($target), $record, $now + $ttl, [self::CACHE_TAG]);
      }
      throw $e;
    }
    $this->cache->set($this->directoryId($target), $directory->toArray(), $directory->freshUntil + $this->staleTtl($target, $settings), [self::CACHE_TAG]);
    $this->cache->deleteMultiple([$this->failureId($target), $this->hostFailureId($target)]);
    return $directory;
  }

  /**
   * Whether a recent failure of this URL or its host is being waited out.
   */
  private function backingOff(DiscoveryTarget $target, int $now): bool {
    $ids = [$this->failureId($target), $this->hostFailureId($target)];
    foreach ($this->cache->getMultiple($ids) as $item) {
      if (is_array($item->data) && ($item->data['until'] ?? 0) > $now) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Returns how long a directory outlives its freshness while refreshes fail.
   *
   * Only a known agent's own directory does: an agent's outage must not
   * revoke its keys everywhere. Anyone can name any number of directories of
   * their own making (or a known agent's URL with a query added), and those
   * are dropped once no longer fresh, which bounds what the cache holds by
   * the site-wide fetch limit and the longest cache lifetime.
   */
  private function staleTtl(DiscoveryTarget $target, VerifierSettings $settings): int {
    $known = $target->fetchUrl === $target->identifier && $this->agents->findByIdentifier($target->identifier) !== NULL;
    return $known ? $settings->staleTtl : 0;
  }

  /**
   * Returns the flood counters a fetch is charged to, with their limits.
   *
   * @return list<array{0: string, 1: int}>
   *   Flood identifier and limit per counter.
   */
  private function counters(DiscoveryTarget $target, string $client, bool $known, VerifierSettings $settings): array {
    // A known agent's counter is for its directory itself. The same URL with
    // a query added is the same identifier (draft section 5.5) but another
    // URL to fetch, and anyone can send any number of those: they are
    // charged to whoever sent them, like any made-up directory.
    if ($known && $target->fetchUrl === $target->identifier) {
      return [[self::floodId('agent:' . $target->identifier), $settings->clientFetchLimit]];
    }
    return [
      [self::floodId('client:' . self::network($client)), $settings->clientFetchLimit],
      [self::FLOOD_PREFIX . '-site', $settings->globalFetchLimit],
    ];
  }

  /**
   * Returns the part of a client address one person is assumed to control.
   *
   * An IPv6 client usually has a whole /64 to rotate through, so that is
   * what the per-client limit counts. An IPv4 client written as IPv6
   * ("::ffff:192.0.2.1", as some proxies and dual-stack listeners report
   * it) is that one IPv4 address: cut to a /64 it would share a counter with
   * every other client reported that way.
   */
  private static function network(string $client): string {
    $packed = @inet_pton($client);
    if ($packed === FALSE || strlen($packed) !== 16) {
      return $client;
    }
    if (str_starts_with($packed, str_repeat("\0", 10) . "\xFF\xFF")) {
      return (string) inet_ntop(substr($packed, 12));
    }
    return (string) inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
  }

  /**
   * Returns a flood identifier that does not reveal what it counts.
   *
   * Keyed with the site's hash salt: a plain hash of an IPv4 address is
   * reversed by trying all four billion of them.
   */
  private static function floodId(string $value): string {
    return self::FLOOD_PREFIX . '-' . substr(hash_hmac('sha256', $value, Settings::getHashSalt()), 0, 40);
  }

  /**
   * Returns the current settings.
   */
  private function settings(): VerifierSettings {
    return VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
  }

  /**
   * Cache ID of a directory, keyed by the URL actually fetched.
   */
  private function directoryId(DiscoveryTarget $target): string {
    return 'directory:' . hash('sha256', $target->fetchUrl);
  }

  /**
   * Cache ID of a directory's most recent failure.
   */
  private function failureId(DiscoveryTarget $target): string {
    return 'failure:' . hash('sha256', $target->fetchUrl);
  }

  /**
   * Cache ID of the most recent host-level failure of a directory's host.
   */
  private function hostFailureId(DiscoveryTarget $target): string {
    return 'host_failure:' . hash('sha256', $target->host);
  }

}
