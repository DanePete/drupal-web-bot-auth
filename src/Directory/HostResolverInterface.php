<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Resolves a host name to the addresses a fetch would connect to.
 */
interface HostResolverInterface {

  /**
   * Returns the IPv4 and IPv6 addresses of a host.
   *
   * @param string $host
   *   A canonical host name (see DiscoveryTarget).
   * @param float $timeout
   *   Seconds the lookup may take in all. Implementations that cannot bound
   *   the time say so through ::isBounded().
   *
   * @return list<string>
   *   The addresses; empty when the name does not resolve in time.
   */
  public function resolve(string $host, float $timeout): array;

  /**
   * Whether ::resolve() returns within its timeout.
   */
  public function isBounded(): bool;

}
