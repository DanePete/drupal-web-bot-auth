<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth_test;

use Drupal\Core\State\StateInterface;
use Drupal\web_bot_auth\Directory\HostResolverInterface;

/**
 * Resolves host names from state, so tests never touch real DNS.
 *
 * Unknown names resolve to 192.0.2.10 (TEST-NET-1), which tests allow
 * through $settings['web_bot_auth_allowed_ip_ranges'].
 */
final class FakeHostResolver implements HostResolverInterface {

  /**
   * State key holding addresses, keyed by host name.
   */
  public const HOSTS = 'web_bot_auth_test.hosts';

  /**
   * State key counting lookups, for tests that bound the work per request.
   */
  public const CALLS = 'web_bot_auth_test.resolver_calls';

  public function __construct(
    private readonly StateInterface $state,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function resolve(string $host, float $timeout): array {
    $calls = $this->state->get(self::CALLS, 0);
    $this->state->set(self::CALLS, $calls + 1);
    return $this->state->get(self::HOSTS, [])[$host] ?? ['192.0.2.10'];
  }

  /**
   * {@inheritdoc}
   */
  public function isBounded(): bool {
    return TRUE;
  }

}
