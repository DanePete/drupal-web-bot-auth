<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Resolves names through the C library, which has no timeout of its own.
 *
 * Only used where no nameserver is known (no /etc/resolv.conf and no
 * $settings['web_bot_auth_resolvers']), and the status report says so:
 * the system resolver's retry schedule can hold a PHP worker for many
 * seconds on a name whose nameservers do not answer.
 */
final class SystemHostResolver implements HostResolverInterface {

  /**
   * At most this many addresses are considered per host.
   */
  private const MAX_ADDRESSES = 16;

  /**
   * {@inheritdoc}
   */
  public function resolve(string $host, float $timeout): array {
    $addresses = [];
    $records = @dns_get_record($host, DNS_A | DNS_AAAA);
    if (is_array($records)) {
      foreach ($records as $record) {
        $address = $record['ip'] ?? $record['ipv6'] ?? NULL;
        if (is_string($address)) {
          $addresses[] = $address;
        }
      }
    }
    return array_slice(array_values(array_unique($addresses)), 0, self::MAX_ADDRESSES);
  }

  /**
   * {@inheritdoc}
   */
  public function isBounded(): bool {
    return FALSE;
  }

}
