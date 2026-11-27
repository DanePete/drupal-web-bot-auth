<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\Core\Site\Settings;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Decides whether a directory fetch may connect to an address.
 *
 * The Signature-Agent URL is chosen by the client, so without this check any
 * request could make the site connect to its own database, a cloud metadata
 * endpoint or an internal admin panel (draft section 6.7). Everything that is
 * not globally routable unicast is refused, including the IPv6 forms that
 * embed an IPv4 address.
 */
final class IpAddressPolicy {

  /**
   * Ranges that are never fetched from (IANA special-purpose registries).
   */
  private const BLOCKED = [
    // IPv4.
    '0.0.0.0/8',
    '10.0.0.0/8',
    '100.64.0.0/10',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '172.16.0.0/12',
    '192.0.0.0/24',
    '192.0.2.0/24',
    '192.88.99.0/24',
    '192.168.0.0/16',
    '198.18.0.0/15',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '224.0.0.0/4',
    '240.0.0.0/4',
    // IPv6.
    '::/128',
    '::1/128',
    '::/96',
    // Local-use NAT64 (RFC 8215): not globally reachable, and shorter than
    // /96, so the IPv4 address sits elsewhere than in 64:ff9b::/96.
    '64:ff9b:1::/48',
    '100::/64',
    '2001::/23',
    '2001:db8::/32',
    '3fff::/20',
    '5f00::/16',
    'fc00::/7',
    'fe80::/10',
    'fec0::/10',
    'ff00::/8',
  ];

  /**
   * Constructs the policy.
   *
   * @param list<string> $allowedRanges
   *   CIDR ranges an administrator explicitly allows despite the block list,
   *   from $settings['web_bot_auth_allowed_ip_ranges'] in settings.php.
   */
  public function __construct(
    private readonly array $allowedRanges = [],
  ) {}

  /**
   * Builds the policy from settings.php.
   *
   * The escape hatch lives in settings.php rather than configuration so it
   * cannot be switched on from the UI or by a configuration import.
   */
  public static function fromSettings(Settings $settings): self {
    $ranges = $settings->get('web_bot_auth_allowed_ip_ranges', []);
    return new self(is_array($ranges) ? array_values(array_filter($ranges, 'is_string')) : []);
  }

  /**
   * Whether a directory may be fetched from this address.
   */
  public function isAllowed(string $address): bool {
    $packed = @inet_pton($address);
    if ($packed === FALSE) {
      return FALSE;
    }
    $canonical = (string) inet_ntop($packed);
    if ($this->allowedRanges !== [] && IpUtils::checkIp($canonical, $this->allowedRanges)) {
      return TRUE;
    }
    if (strlen($packed) === 4) {
      return !IpUtils::checkIp($canonical, self::BLOCKED);
    }
    $embedded = self::embeddedIpv4($packed);
    if ($embedded !== NULL) {
      // NAT64 (DNS64 on IPv6-only hosts) and the other embedding forms are
      // as safe as the IPv4 address they reach.
      return $this->isAllowed($embedded);
    }
    // Only global unicast space is ever a public directory.
    return IpUtils::checkIp($canonical, '2000::/3') && !IpUtils::checkIp($canonical, self::BLOCKED);
  }

  /**
   * Returns the IPv4 address carried inside an IPv6 one, if any.
   *
   * Covers IPv4-mapped (::ffff:0:0/96), the well-known NAT64 prefix
   * (64:ff9b::/96) and 6to4 (2002::/16), which all reach an IPv4 host.
   */
  private static function embeddedIpv4(string $packed): ?string {
    $hex = bin2hex($packed);
    $v4 = match (TRUE) {
      str_starts_with($hex, '00000000000000000000ffff') => substr($packed, 12, 4),
      str_starts_with($hex, '0064ff9b0000000000000000') => substr($packed, 12, 4),
      str_starts_with($hex, '2002') => substr($packed, 2, 4),
      default => NULL,
    };
    return $v4 === NULL ? NULL : (string) inet_ntop($v4);
  }

}
