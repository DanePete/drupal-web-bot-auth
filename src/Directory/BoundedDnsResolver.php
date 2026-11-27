<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\Core\Site\Settings;

/**
 * A stub resolver with a hard deadline.
 *
 * PHP's resolver functions follow the C library's retry schedule, which an
 * attacker who runs a domain's nameservers can stretch to tens of seconds,
 * holding a PHP worker for each signed request that names it. This one
 * asks the configured recursive resolvers directly, over UDP (TCP when an
 * answer is truncated), and gives up at the deadline whatever happens.
 *
 * The answer is used once: DirectoryFetcher checks every address and then
 * connects to one of them by address, so nothing resolves the name again.
 */
final class BoundedDnsResolver implements HostResolverInterface {

  /**
   * At most this many addresses are returned per host.
   */
  private const MAX_ADDRESSES = 16;

  /**
   * Most nameservers asked, as in the C library (MAXNS).
   */
  private const MAX_NAMESERVERS = 3;

  /**
   * Largest response read over UDP or TCP.
   */
  private const MAX_RESPONSE = 65535;

  /**
   * Constructs the resolver.
   *
   * @param list<array{0: string, 1: int}> $nameservers
   *   Address and port of each recursive resolver, in the order asked.
   */
  public function __construct(
    private readonly array $nameservers,
  ) {}

  /**
   * Builds the resolver from settings.php, or from /etc/resolv.conf.
   *
   * $settings['web_bot_auth_resolvers'] lists resolvers as "192.0.2.53",
   * "192.0.2.53:5353" or "[2001:db8::53]:53". Without it, the system's
   * nameservers are used. With neither, names go through the C library,
   * without a time bound, and the status report says so.
   */
  public static function fromSettings(Settings $settings, string $resolvConf = '/etc/resolv.conf'): HostResolverInterface {
    $configured = $settings->get('web_bot_auth_resolvers');
    $servers = is_array($configured)
      ? self::parseServers(array_filter($configured, 'is_string'))
      : self::systemNameservers($resolvConf);
    return $servers === [] ? new SystemHostResolver() : new self($servers);
  }

  /**
   * {@inheritdoc}
   */
  public function resolve(string $host, float $timeout): array {
    $deadline = microtime(TRUE) + max(0.0, $timeout);
    $count = count($this->nameservers);
    foreach ($this->nameservers as $index => [$address, $port]) {
      $remaining = $deadline - microtime(TRUE);
      if ($remaining <= 0) {
        break;
      }
      // Each resolver gets an equal share of what is left, so one that
      // never answers cannot use up the time the next one needs.
      $addresses = $this->ask($address, $port, $host, microtime(TRUE) + $remaining / ($count - $index));
      if ($addresses !== NULL) {
        return array_slice($addresses, 0, self::MAX_ADDRESSES);
      }
    }
    return [];
  }

  /**
   * {@inheritdoc}
   */
  public function isBounded(): bool {
    return TRUE;
  }

  /**
   * Asks one resolver for the A and AAAA records of a name.
   *
   * @return list<string>|null
   *   The addresses (possibly none, for a name that does not exist), or
   *   NULL when this resolver gave no usable answer in time.
   */
  private function ask(string $address, int $port, string $host, float $deadline): ?array {
    $socket = @stream_socket_client('udp://' . self::authority($address, $port), $errno, $error, 1);
    if ($socket === FALSE) {
      return NULL;
    }
    stream_set_blocking($socket, FALSE);
    $pending = [];
    foreach ([DnsMessage::TYPE_A, DnsMessage::TYPE_AAAA] as $type) {
      $id = random_int(0, 0xFFFF);
      $pending[$id] = $type;
      @fwrite($socket, DnsMessage::query($id, $host, $type));
    }

    $answers = [];
    $answered = FALSE;
    while ($pending !== [] && ($wait = $deadline - microtime(TRUE)) > 0) {
      $read = [$socket];
      $write = NULL;
      $except = NULL;
      if (@stream_select($read, $write, $except, (int) $wait, (int) (($wait - (int) $wait) * 1000000)) < 1) {
        break;
      }
      $packet = @fread($socket, self::MAX_RESPONSE);
      if (!is_string($packet) || $packet === '') {
        // Typically an ICMP "port unreachable": nothing listens there.
        break;
      }
      foreach ($pending as $id => $type) {
        $response = DnsMessage::parse($packet, $id, $host, $type);
        if ($response === NULL) {
          continue;
        }
        if ($response['truncated']) {
          $response = $this->askOverTcp($address, $port, $host, $type, $deadline) ?? $response;
        }
        if (in_array($response['rcode'], [DnsMessage::RCODE_OK, DnsMessage::RCODE_NXDOMAIN], TRUE)) {
          $answered = TRUE;
          $answers[$type] = $response['addresses'];
        }
        unset($pending[$id]);
        break;
      }
    }
    fclose($socket);
    if (!$answered) {
      return NULL;
    }
    return array_merge($answers[DnsMessage::TYPE_A] ?? [], $answers[DnsMessage::TYPE_AAAA] ?? []);
  }

  /**
   * Repeats one query over TCP, after a truncated UDP answer.
   *
   * @return array{rcode: int, truncated: bool, addresses: list<string>}|null
   *   The parsed response, or NULL when none arrived in time.
   */
  private function askOverTcp(string $address, int $port, string $host, int $type, float $deadline): ?array {
    $wait = $deadline - microtime(TRUE);
    if ($wait <= 0) {
      return NULL;
    }
    $socket = @stream_socket_client('tcp://' . self::authority($address, $port), $errno, $error, $wait);
    if ($socket === FALSE) {
      return NULL;
    }
    stream_set_blocking($socket, FALSE);
    $id = random_int(0, 0xFFFF);
    $query = DnsMessage::query($id, $host, $type);
    @fwrite($socket, pack('n', strlen($query)) . $query);
    $buffer = '';
    $expected = NULL;
    while (($wait = $deadline - microtime(TRUE)) > 0) {
      $read = [$socket];
      $write = NULL;
      $except = NULL;
      if (@stream_select($read, $write, $except, (int) $wait, (int) (($wait - (int) $wait) * 1000000)) < 1) {
        break;
      }
      $chunk = @fread($socket, self::MAX_RESPONSE);
      if (!is_string($chunk) || $chunk === '') {
        break;
      }
      $buffer .= $chunk;
      if ($expected === NULL && strlen($buffer) >= 2) {
        $expected = unpack('n', $buffer)[1] ?? 0;
      }
      if ($expected !== NULL && strlen($buffer) >= 2 + $expected) {
        fclose($socket);
        return DnsMessage::parse(substr($buffer, 2, $expected), $id, $host, $type);
      }
    }
    fclose($socket);
    return NULL;
  }

  /**
   * Reads the nameservers of a resolv.conf file.
   *
   * @return list<array{0: string, 1: int}>
   *   Address and port 53 for each usable "nameserver" line.
   */
  public static function systemNameservers(string $file): array {
    $contents = @file_get_contents($file, FALSE, NULL, 0, 65536);
    if (!is_string($contents)) {
      return [];
    }
    $servers = [];
    foreach (preg_split('/\R/', $contents) ?: [] as $line) {
      if (preg_match('/^\s*nameserver\s+(\S+)/', $line, $matches) === 1 && filter_var($matches[1], FILTER_VALIDATE_IP) !== FALSE) {
        $servers[] = [$matches[1], 53];
      }
    }
    return array_slice($servers, 0, self::MAX_NAMESERVERS);
  }

  /**
   * Reads resolvers given as "address", "address:port" or "[v6]:port".
   *
   * @param array<mixed, string> $values
   *   The configured values.
   *
   * @return list<array{0: string, 1: int}>
   *   Address and port of each valid entry.
   */
  public static function parseServers(array $values): array {
    $servers = [];
    foreach ($values as $value) {
      $value = trim($value);
      if (filter_var($value, FILTER_VALIDATE_IP) !== FALSE) {
        $servers[] = [$value, 53];
      }
      elseif (preg_match('/^(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):(\d{1,5})$/', $value, $matches) === 1) {
        $address = $matches[1] !== '' ? $matches[1] : $matches[2];
        $port = (int) $matches[3];
        if (filter_var($address, FILTER_VALIDATE_IP) !== FALSE && $port > 0 && $port < 65536) {
          $servers[] = [$address, $port];
        }
      }
    }
    return array_slice($servers, 0, self::MAX_NAMESERVERS);
  }

  /**
   * Formats an address and port for a stream URL.
   */
  private static function authority(string $address, int $port): string {
    return (str_contains($address, ':') ? '[' . $address . ']' : $address) . ':' . $port;
  }

}
