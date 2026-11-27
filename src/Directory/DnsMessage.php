<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

// cspell:ignore nflags nclass nlength nttl ntype
/**
 * Builds DNS queries and reads the address answers (RFC 1035, RFC 3596).
 *
 * Only what a stub resolver needs: one question per query, A and AAAA
 * answers, and CNAME chains. Responses come from the network, so every read
 * is bounds-checked, compression pointers may only point backwards and are
 * capped, and anything that does not answer the question asked is ignored.
 */
final class DnsMessage {

  /**
   * Record type A.
   */
  public const TYPE_A = 1;

  /**
   * Record type AAAA.
   */
  public const TYPE_AAAA = 28;

  /**
   * Record type CNAME.
   */
  private const TYPE_CNAME = 5;

  /**
   * Record type OPT (EDNS, RFC 6891).
   */
  private const TYPE_OPT = 41;

  /**
   * Class IN.
   */
  private const CLASS_IN = 1;

  /**
   * UDP payload size advertised through EDNS (the DNS flag day value).
   */
  private const EDNS_PAYLOAD = 1232;

  /**
   * Most answer records read from one response.
   */
  private const MAX_ANSWERS = 64;

  /**
   * Most CNAME links followed.
   */
  private const MAX_CNAME_HOPS = 8;

  /**
   * Most compression pointers followed while reading one name.
   */
  private const MAX_POINTERS = 16;

  /**
   * Response code: no error.
   */
  public const RCODE_OK = 0;

  /**
   * Response code: the name does not exist.
   */
  public const RCODE_NXDOMAIN = 3;

  /**
   * Builds a recursive query for one name and type.
   *
   * @param int $id
   *   The 16-bit query ID.
   * @param string $name
   *   A canonical host name.
   * @param int $type
   *   ::TYPE_A or ::TYPE_AAAA.
   */
  public static function query(int $id, string $name, int $type): string {
    // Header: ID, RD set, one question, one additional record (EDNS OPT).
    $packet = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 1);
    $packet .= self::encodeName($name) . pack('nn', $type, self::CLASS_IN);
    // OPT: root name, type, payload size, extended RCODE/version/flags 0.
    $packet .= "\x00" . pack('nnNn', self::TYPE_OPT, self::EDNS_PAYLOAD, 0, 0);
    return $packet;
  }

  /**
   * Reads a response to a query built by ::query().
   *
   * @param string $packet
   *   The response bytes.
   * @param int $id
   *   The ID the query used.
   * @param string $name
   *   The name asked about.
   * @param int $type
   *   The type asked about.
   *
   * @return array{rcode: int, truncated: bool, addresses: list<string>}|null
   *   The response code, whether it was truncated, and the addresses of
   *   the asked type for the name or its CNAME targets; NULL when the
   *   packet is malformed or answers a different question.
   */
  public static function parse(string $packet, int $id, string $name, int $type): ?array {
    if (strlen($packet) < 12) {
      return NULL;
    }
    $header = unpack('nid/nflags/nqd/nan/nns/nar', $packet);
    if (!is_array($header) || $header['id'] !== $id || ($header['flags'] & 0x8000) === 0 || ($header['flags'] & 0x7800) !== 0 || $header['qd'] !== 1) {
      return NULL;
    }
    $offset = 12;
    $question = self::readName($packet, $offset);
    if ($question === NULL || $question !== strtolower($name) || $offset + 4 > strlen($packet)) {
      return NULL;
    }
    $questionFields = unpack('ntype/nclass', $packet, $offset);
    if (!is_array($questionFields) || $questionFields['type'] !== $type || $questionFields['class'] !== self::CLASS_IN) {
      return NULL;
    }
    $offset += 4;

    $cnames = [];
    $records = [];
    $count = min($header['an'], self::MAX_ANSWERS);
    for ($i = 0; $i < $count; $i++) {
      $owner = self::readName($packet, $offset);
      if ($owner === NULL || $offset + 10 > strlen($packet)) {
        return NULL;
      }
      $fields = unpack('ntype/nclass/Nttl/nlength', $packet, $offset);
      if (!is_array($fields)) {
        return NULL;
      }
      $offset += 10;
      $end = $offset + $fields['length'];
      if ($end > strlen($packet)) {
        return NULL;
      }
      if ($fields['class'] === self::CLASS_IN) {
        if ($fields['type'] === self::TYPE_CNAME) {
          $target = $offset;
          $alias = self::readName($packet, $target);
          if ($alias === NULL || $target > $end) {
            return NULL;
          }
          $cnames[$owner] = $alias;
        }
        elseif ($fields['type'] === $type && $fields['length'] === ($type === self::TYPE_A ? 4 : 16)) {
          $records[$owner][] = (string) inet_ntop(substr($packet, $offset, $fields['length']));
        }
      }
      $offset = $end;
    }

    // Only addresses of the asked name, or of the names its CNAME chain
    // leads to, answer the question.
    $addresses = [];
    $current = strtolower($name);
    for ($hop = 0; $hop <= self::MAX_CNAME_HOPS; $hop++) {
      foreach ($records[$current] ?? [] as $address) {
        $addresses[] = $address;
      }
      if (!isset($cnames[$current])) {
        break;
      }
      $current = $cnames[$current];
    }
    return [
      'rcode' => $header['flags'] & 0x000F,
      'truncated' => ($header['flags'] & 0x0200) !== 0,
      'addresses' => array_values(array_unique($addresses)),
    ];
  }

  /**
   * Encodes a name as length-prefixed labels.
   */
  private static function encodeName(string $name): string {
    $encoded = '';
    foreach (explode('.', rtrim($name, '.')) as $label) {
      $encoded .= pack('C', strlen($label)) . $label;
    }
    return $encoded . "\x00";
  }

  /**
   * Reads a possibly compressed name, advancing the offset past it.
   *
   * @return string|null
   *   The lowercase name without a trailing dot, or NULL when malformed.
   */
  private static function readName(string $packet, int &$offset): ?string {
    $labels = [];
    $position = $offset;
    $length = strlen($packet);
    $pointers = 0;
    $total = 0;
    $end = NULL;
    while (TRUE) {
      if ($position >= $length) {
        return NULL;
      }
      $size = ord($packet[$position]);
      if ($size === 0) {
        $position++;
        break;
      }
      if (($size & 0xC0) === 0xC0) {
        if ($position + 1 >= $length || ++$pointers > self::MAX_POINTERS) {
          return NULL;
        }
        $target = (($size & 0x3F) << 8) | ord($packet[$position + 1]);
        // Pointers only ever refer to earlier data; anything else loops.
        if ($target >= $position) {
          return NULL;
        }
        $end ??= $position + 2;
        $position = $target;
        continue;
      }
      if (($size & 0xC0) !== 0 || $position + 1 + $size > $length) {
        return NULL;
      }
      $total += $size + 1;
      if ($total > 255) {
        return NULL;
      }
      $label = substr($packet, $position + 1, $size);
      // A dot inside a label would read as two labels when compared.
      if (str_contains($label, '.')) {
        return NULL;
      }
      $labels[] = strtolower($label);
      $position += 1 + $size;
    }
    $offset = $end ?? $position;
    return implode('.', $labels);
  }

}
