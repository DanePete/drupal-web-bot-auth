<?php

/**
 * @file
 * A DNS server for tests, answering a fixed zone over UDP and TCP.
 *
 * Run as "php dns-server.php"; it prints the port it listens on (the same
 * for UDP and TCP, on 127.0.0.1) and serves until it is killed.
 *
 * The zone:
 * - agent.test, other.test: A 127.0.0.1, AAAA ::1.
 * - alias.test: CNAME agent.test, answered with the A record.
 * - big.test: truncated over UDP; A 127.0.0.1 over TCP.
 * - spoofed.test: an answer with the wrong ID first, then the real one.
 * - private.test: A 10.0.0.7.
 * - silent.test: never answered.
 * - anything else: NXDOMAIN.
 */

declare(strict_types=1);

/**
 * Returns the zone: addresses by name and record type.
 *
 * @return array<string, array<int, list<string>>>
 *   Addresses keyed by name, then by type (1 for A, 28 for AAAA).
 */
function wba_dns_zone(): array {
  return [
    'agent.test' => [1 => ['127.0.0.1'], 28 => ['::1']],
    'other.test' => [1 => ['127.0.0.1'], 28 => ['::1']],
    'big.test' => [1 => ['127.0.0.1'], 28 => []],
    'spoofed.test' => [1 => ['127.0.0.1'], 28 => []],
    'private.test' => [1 => ['10.0.0.7'], 28 => []],
  ];
}

/**
 * Reads the question of a query.
 *
 * @return array{id: int, name: string, type: int, question: string}|null
 *   The query ID, name, type and the raw question section.
 */
function wba_dns_question(string $packet): ?array {
  if (strlen($packet) < 17) {
    return NULL;
  }
  $id = unpack('n', $packet)[1];
  $offset = 12;
  $labels = [];
  while ($offset < strlen($packet) && ($length = ord($packet[$offset])) > 0) {
    $labels[] = strtolower(substr($packet, $offset + 1, $length));
    $offset += 1 + $length;
  }
  $offset++;
  if ($offset + 4 > strlen($packet)) {
    return NULL;
  }
  $type = unpack('n', $packet, $offset)[1];
  return [
    'id' => $id,
    'name' => implode('.', $labels),
    'type' => $type,
    'question' => substr($packet, 12, $offset + 4 - 12),
  ];
}

/**
 * Builds a response to a query.
 *
 * @param array{id: int, name: string, type: int, question: string} $query
 *   The query.
 * @param bool $overTcp
 *   Whether the response goes over TCP.
 */
function wba_dns_response(array $query, bool $overTcp): string {
  $name = $query['name'];
  $type = $query['type'];
  $answers = '';
  $count = 0;
  $flags = 0x8180;
  if ($name === 'alias.test') {
    // A CNAME to agent.test, then agent.test's address.
    $target = "\x05agent\x04test\x00";
    $answers .= "\xC0\x0C" . pack('nnNn', 5, 1, 60, strlen($target)) . $target;
    $count++;
    $offset = 12 + strlen($query['question']) + 12;
    foreach (wba_dns_zone()['agent.test'][$type] ?? [] as $address) {
      $packed = (string) inet_pton($address);
      $answers .= pack('n', 0xC000 | $offset) . pack('nnNn', $type, 1, 60, strlen($packed)) . $packed;
      $count++;
    }
  }
  elseif (isset(wba_dns_zone()[$name])) {
    if ($name === 'big.test' && !$overTcp) {
      $flags |= 0x0200;
    }
    else {
      foreach (wba_dns_zone()[$name][$type] ?? [] as $address) {
        $packed = (string) inet_pton($address);
        $answers .= "\xC0\x0C" . pack('nnNn', $type, 1, 60, strlen($packed)) . $packed;
        $count++;
      }
    }
  }
  else {
    $flags |= 3;
  }
  return pack('nnnnnn', $query['id'], $flags, 1, $count, 0, 0) . $query['question'] . $answers;
}

// Bind UDP and TCP to the same free port.
$udp = $tcp = FALSE;
for ($attempt = 0; $attempt < 20 && $tcp === FALSE; $attempt++) {
  $udp = stream_socket_server('udp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
  if ($udp === FALSE) {
    continue;
  }
  $name = (string) stream_socket_get_name($udp, FALSE);
  $port = (int) substr($name, strrpos($name, ':') + 1);
  $tcp = @stream_socket_server('tcp://127.0.0.1:' . $port, $errno, $error);
  if ($tcp === FALSE) {
    fclose($udp);
  }
}
if ($udp === FALSE || $tcp === FALSE) {
  fwrite(STDERR, "Could not bind.\n");
  exit(1);
}
echo $port, "\n";

while (TRUE) {
  $read = [$udp, $tcp];
  $write = $except = NULL;
  if (stream_select($read, $write, $except, 60) < 1) {
    continue;
  }
  foreach ($read as $socket) {
    if ($socket === $udp) {
      $packet = stream_socket_recvfrom($udp, 65535, 0, $peer);
      $query = is_string($packet) ? wba_dns_question($packet) : NULL;
      if ($query === NULL || $query['name'] === 'silent.test') {
        continue;
      }
      $response = wba_dns_response($query, FALSE);
      if ($query['name'] === 'spoofed.test') {
        $spoof = $query;
        $spoof['id'] ^= 1;
        $wrong = wba_dns_response(['name' => 'private.test'] + $spoof, FALSE);
        stream_socket_sendto($udp, $wrong, 0, $peer);
      }
      stream_socket_sendto($udp, $response, 0, $peer);
    }
    else {
      $client = @stream_socket_accept($tcp, 1);
      if ($client === FALSE) {
        continue;
      }
      stream_set_timeout($client, 2);
      $length = fread($client, 2);
      if (is_string($length) && strlen($length) === 2) {
        $packet = (string) fread($client, unpack('n', $length)[1]);
        $query = wba_dns_question($packet);
        if ($query !== NULL) {
          $response = wba_dns_response($query, TRUE);
          fwrite($client, pack('n', strlen($response)) . $response);
        }
      }
      fclose($client);
    }
  }
}
