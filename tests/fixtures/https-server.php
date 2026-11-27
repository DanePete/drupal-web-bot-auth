<?php

/**
 * @file
 * An HTTPS server for tests: serves a key directory over real TLS.
 *
 * Run as "php https-server.php CERT_AND_KEY_PEM DIRECTORY_JSON LOG_FILE".
 * It prints the port it listens on (127.0.0.1) and serves one connection at
 * a time until it is killed. The request line and Host header of every
 * request are appended to the log file.
 *
 * Paths:
 * - /jwks: the JSON file as application/jwk-set+json.
 * - /slow: the same, three seconds late.
 * - /big: 256 KB of JSON without a Content-Length.
 * - /redirect: a 302 to http://127.0.0.1/.
 * - anything else: 404.
 */

declare(strict_types=1);

[, $pem, $directory, $log] = $argv + [NULL, '', '', ''];
$context = stream_context_create(['ssl' => ['local_cert' => $pem]]);
$server = stream_socket_server('tls://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
if ($server === FALSE) {
  fwrite(STDERR, "Could not bind: $error\n");
  exit(1);
}
$name = (string) stream_socket_get_name($server, FALSE);
echo substr($name, strrpos($name, ':') + 1), "\n";

while (TRUE) {
  $client = @stream_socket_accept($server, 60);
  if ($client === FALSE) {
    continue;
  }
  stream_set_timeout($client, 5);
  $head = '';
  while (!str_contains($head, "\r\n\r\n") && strlen($head) < 16384 && !feof($client)) {
    $chunk = fread($client, 1024);
    if (!is_string($chunk) || $chunk === '') {
      break;
    }
    $head .= $chunk;
  }
  $lines = explode("\r\n", $head);
  $host = '';
  foreach ($lines as $line) {
    if (stripos($line, 'host:') === 0) {
      $host = trim(substr($line, 5));
    }
  }
  file_put_contents($log, $lines[0] . ' | Host: ' . $host . "\n", FILE_APPEND);
  $path = explode(' ', $lines[0])[1] ?? '';

  $json = (string) file_get_contents($directory);
  switch ($path) {
    case '/slow':
      sleep(3);
      $response = "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: " . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json;
      break;

    case '/jwks':
      $response = "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: " . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json;
      break;

    case '/big':
      $response = "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nConnection: close\r\n\r\n{\"keys\":[" . str_repeat(' ', 262144) . ']}';
      break;

    case '/redirect':
      $response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      break;

    default:
      $response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  }
  @fwrite($client, $response);
  @fclose($client);
}
