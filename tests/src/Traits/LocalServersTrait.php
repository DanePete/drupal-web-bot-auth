<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Traits;

/**
 * Starts the DNS and HTTPS test servers on 127.0.0.1, in their own processes.
 *
 * The directory fetch path (resolver, address checks, cURL, TLS, limits)
 * can only be tested for real against something listening; these servers
 * run alongside the test and are stopped when it ends.
 */
trait LocalServersTrait {

  /**
   * The running server processes, with their pipes.
   *
   * @var list<array{process: resource, pipes: array<int, resource>}>
   */
  private array $serverProcesses = [];

  /**
   * Starts a fixture server and returns the port it reports.
   *
   * @param string $script
   *   The script in tests/fixtures.
   * @param list<string> $arguments
   *   Its arguments.
   */
  protected function startServer(string $script, array $arguments = []): int {
    $process = proc_open(
      [PHP_BINARY, dirname(__DIR__, 2) . '/fixtures/' . $script, ...$arguments],
      [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
      $pipes,
    );
    $this->assertIsResource($process);
    $this->serverProcesses[] = ['process' => $process, 'pipes' => $pipes];
    // Wait for the port line: a condition, bounded, never a fixed sleep.
    $read = [$pipes[1]];
    $write = $except = NULL;
    if (stream_select($read, $write, $except, 10) !== 1) {
      // The server's error output, without waiting for it to exit.
      stream_set_blocking($pipes[2], FALSE);
      $this->fail($script . ' did not start: ' . stream_get_contents($pipes[2]));
    }
    $port = (int) trim((string) fgets($pipes[1]));
    $this->assertGreaterThan(0, $port, $script . ' did not report a port.');
    return $port;
  }

  /**
   * Stops every server started by this test.
   */
  protected function stopServers(): void {
    foreach ($this->serverProcesses as ['process' => $process, 'pipes' => $pipes]) {
      // SIGKILL: the servers hold no state worth a clean shutdown.
      proc_terminate($process, 9);
      foreach ($pipes as $pipe) {
        fclose($pipe);
      }
      proc_close($process);
    }
    $this->serverProcesses = [];
  }

  /**
   * Writes a self-signed certificate for a host name.
   *
   * @param string $host
   *   The host name the certificate is for.
   * @param string $directory
   *   Where to write the files.
   *
   * @return array{pem: string, certificate: string}
   *   The certificate and key file for the server, and the certificate
   *   alone for the client to trust.
   */
  protected function writeCertificate(string $host, string $directory): array {
    $config = $directory . '/openssl.cnf';
    file_put_contents($config, implode("\n", [
      '[req]',
      // PHP before 8.4 checks this length even for an EC key and refuses
      // anything under 384, which a config file without it gives: 0.
      'default_bits = 2048',
      'distinguished_name = dn',
      '[dn]',
      '[v3]',
      'subjectAltName = DNS:' . $host,
      'basicConstraints = critical,CA:TRUE',
      'keyUsage = critical,digitalSignature,keyCertSign',
      '',
    ]));
    $options = ['config' => $config, 'digest_alg' => 'sha256'];
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'] + $options);
    $this->assertNotFalse($key, 'openssl_pkey_new: ' . $this->opensslErrors());
    $request = openssl_csr_new(['commonName' => $host], $key, $options);
    $this->assertNotFalse($request, 'openssl_csr_new: ' . $this->opensslErrors());
    $this->assertNotTrue($request);
    $certificate = openssl_csr_sign($request, NULL, $key, 1, ['x509_extensions' => 'v3'] + $options);
    $this->assertNotFalse($certificate, 'openssl_csr_sign: ' . $this->opensslErrors());
    $this->assertTrue(openssl_x509_export($certificate, $certificatePem), 'openssl_x509_export: ' . $this->opensslErrors());
    $this->assertTrue(openssl_pkey_export($key, $keyPem, NULL, $options), 'openssl_pkey_export: ' . $this->opensslErrors());
    file_put_contents($directory . '/certificate.pem', $certificatePem);
    file_put_contents($directory . '/server.pem', $certificatePem . $keyPem);
    return ['pem' => $directory . '/server.pem', 'certificate' => $directory . '/certificate.pem'];
  }

  /**
   * Returns and clears OpenSSL's queued errors, for a failure message.
   */
  protected function opensslErrors(): string {
    $errors = [];
    while (($error = openssl_error_string()) !== FALSE) {
      $errors[] = $error;
    }
    return ($errors === [] ? 'no OpenSSL error' : implode('; ', $errors)) . ' (' . OPENSSL_VERSION_TEXT . ', PHP ' . PHP_VERSION . ')';
  }

}
