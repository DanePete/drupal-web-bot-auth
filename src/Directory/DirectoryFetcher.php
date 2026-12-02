<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Site\Settings;
use Drupal\web_bot_auth\Crypto\Jwk;
use Drupal\web_bot_auth\Crypto\JwkException;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\VerifierSettings;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\TransferStats;
use Psr\Http\Message\ResponseInterface;

/**
 * Fetches a key directory named by a request header, defensively.
 *
 * The URL is attacker-chosen, so every fetch is: https only, on port 443,
 * to a host whose every address is public, resolved once within a deadline
 * and then connected to by address, so nothing can resolve the name again
 * (DNS rebinding); with no redirects (draft section 5.5), one wall-clock
 * deadline covering the lookup and the transfer, a byte limit enforced
 * while reading, an identity content coding (so the limit is on what is
 * decoded and the Content-Digest can be checked) and a key-count limit
 * (draft section 6.7).
 */
final class DirectoryFetcher implements DirectoryFetcherInterface {

  /**
   * Media types accepted for a JWK Set served at a URL other than well-known.
   */
  private const JWKS_MEDIA_TYPES = [
    DiscoveryTarget::MEDIA_TYPE,
    'application/jwk-set+json',
    'application/json',
  ];

  /**
   * Constructs the fetcher.
   *
   * @param \GuzzleHttp\ClientInterface $httpClient
   *   The HTTP client, with redirects off.
   * @param \Drupal\web_bot_auth\Directory\HostResolverInterface $resolver
   *   The resolver.
   * @param \Drupal\web_bot_auth\Directory\IpAddressPolicy $ipPolicy
   *   The address policy.
   * @param \Drupal\web_bot_auth\Directory\DirectoryProofVerifier $proofVerifier
   *   The directory response proof verifier.
   * @param \Drupal\Core\Config\ConfigFactoryInterface $configFactory
   *   The config factory.
   * @param \Drupal\Component\Datetime\TimeInterface $time
   *   The time service.
   * @param \Drupal\Core\Site\Settings $siteSettings
   *   Site settings, to see whether an outbound proxy is configured.
   * @param int $port
   *   The port connected to. Agent URLs may only name 443; only the tests
   *   change this, to reach a server on an unprivileged port.
   */
  public function __construct(
    private readonly ClientInterface $httpClient,
    private readonly HostResolverInterface $resolver,
    private readonly IpAddressPolicy $ipPolicy,
    private readonly DirectoryProofVerifier $proofVerifier,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly TimeInterface $time,
    private readonly Settings $siteSettings,
    private readonly int $port = 443,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function fetch(DiscoveryTarget $target): KeyDirectory {
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    // One deadline for everything: the lookup may use up to the connect
    // timeout, and the transfer gets whatever is left.
    $deadline = microtime(TRUE) + $settings->timeout;
    $address = $this->address($target->host, min($settings->connectTimeout, $settings->timeout));
    $remaining = $deadline - microtime(TRUE);
    if ($remaining < 0.1) {
      throw new DirectoryException(Reason::ConnectionFailed, 'No time was left to connect after resolving the directory host.');
    }

    $request = new Request('GET', $target->fetchUrl, [
      'Accept' => $target->wellKnown ? DiscoveryTarget::MEDIA_TYPE : implode(', ', self::JWKS_MEDIA_TYPES),
      'Accept-Encoding' => 'identity',
    ]);
    $sink = new BoundedSink($settings->maxBytes);
    $headerFailure = NULL;
    $connectedTo = NULL;
    $reachedHost = FALSE;
    $options = [
      'timeout' => $remaining,
      'connect_timeout' => min($settings->connectTimeout, $remaining),
      'allow_redirects' => FALSE,
      'http_errors' => FALSE,
      'decode_content' => FALSE,
      'cookies' => FALSE,
      'protocols' => ['https'],
      'sink' => $sink,
      'on_stats' => static function (TransferStats $stats) use (&$connectedTo, &$reachedHost): void {
        $ip = $stats->getHandlerStat('primary_ip');
        $connectedTo = is_string($ip) && $ip !== '' ? $ip : NULL;
        // Once TLS is negotiated the host has answered, whatever becomes
        // of the transfer: a failure after that is about this URL.
        $handshake = $stats->getHandlerStat('appconnect_time');
        $reachedHost = is_numeric($handshake) && $handshake > 0;
      },
      'on_headers' => function (ResponseInterface $response) use (&$headerFailure, $settings, $target): void {
        $headerFailure = $this->checkHeaders($response, $settings->maxBytes, $target);
        if ($headerFailure !== NULL) {
          // Throwing here aborts the transfer before any body is read.
          throw $headerFailure;
        }
      },
    ];
    // The size limit is the sink's: Guzzle 8 refuses CURLOPT_MAXFILESIZE,
    // and the sink also covers responses without a Content-Length.
    $options['curl'] = [];
    $proxied = $this->proxied();
    if (!$proxied) {
      // Connect to the checked address itself, whatever host the URL names:
      // an empty host and port in CONNECT_TO match every connection, and an
      // address needs no lookup, so cURL never resolves anything.
      $options['curl'][CURLOPT_CONNECT_TO] = ['::' . self::bracketed($address) . ':' . $this->port];
      if (defined('CURLOPT_PREREQFUNCTION')) {
        // PHP 8.4+: refuse to send the request over any other connection.
        // Constants by name, so the code still loads on PHP 8.3.
        $port = $this->port;
        $options['curl'][constant('CURLOPT_PREREQFUNCTION')] = static fn ($handle, string $primaryIp, string $localIp, int $primaryPort): int => self::sameAddress($primaryIp, $address) && $primaryPort === $port
          ? (int) constant('CURL_PREREQFUNC_OK')
          : (int) constant('CURL_PREREQFUNC_ABORT');
      }
    }

    try {
      $response = $this->httpClient->send($request, $options);
    }
    catch (GuzzleException $e) {
      if ($headerFailure instanceof DirectoryException) {
        throw $headerFailure;
      }
      if ($sink->overflowed()) {
        throw new DirectoryException(Reason::TooLarge, 'The directory exceeded the size limit.', NULL, $e);
      }
      throw new DirectoryException(Reason::ConnectionFailed, self::summarize($e->getMessage()), NULL, $e, $reachedHost);
    }

    if (!$proxied && $connectedTo !== NULL && !self::sameAddress($connectedTo, $address)) {
      throw new DirectoryException(Reason::BlockedAddress, 'The connection reached an address that was not checked.');
    }
    // Handlers that skip on_headers still get the same checks.
    $failure = $headerFailure ?? $this->checkHeaders($response, $settings->maxBytes, $target);
    if ($failure !== NULL) {
      throw $failure;
    }
    if ($sink->overflowed()) {
      throw new DirectoryException(Reason::TooLarge, 'The directory exceeded the size limit.');
    }
    $body = $sink->contents();

    $now = $this->time->getCurrentTime();
    [$keys, $notes] = $this->parseKeys($body, $settings->maxKeys, $target);
    $lifetime = CacheLifetime::fromResponse($response, $now, $settings->minTtl, $settings->defaultTtl, $settings->maxTtl);
    $proofs = $this->proofVerifier->verify($response, $request, $body, $keys, $now, $settings->clockSkew);

    return new KeyDirectory($target->identifier, $target->fetchUrl, $target->wellKnown, $now, $now + $lifetime, $keys, $proofs, $notes);
  }

  /**
   * Resolves the host, refuses blocked addresses, and picks one to use.
   *
   * @param string $host
   *   The canonical host.
   * @param float $timeout
   *   Seconds the lookup may take.
   *
   * @return string
   *   The address to connect to.
   */
  private function address(string $host, float $timeout): string {
    if (str_starts_with($host, '[')) {
      $addresses = [substr($host, 1, -1)];
    }
    elseif (filter_var($host, FILTER_VALIDATE_IP) !== FALSE) {
      $addresses = [$host];
    }
    else {
      $addresses = $this->resolver->resolve($host, $timeout);
    }
    if ($addresses === []) {
      throw new DirectoryException(Reason::DnsFailure, sprintf('The directory host did not resolve within %s seconds.', $timeout));
    }
    foreach ($addresses as $address) {
      // One private answer among public ones is a rebinding attempt, so any
      // blocked address fails the whole fetch.
      if (!$this->ipPolicy->isAllowed($address)) {
        throw new DirectoryException(Reason::BlockedAddress, 'The directory host resolves to a non-public address.');
      }
    }
    return $addresses[0];
  }

  /**
   * Whether outbound requests go through a proxy configured in settings.php.
   *
   * A proxy resolves and connects on its own, so the connection cannot be
   * tied to the checked address; the status report warns about this.
   */
  private function proxied(): bool {
    $config = $this->siteSettings->get('http_client_config', []);
    $proxy = is_array($config) ? ($config['proxy'] ?? NULL) : NULL;
    return (is_string($proxy) && $proxy !== '') || (is_array($proxy) && !empty($proxy['https']));
  }

  /**
   * Whether two spellings name the same IP address.
   */
  private static function sameAddress(string $a, string $b): bool {
    $packedA = @inet_pton(trim($a, '[]'));
    return $packedA !== FALSE && $packedA === @inet_pton(trim($b, '[]'));
  }

  /**
   * Brackets an IPv6 address for use in a host:port string.
   */
  private static function bracketed(string $address): string {
    return str_contains($address, ':') ? '[' . $address . ']' : $address;
  }

  /**
   * Checks status and headers before the body is read.
   */
  private function checkHeaders(ResponseInterface $response, int $maxBytes, DiscoveryTarget $target): ?DirectoryException {
    $status = $response->getStatusCode();
    if ($status !== 200) {
      // Section 5.5: anything but 200 is a discovery failure, and redirects
      // are never followed.
      $reason = $status >= 300 && $status < 400 ? Reason::Redirect : Reason::HttpStatus;
      return new DirectoryException($reason, sprintf('The directory returned HTTP %d.', $status), CacheLifetime::retryAfter($response, $this->time->getCurrentTime()));
    }
    $length = $response->getHeaderLine('Content-Length');
    if ($length !== '' && (preg_match('/^\d{1,12}$/', $length) !== 1 || (int) $length > $maxBytes)) {
      return new DirectoryException(Reason::TooLarge, 'The directory announced a size over the limit.');
    }
    $encoding = strtolower(trim($response->getHeaderLine('Content-Encoding')));
    if ($encoding !== '' && $encoding !== 'identity') {
      return new DirectoryException(Reason::BadContentEncoding, 'The directory used a content coding.');
    }
    $type = strtolower(trim(explode(';', $response->getHeaderLine('Content-Type'))[0]));
    $allowed = $target->wellKnown ? [DiscoveryTarget::MEDIA_TYPE] : self::JWKS_MEDIA_TYPES;
    if (!in_array($type, $allowed, TRUE)) {
      return new DirectoryException(Reason::BadContentType, sprintf('The directory was served as "%s".', self::summarize($type)));
    }
    return NULL;
  }

  /**
   * Parses and validates the JWK Set, skipping malformed entries.
   *
   * @return array{0: array<string, \Drupal\web_bot_auth\Crypto\Jwk>, 1: list<string>}
   *   Usable keys keyed by thumbprint, and notes on skipped entries.
   */
  private function parseKeys(string $body, int $maxKeys, DiscoveryTarget $target): array {
    try {
      $document = json_decode($body, TRUE, 16, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
    }
    catch (\JsonException) {
      throw new DirectoryException(Reason::MalformedDirectory, 'The directory is not valid JSON.');
    }
    if (!is_array($document) || array_is_list($document) || !isset($document['keys']) || !is_array($document['keys']) || !array_is_list($document['keys'])) {
      throw new DirectoryException(Reason::MalformedDirectory, 'The directory has no "keys" array.');
    }
    if (count($document['keys']) > $maxKeys) {
      throw new DirectoryException(Reason::TooManyKeys, sprintf('The directory has %d keys; at most %d are accepted.', count($document['keys']), $maxKeys));
    }
    $keys = [];
    $notes = [];
    foreach ($document['keys'] as $index => $entry) {
      if (!is_array($entry) || ($entry !== [] && array_is_list($entry))) {
        $notes[] = sprintf('Key %d is not a JSON object.', $index);
        continue;
      }
      try {
        $key = Jwk::fromArray($entry);
      }
      catch (JwkException $e) {
        $notes[] = sprintf('Key %d skipped: %s', $index, $e->getMessage());
        continue;
      }
      // Section 5.5: at the well-known URI a kid must be the thumbprint, so
      // a mismatch is a mislabelled key and is not trusted.
      if ($target->wellKnown && $key->kid !== NULL && $key->kid !== $key->thumbprint) {
        $notes[] = sprintf('Key %d skipped: its kid is not its JWK thumbprint.', $index);
        continue;
      }
      $keys[$key->thumbprint] ??= $key;
    }
    return [$keys, $notes];
  }

  /**
   * Shortens a message to a single bounded line.
   */
  private static function summarize(string $message): string {
    $message = (string) preg_replace('/\s+/', ' ', $message);
    return mb_strlen($message) > 200 ? mb_substr($message, 0, 200) . '…' : $message;
  }

}
