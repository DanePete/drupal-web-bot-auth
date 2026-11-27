<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth_test;

use Drupal\Core\State\StateInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;

/**
 * Serves key directories from state instead of the network.
 *
 * Each response is played through Guzzle's MockHandler, so the fetcher's
 * "on_headers" and "sink" options behave as they would with cURL. Every
 * request is recorded with the options that matter for SSRF assertions.
 */
final class FakeDirectoryServer {

  /**
   * State key holding responses, keyed by URL.
   */
  public const RESPONSES = 'web_bot_auth_test.responses';

  /**
   * State key holding the recorded requests.
   */
  public const REQUESTS = 'web_bot_auth_test.requests';

  public function __construct(
    private readonly StateInterface $state,
  ) {}

  /**
   * Builds the HTTP client the module will use.
   */
  public static function client(StateInterface $state): Client {
    return new Client([
      'handler' => HandlerStack::create(new self($state)),
      'allow_redirects' => FALSE,
      'http_errors' => FALSE,
      'decode_content' => FALSE,
    ]);
  }

  /**
   * Handles one request.
   *
   * @param \Psr\Http\Message\RequestInterface $request
   *   The request.
   * @param array<string, mixed> $options
   *   The request options.
   */
  public function __invoke(RequestInterface $request, array $options): PromiseInterface {
    $url = (string) $request->getUri();
    $requests = $this->state->get(self::REQUESTS, []);
    $requests[] = [
      'url' => $url,
      'accept' => $request->getHeaderLine('Accept'),
      'connect_to' => $options['curl'][CURLOPT_CONNECT_TO] ?? NULL,
      'allow_redirects' => $options['allow_redirects'] ?? NULL,
      'protocols' => $options['protocols'] ?? NULL,
      'timeout' => $options['timeout'] ?? NULL,
    ];
    $this->state->set(self::REQUESTS, $requests);

    $entry = $this->state->get(self::RESPONSES, [])[$url] ?? ['status' => 404, 'headers' => [], 'body' => ''];
    if (($entry['error'] ?? NULL) === 'connect') {
      // A connection failure never reaches on_headers.
      return Create::rejectionFor(new ConnectException('Connection refused (fake)', $request));
    }
    $response = new Response($entry['status'] ?? 200, $entry['headers'] ?? [], $entry['body'] ?? '');
    return (new MockHandler([$response]))($request, $options);
  }

  /**
   * Sets the response for a URL.
   *
   * @param \Drupal\Core\State\StateInterface $state
   *   The state service.
   * @param string $url
   *   The URL.
   * @param int $status
   *   The status code.
   * @param array<string, string|list<string>> $headers
   *   The headers.
   * @param string $body
   *   The body.
   */
  public static function serve(StateInterface $state, string $url, int $status, array $headers, string $body): void {
    $responses = $state->get(self::RESPONSES, []);
    $responses[$url] = ['status' => $status, 'headers' => $headers, 'body' => $body];
    $state->set(self::RESPONSES, $responses);
  }

  /**
   * Returns the recorded requests.
   *
   * @phpstan-impure
   *
   * @return list<array<string, mixed>>
   *   The requests, oldest first.
   */
  public static function requests(StateInterface $state): array {
    return $state->get(self::REQUESTS, []);
  }

}
