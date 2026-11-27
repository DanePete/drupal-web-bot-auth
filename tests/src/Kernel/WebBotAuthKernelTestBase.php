<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\web_bot_auth\Traits\SignsRequestsTrait;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\RequestVerifierInterface;
use Drupal\web_bot_auth_test\FakeDirectoryServer;
use Drupal\web_bot_auth_test\FakeHostResolver;
use Drupal\web_bot_auth_test\FrozenTime;
use Symfony\Component\HttpFoundation\Request;

/**
 * Base for kernel tests: fake directory servers, fake DNS, a frozen clock.
 */
abstract class WebBotAuthKernelTestBase extends KernelTestBase {

  use SignsRequestsTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'web_bot_auth', 'web_bot_auth_test'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    FrozenTime::$now = 1735689660;
    $this->installSchema('web_bot_auth', ['web_bot_auth_traffic', 'web_bot_auth_nonce']);
    $this->installConfig(['web_bot_auth']);
    // The fake resolver answers with TEST-NET-1, which tests allow.
    $this->setSetting('web_bot_auth_allowed_ip_ranges', ['192.0.2.0/24']);
  }

  /**
   * {@inheritdoc}
   */
  public function register(ContainerBuilder $container): void {
    parent::register($container);
    $container->register('datetime.time', FrozenTime::class);
  }

  /**
   * {@inheritdoc}
   */
  protected function signingTime(): int {
    return FrozenTime::$now;
  }

  /**
   * Updates web_bot_auth.settings.
   *
   * @param array<string, mixed> $values
   *   Values keyed by configuration key.
   */
  protected function configure(array $values): void {
    $config = $this->config('web_bot_auth.settings');
    foreach ($values as $key => $value) {
      $config->set($key, $value);
    }
    $config->save();
  }

  /**
   * Serves a key directory.
   *
   * @param string $url
   *   The URL.
   * @param string $body
   *   The body.
   * @param array<string, string> $headers
   *   Headers, added to the well-known media type.
   * @param int $status
   *   The status code.
   */
  protected function serve(string $url, string $body, array $headers = [], int $status = 200): void {
    FakeDirectoryServer::serve(\Drupal::getContainer()->get('state'), $url, $status, $headers + ['Content-Type' => 'application/http-message-signatures-directory+json'], $body);
  }

  /**
   * Sets what a host name resolves to.
   *
   * @param string $host
   *   The host.
   * @param list<string> $addresses
   *   The addresses.
   */
  protected function resolveTo(string $host, array $addresses): void {
    $hosts = \Drupal::getContainer()->get('state')->get(FakeHostResolver::HOSTS, []);
    $hosts[$host] = $addresses;
    \Drupal::getContainer()->get('state')->set(FakeHostResolver::HOSTS, $hosts);
  }

  /**
   * Returns the directory requests made so far.
   *
   * @phpstan-impure
   *
   * @return list<array<string, mixed>>
   *   The requests.
   */
  protected function fetches(): array {
    return FakeDirectoryServer::requests(\Drupal::getContainer()->get('state'));
  }

  /**
   * Builds a request with headers.
   *
   * @param array<string, string|list<string>> $headers
   *   The headers.
   * @param string $url
   *   The URL.
   * @param string $method
   *   The method.
   */
  protected function request(array $headers, string $url = 'https://example.test/', string $method = 'GET'): Request {
    $request = Request::create($url, $method);
    foreach ($headers as $name => $value) {
      $request->headers->set($name, $value);
    }
    return $request;
  }

  /**
   * Verifies a request.
   *
   * @param array<string, string|list<string>> $headers
   *   The headers.
   * @param string $url
   *   The URL.
   */
  protected function verify(array $headers, string $url = 'https://example.test/'): RequestVerification {
    \Drupal::getContainer()->get('web_bot_auth.agent_registry')->reset();
    return \Drupal::getContainer()->get(RequestVerifierInterface::class)->verify($this->request($headers, $url));
  }

}
