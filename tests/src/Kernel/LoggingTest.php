<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

use Drupal\language\Entity\ConfigurableLanguage;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\EventSubscriber\TerminateSubscriber;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\SignatureResult;
use Drupal\web_bot_auth_test\FrozenTime;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Log\AbstractLogger;
use Symfony\Component\HttpFoundation\Request;

/**
 * Tests what the log entries hold, and that they get written.
 */
#[Group('web_bot_auth')]
#[CoversClass(TerminateSubscriber::class)]
#[RunTestsInSeparateProcesses]
final class LoggingTest extends WebBotAuthKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['dblog', 'language', 'locale'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installSchema('dblog', ['watchdog']);
    $this->configure(['logging' => 'all']);
  }

  /**
   * Returns a request carrying a failed verification.
   */
  private function failedRequest(): Request {
    $request = Request::create('https://example.test/some/path?token=made-up', 'GET', [], [], [], [
      'REMOTE_ADDR' => '198.51.100.77',
      'HTTP_REFERER' => 'https://referrer.example/page',
      'HTTP_USER_AGENT' => 'ExampleAgent/1.0',
    ]);
    $claimed = 'https://agent.example/.well-known/http-message-signatures-directory';
    $request->attributes->set(AgentContextInterface::ATTRIBUTE, new RequestVerification([new SignatureResult('sig1', Reason::BadSignature, NULL, $claimed)]));
    return $request;
  }

  /**
   * Log entries say which agent and why, and nothing about the client.
   *
   * Core's logger channel adds the client address, the URL and the referrer
   * of the current request to every entry; the database log stores them.
   */
  public function testEntriesHoldNothingAboutTheClient(): void {
    $request = $this->failedRequest();
    // As at kernel.terminate: the request is the current one.
    $stack = \Drupal::getContainer()->get('request_stack');
    $stack->push($request);
    \Drupal::getContainer()->get('web_bot_auth.terminate_subscriber')->recordRequest($request);
    $this->assertSame($request, $stack->pop());

    $this->assertSame(1, (int) \Drupal::database()->query('SELECT COUNT(*) FROM {watchdog}')?->fetchField());
    $row = \Drupal::database()->query('SELECT [type], [uid], [hostname], [location], [referer], [message], [variables] FROM {watchdog}')?->fetchAssoc();
    $this->assertIsArray($row);
    $this->assertSame('web_bot_auth', $row['type']);
    $this->assertStringContainsString('Invalid Web Bot Auth signature', $row['message']);
    $this->assertStringContainsString('https://agent.example/.well-known/http-message-signatures-directory', $row['variables']);
    $this->assertSame('', $row['hostname'], 'The client address is not stored.');
    $this->assertSame('', $row['location'], 'Nor the URL, which may carry tokens in its query.');
    $this->assertSame('', $row['referer']);
    foreach ($row as $column => $value) {
      $this->assertStringNotContainsString('198.51.100.77', (string) $value, $column);
      $this->assertStringNotContainsString('made-up', (string) $value, $column);
      $this->assertStringNotContainsString('ExampleAgent', (string) $value, $column);
    }
  }

  /**
   * Updating clears what earlier releases stored about clients.
   *
   * Release 1.0.0 left the address, URL and referrer on this module's
   * entries in the database log. Other modules' entries are not touched.
   */
  public function testUpdateClearsEarlierEntries(): void {
    $database = \Drupal::database();
    foreach (['web_bot_auth', 'php'] as $type) {
      $database->insert('watchdog')->fields([
        'uid' => 0,
        'type' => $type,
        'message' => 'An entry written by an earlier release.',
        'variables' => serialize([]),
        'severity' => 4,
        'link' => '',
        'location' => 'https://example.test/some/path?token=made-up',
        'referer' => 'https://referrer.example/page',
        'hostname' => '198.51.100.77',
        'timestamp' => FrozenTime::$now,
      ])->execute();
    }
    \Drupal::moduleHandler()->loadInclude('web_bot_auth', 'php', 'web_bot_auth.post_update');
    $this->assertTrue(function_exists('web_bot_auth_post_update_log_without_client_data'));
    web_bot_auth_post_update_log_without_client_data();

    $row = static fn (string $type): mixed => $database->query('SELECT [hostname], [location], [referer], [message] FROM {watchdog} WHERE [type] = :type', [':type' => $type])?->fetchAssoc();
    $this->assertSame([
      'hostname' => '',
      'location' => '',
      'referer' => '',
      'message' => 'An entry written by an earlier release.',
    ], $row('web_bot_auth'));
    $this->assertSame([
      'hostname' => '198.51.100.77',
      'location' => 'https://example.test/some/path?token=made-up',
      'referer' => 'https://referrer.example/page',
      'message' => 'An entry written by an earlier release.',
    ], $row('php'));
  }

  /**
   * Entries written after the response survive a translated site.
   *
   * Page cache hits and refusals are recorded from a shutdown function, with
   * no request on the stack. Interface Translation needs a current request
   * to note where it first met a string, and loggers such as syslog render
   * the reason's label as they log.
   */
  public function testLoggedAfterResponseOnTranslatedSite(): void {
    $this->installSchema('locale', ['locales_source', 'locales_target', 'locales_location']);
    $language = ConfigurableLanguage::createFromLangcode('de');
    $language->save();
    \Drupal::getContainer()->get('language.default')->set($language);
    \Drupal::getContainer()->get('string_translation')->setDefaultLangcode('de');

    $logger = new class() extends AbstractLogger {

      /**
       * Messages with their placeholders filled in, as syslog writes them.
       *
       * @var list<string>
       */
      public array $messages = [];

      /**
       * {@inheritdoc}
       *
       * @param mixed $level
       *   The level.
       * @param string|\Stringable $message
       *   The message.
       * @param array<mixed> $context
       *   The context.
       */
      public function log($level, string|\Stringable $message, array $context = []): void {
        $placeholders = [];
        foreach ($context as $key => $value) {
          if (is_string($key) && ($key[0] ?? '') !== '' && str_contains('%@', $key[0]) && (is_scalar($value) || $value instanceof \Stringable)) {
            $placeholders[$key] = (string) $value;
          }
        }
        $this->messages[] = strtr((string) $message, $placeholders);
      }

    };
    \Drupal::getContainer()->get('logger.factory')->addLogger($logger);

    $stack = \Drupal::getContainer()->get('request_stack');
    while ($stack->pop() !== NULL) {
      // Empty the stack, as it is once the response has been sent.
    }
    \Drupal::getContainer()->get('web_bot_auth.terminate_subscriber')->recordAfterResponse($this->failedRequest());

    $this->assertSame(['Invalid Web Bot Auth signature claiming https://agent.example/.well-known/http-message-signatures-directory: Signature does not verify (bad_signature). '], $logger->messages);
    $this->assertNull($stack->getCurrentRequest(), 'The stack is left as it was found.');
    $this->assertSame(1, (int) \Drupal::database()->query('SELECT SUM([requests]) FROM {web_bot_auth_traffic}')?->fetchField());
  }

}
