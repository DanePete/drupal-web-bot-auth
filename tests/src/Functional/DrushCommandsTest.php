<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Functional;

use Drupal\web_bot_auth\Drush\Commands\ClearCacheCommand;
use Drupal\web_bot_auth\Drush\Commands\DirectoryCommand;
use Drupal\web_bot_auth\Drush\Commands\ReportCommand;
use Drupal\web_bot_auth\Drush\Commands\VerifyCommand;
use Drush\TestTraits\DrushTestTrait;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the Drush commands against the test site.
 */
#[Group('web_bot_auth')]
#[CoversClass(DirectoryCommand::class)]
#[CoversClass(VerifyCommand::class)]
#[CoversClass(ReportCommand::class)]
#[CoversClass(ClearCacheCommand::class)]
#[RunTestsInSeparateProcesses]
final class DrushCommandsTest extends WebBotAuthBrowserTestBase {

  use DrushTestTrait;

  /**
   * Directory, verify, report and cache commands.
   */
  public function testCommands(): void {
    $this->drush('web-bot-auth:directory', ['https://agent.example'], ['format' => 'json']);
    $keys = $this->getOutputFromJSON();
    $this->assertIsArray($keys);
    $this->assertSame($this->agentKey['thumbprint'], $keys[$this->agentKey['thumbprint']]['thumbprint']);
    $this->assertSame('usable', $keys[$this->agentKey['thumbprint']]['status']);
    $this->drush('web-bot-auth:directory', ['https://agent.example'], ['cached' => NULL, 'format' => 'json']);
    $this->assertArrayHasKey($this->agentKey['thumbprint'], $this->getOutputFromJSON());

    $this->drush('web-bot-auth:directory', ['https://missing.example'], [], NULL, NULL, 1);
    $this->assertStringContainsString('http_status', $this->getErrorOutput());
    $this->drush('web-bot-auth:directory', ['http://agent.example'], [], NULL, NULL, 1);
    $this->assertStringContainsString('must use https', $this->getErrorOutput());

    // A captured request, verified exactly as the site would.
    $file = $this->siteDirectory . '/captured-request.txt';
    $headers = $this->signedHeaders($this->agentKey, 'https://agent.example', [
      'authority' => 'example.test',
      'target' => '/feed',
    ]);
    $raw = "GET /feed HTTP/1.1\r\nHost: example.test\r\n";
    foreach ($headers as $name => $value) {
      $raw .= $name . ': ' . $value . "\r\n";
    }
    file_put_contents($file, $raw . "\r\n");
    $this->drush('web-bot-auth:verify', [$file], ['format' => 'json']);
    $results = $this->getOutputFromJSON();
    $this->assertSame('verified', $results[0]['outcome']);
    $this->assertSame('https://agent.example/.well-known/http-message-signatures-directory', $results[0]['agent']);

    file_put_contents($file, str_replace('Host: example.test', 'Host: other.example', $raw) . "\r\n");
    $this->drush('web-bot-auth:verify', [$file], ['format' => 'json']);
    $this->assertSame('bad_signature', $this->getOutputFromJSON()[0]['reason']);

    // The body after the empty line is checked against a covered
    // Content-Digest, as the site checks it.
    $body = "{\"order\":1}\r\n";
    $digest = 'sha-256=:' . base64_encode(hash('sha256', $body, TRUE)) . ':';
    $posted = $this->signedHeaders($this->agentKey, 'https://agent.example', [
      'authority' => 'example.test',
      'target' => '/feed',
      'method' => 'POST',
      'components' => ['"@authority"', '"content-digest"', '"signature-agent";key="sig1"'],
      'headers' => ['Content-Digest' => $digest],
    ]);
    $raw = "POST /feed HTTP/1.1\r\nHost: example.test\r\n";
    foreach ($posted as $name => $value) {
      $raw .= $name . ': ' . $value . "\r\n";
    }
    file_put_contents($file, $raw . "\r\n" . $body);
    $this->drush('web-bot-auth:verify', [$file], ['format' => 'json']);
    $this->assertSame('verified', $this->getOutputFromJSON()[0]['outcome']);
    file_put_contents($file, $raw . "\r\n" . '{"order":2}');
    $this->drush('web-bot-auth:verify', [$file], ['format' => 'json']);
    $this->assertSame('content_digest_mismatch', $this->getOutputFromJSON()[0]['reason']);

    $this->drush('web-bot-auth:report', [], ['format' => 'json']);
    $this->assertIsArray($this->getOutputFromJSON());

    $this->drush('web-bot-auth:verify', [$this->siteDirectory . '/missing.txt'], [], NULL, NULL, 1);
    $this->assertStringContainsString('could not be read', $this->getErrorOutput());
    file_put_contents($file, "not a request\r\n\r\n");
    $this->drush('web-bot-auth:verify', [$file], [], NULL, NULL, 1);
    $this->assertStringContainsString('not an HTTP/1.1 request line', $this->getErrorOutput());

    $this->drush('web-bot-auth:clear-cache');
    $this->assertStringContainsString('Cached key directories cleared.', $this->getErrorOutput());
    $this->drush('web-bot-auth:directory', ['https://agent.example'], ['cached' => NULL], NULL, NULL, 1);
    $this->assertStringContainsString('No cached copy', $this->getErrorOutput());
  }

}
