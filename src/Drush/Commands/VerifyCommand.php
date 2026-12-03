<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Drush\Commands;

use Consolidation\OutputFormatters\FormatterManager;
use Consolidation\OutputFormatters\StructuredData\RowsOfFields;
use Drupal\web_bot_auth\Verification\RequestVerifierInterface;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Formatters\FormatterTrait;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Verifies a captured HTTP request, as the site would.
 */
#[AsCommand(
  name: self::NAME,
  description: 'Verifies a captured HTTP request, as the site would.',
  aliases: ['wba-verify'],
)]
#[CLI\FieldLabels(labels: [
  'label' => 'Label',
  'outcome' => 'Outcome',
  'reason' => 'Reason',
  'agent' => 'Agent',
  'keyid' => 'Key ID',
  'detail' => 'Detail',
])]
#[CLI\Formatter(returnType: RowsOfFields::class, defaultFormatter: 'table')]
final class VerifyCommand extends Command {

  use AutowireTrait;
  use FormatterTrait;

  public const NAME = 'web-bot-auth:verify';

  /**
   * The most bytes read from the captured request.
   */
  private const MAX_BYTES = 65536;

  public function __construct(
    private readonly RequestVerifierInterface $verifier,
    private readonly LoggerInterface $logger,
    protected readonly FormatterManager $formatterManager,
  ) {
    parent::__construct();
  }

  /**
   * {@inheritdoc}
   */
  protected function configure(): void {
    $this
      ->addArgument('file', InputArgument::REQUIRED, 'A raw HTTP/1.1 request (request line, headers and any body), or - for standard input.')
      ->addOption('scheme', NULL, InputOption::VALUE_REQUIRED, 'The scheme the request arrived over.', 'https')
      ->addUsage('request.txt');
  }

  /**
   * {@inheritdoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int {
    $file = (string) $input->getArgument('file');
    $raw = $file === '-' ? stream_get_contents(STDIN, self::MAX_BYTES) : @file_get_contents($file, FALSE, NULL, 0, self::MAX_BYTES);
    if (!is_string($raw) || $raw === '') {
      $this->logger->error('The request could not be read.');
      return self::FAILURE;
    }
    try {
      $request = self::parseRequest($raw, (string) $input->getOption('scheme'));
    }
    catch (\InvalidArgumentException $e) {
      $this->logger->error($e->getMessage());
      return self::FAILURE;
    }
    $verification = $this->verifier->verify($request);
    if ($verification->failure !== NULL) {
      $this->logger->error('{label} ({reason})', [
        'label' => $verification->failure->label(),
        'reason' => $verification->failure->value,
      ]);
      return self::FAILURE;
    }
    $rows = [];
    foreach ($verification->signatures as $result) {
      $rows[] = [
        'label' => $result->label,
        'outcome' => $result->outcome()->value,
        'reason' => $result->reason->value,
        'agent' => $result->agent ?? ($result->claimedAgent === NULL ? '' : 'claims ' . $result->claimedAgent),
        'keyid' => $result->keyId ?? '',
        'detail' => $result->detail,
      ];
    }
    if ($rows === []) {
      $this->logger->warning('The request carries no Web Bot Auth signature.');
    }
    $this->writeFormattedOutput($input, $output, new RowsOfFields($rows));
    return self::SUCCESS;
  }

  /**
   * Builds a request from a raw HTTP/1.1 message.
   *
   * @throws \InvalidArgumentException
   *   When the first line is not a request line, or the scheme is unknown.
   */
  private static function parseRequest(string $raw, string $scheme): Request {
    if ($scheme !== 'https' && $scheme !== 'http') {
      throw new \InvalidArgumentException('The scheme must be https or http.');
    }
    // The body, if any, follows the first empty line byte for byte: a
    // signature covering Content-Digest is checked against it.
    [$head, $body] = array_pad(preg_split('/\r?\n\r?\n/', $raw, 2) ?: [], 2, '');
    $lines = preg_split('/\r?\n/', (string) $head) ?: [];
    if (preg_match('/^([!#$%&\'*+\-.^_`|~0-9A-Za-z]+) (\S+) HTTP\/1\.[01]$/', trim((string) array_shift($lines)), $matches) !== 1) {
      throw new \InvalidArgumentException('The first line is not an HTTP/1.1 request line.');
    }
    $headers = [];
    $previous = NULL;
    foreach ($lines as $line) {
      if ($line === '') {
        break;
      }
      if ($previous !== NULL && ($line[0] === ' ' || $line[0] === "\t")) {
        // Obsolete line folding continues the previous field line.
        $last = array_key_last($headers[$previous]);
        $headers[$previous][$last] .= ' ' . trim($line);
        continue;
      }
      [$name, $value] = array_pad(explode(':', $line, 2), 2, '');
      $previous = strtolower(trim($name));
      $headers[$previous][] = trim($value);
    }
    $host = $headers['host'][0] ?? 'localhost';
    $request = Request::create($scheme . '://' . $host . $matches[2], $matches[1], [], [], [], ['REQUEST_URI' => $matches[2]], (string) $body);
    foreach ($headers as $name => $values) {
      $request->headers->set($name, $values);
    }
    return $request;
  }

}
