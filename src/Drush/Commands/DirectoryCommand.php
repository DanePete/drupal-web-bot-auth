<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Drush\Commands;

use Consolidation\OutputFormatters\FormatterManager;
use Consolidation\OutputFormatters\StructuredData\RowsOfFields;
use Drupal\web_bot_auth\Crypto\TestKeys;
use Drupal\web_bot_auth\Directory\DirectoryException;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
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

/**
 * Fetches an agent's key directory and lists its keys.
 */
#[AsCommand(
  name: self::NAME,
  description: "Fetches an agent's key directory and lists its keys.",
  aliases: ['wba-directory'],
)]
#[CLI\FieldLabels(labels: [
  'thumbprint' => 'Thumbprint (keyid)',
  'type' => 'Type',
  'algorithms' => 'Algorithms',
  'proof' => 'Directory proof',
  'status' => 'Status',
])]
#[CLI\Formatter(returnType: RowsOfFields::class, defaultFormatter: 'table')]
final class DirectoryCommand extends Command {

  use AutowireTrait;
  use FormatterTrait;

  public const NAME = 'web-bot-auth:directory';

  public function __construct(
    private readonly KeyDirectoryRepository $directories,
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
      ->addArgument('url', InputArgument::REQUIRED, 'The Signature-Agent URL, for example https://agent.example.')
      ->addOption('cached', NULL, InputOption::VALUE_NONE, 'Show the cached copy instead of fetching.')
      ->addUsage('https://agent.example');
  }

  /**
   * {@inheritdoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int {
    $url = (string) $input->getArgument('url');
    try {
      $target = DiscoveryTarget::fromMemberValue($url);
    }
    catch (InvalidAgentUrlException $e) {
      $this->logger->error('Not a usable key directory URL: {message}', ['message' => $e->getMessage()]);
      return self::FAILURE;
    }
    try {
      $directory = $input->getOption('cached') ? $this->directories->cached($target) : $this->directories->refresh($target);
    }
    catch (DirectoryException $e) {
      $this->logger->error('{url} could not be used: {label} ({reason}). {message}', [
        'url' => $target->fetchUrl,
        'label' => $e->reason->label(),
        'reason' => $e->reason->value,
        'message' => $e->getMessage(),
      ]);
      return self::FAILURE;
    }
    if ($directory === NULL) {
      $this->logger->error('No cached copy of {url}.', ['url' => $target->fetchUrl]);
      return self::FAILURE;
    }
    $this->logger->notice('Identifier: {identifier}; well-known: {well_known}; fresh until {fresh}.', [
      'identifier' => $directory->identifier,
      'well_known' => $directory->wellKnown ? 'yes' : 'no',
      'fresh' => gmdate('c', $directory->freshUntil),
    ]);
    foreach ($directory->notes as $note) {
      $this->logger->warning($note);
    }
    $now = time();
    $rows = [];
    foreach ($directory->keys as $thumbprint => $key) {
      $rows[$thumbprint] = [
        'thumbprint' => $thumbprint,
        'type' => $key->kty . (isset($key->material['crv']) ? ' ' . $key->material['crv'] : ''),
        'algorithms' => implode(', ', array_map(static fn ($algorithm): string => $algorithm->value, $key->algorithms())),
        'proof' => $directory->hasValidProof($thumbprint, $now) ? 'valid until ' . gmdate('c', $directory->proofs[$thumbprint]) : 'none',
        'status' => TestKeys::isTestKey($thumbprint) ? 'published test key' : ($key->isActiveAt($now) ? 'usable' : 'outside validity period'),
      ];
    }
    $this->writeFormattedOutput($input, $output, new RowsOfFields($rows));
    return self::SUCCESS;
  }

}
