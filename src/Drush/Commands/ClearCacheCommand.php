<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Drush\Commands;

use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drush\Commands\AutowireTrait;
use Drush\Style\DrushStyle;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Forgets every cached key directory.
 */
#[AsCommand(
  name: self::NAME,
  description: 'Forgets every cached key directory.',
  aliases: ['wba-cc'],
)]
final class ClearCacheCommand extends Command {

  use AutowireTrait;

  public const NAME = 'web-bot-auth:clear-cache';

  public function __construct(
    private readonly KeyDirectoryRepository $directories,
  ) {
    parent::__construct();
  }

  /**
   * {@inheritdoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int {
    $this->directories->clear();
    (new DrushStyle($input, $output))->success('Cached key directories cleared.');
    return self::SUCCESS;
  }

}
