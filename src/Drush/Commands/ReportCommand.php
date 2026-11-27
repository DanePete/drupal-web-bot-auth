<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Drush\Commands;

use Consolidation\OutputFormatters\FormatterManager;
use Consolidation\OutputFormatters\StructuredData\RowsOfFields;
use Drupal\web_bot_auth\Traffic\TrafficReport;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Formatters\FormatterTrait;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Shows signed-agent traffic per agent.
 */
#[AsCommand(
  name: self::NAME,
  description: 'Shows signed-agent traffic per agent.',
  aliases: ['wba-report'],
)]
#[CLI\FieldLabels(labels: [
  'agent' => 'Agent',
  'verified' => 'Verified',
  'invalid' => 'Invalid',
  'unverified' => 'Unverified',
  'impostor' => 'Impostor',
  'total' => 'Total',
  'last_day' => 'Last day',
])]
#[CLI\Formatter(returnType: RowsOfFields::class, defaultFormatter: 'table')]
final class ReportCommand extends Command {

  use AutowireTrait;
  use FormatterTrait;

  public const NAME = 'web-bot-auth:report';

  public function __construct(
    private readonly TrafficReport $report,
    protected readonly FormatterManager $formatterManager,
  ) {
    parent::__construct();
  }

  /**
   * {@inheritdoc}
   */
  protected function configure(): void {
    $this
      ->addOption('days', NULL, InputOption::VALUE_REQUIRED, 'Number of days, ending today (UTC).', '7')
      ->addUsage('--days=30 --format=json');
  }

  /**
   * {@inheritdoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int {
    $rows = [];
    foreach ($this->report->byAgent(max(1, (int) $input->getOption('days'))) as $row) {
      $row['agent'] = match (TRUE) {
        $row['agent'] === '' => '(unattributed)',
        $row['claimed'] => 'claims ' . $row['agent'],
        default => $row['agent'],
      };
      unset($row['claimed']);
      $rows[] = $row;
    }
    $this->writeFormattedOutput($input, $output, new RowsOfFields($rows));
    return self::SUCCESS;
  }

}
