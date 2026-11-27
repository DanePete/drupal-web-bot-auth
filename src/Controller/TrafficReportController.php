<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Url;
use Drupal\web_bot_auth\Traffic\TrafficReport;
use Drupal\web_bot_auth\Verification\AgentRegistry;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\VerifierSettings;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * The Web Bot Auth traffic report.
 */
final class TrafficReportController extends ControllerBase {

  /**
   * Report periods offered, in days.
   */
  private const PERIODS = [1, 7, 30, 90];

  public function __construct(
    protected TrafficReport $report,
    protected AgentRegistry $agentRegistry,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    return new static(
      $container->get(TrafficReport::class),
      $container->get(AgentRegistry::class),
    );
  }

  /**
   * Renders the report.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function report(Request $request): array {
    $days = (int) $request->query->get('days', '7');
    if (!in_array($days, self::PERIODS, TRUE)) {
      $days = 7;
    }
    $settings = VerifierSettings::fromConfig($this->config('web_bot_auth.settings'));

    $build = [
      '#cache' => [
        // Counts change with every signed request.
        'max-age' => 0,
        'contexts' => ['url.query_args:days'],
      ],
    ];
    if (!$settings->trafficReport) {
      $build['disabled'] = [
        '#theme' => 'status_messages',
        '#message_list' => ['warning' => [$this->t('Traffic counting is off, so nothing new is being recorded. Turn it on in the <a href=":settings">settings</a>.', [':settings' => Url::fromRoute('web_bot_auth.settings')->toString()])]],
        '#status_headings' => ['warning' => $this->t('Warning message')],
      ];
    }

    // The current period is plain bold text rather than a link, so it
    // stands out without relying on color, and is announced as current.
    $links = [];
    foreach (self::PERIODS as $period) {
      $title = $period === 1 ? $this->t('Today') : $this->t('@count days', ['@count' => $period]);
      $links['days_' . $period] = $period === $days
        ? ['title' => $title, 'attributes' => ['aria-current' => 'page']]
        : ['title' => $title, 'url' => Url::fromRoute('web_bot_auth.report', [], ['query' => ['days' => $period]])];
    }
    $build['period'] = [
      '#theme' => 'links',
      '#links' => $links,
      '#heading' => ['text' => $this->t('Period'), 'level' => 'h2'],
      '#attributes' => ['class' => ['inline', 'web-bot-auth-period']],
    ];

    $rows = [];
    foreach ($this->report->byAgent($days) as $row) {
      $known = $row['agent'] === '' ? NULL : $this->agentRegistry->findByIdentifier($row['agent']);
      if ($row['agent'] === '') {
        $agent = ['data' => ['#markup' => $this->t('Unattributed')]];
      }
      else {
        $agent = ['data' => ['identifier' => self::code($row['agent'])]];
        if ($row['claimed']) {
          $agent['data'] = ['claim' => ['#markup' => $this->t('Claimed, not verified:') . ' ']] + $agent['data'];
        }
        if ($known !== NULL) {
          $agent['data']['label'] = [
            '#prefix' => ' (',
            '#plain_text' => (string) $known->label(),
            '#suffix' => ')',
          ];
        }
      }
      $rows[] = [
        $agent,
        $row['verified'],
        $row['invalid'],
        $row['unverified'],
        $row['impostor'],
        $row['total'],
        $this->formatDay($row['last_day']),
      ];
    }
    $build['agents'] = self::scrollable($this->t('Requests per agent'), [
      '#type' => 'table',
      '#caption' => $this->t('Requests per agent'),
      '#header' => [
        $this->t('Agent'),
        $this->t('Verified'),
        $this->t('Invalid'),
        $this->t('Unverified'),
        $this->t('Impostor'),
        $this->t('Total'),
        $this->t('Last seen (UTC)'),
      ],
      '#rows' => $rows,
      '#empty' => $this->t('No signed agent requests in this period.'),
    ]);
    $build['agents_note'] = [
      '#type' => 'html_tag',
      '#tag' => 'p',
      '#value' => $this->t('Requests that only claim a known agent (failed signatures, and User-Agents without the signature) have rows of their own, marked "Claimed, not verified": anyone can make a claim. "Unattributed" collects everything else.'),
      '#attributes' => ['class' => ['description']],
    ];

    $reasonRows = [];
    foreach ($this->report->byReason($days) as $row) {
      $reason = Reason::tryFrom($row['reason']);
      $reasonRows[] = [
        $this->outcomeLabel($row['outcome']),
        $reason?->label() ?? $row['reason'],
        ['data' => self::code($row['reason'])],
        $row['requests'],
      ];
    }
    $build['reasons'] = self::scrollable($this->t('Requests by outcome and reason'), [
      '#type' => 'table',
      '#caption' => $this->t('Requests by outcome and reason'),
      '#header' => [
        $this->t('Outcome'),
        $this->t('Reason'),
        $this->t('Code'),
        $this->t('Requests'),
      ],
      '#rows' => $reasonRows,
      '#empty' => $this->t('No signed agent requests in this period.'),
    ]);
    $build['#attached']['library'][] = 'web_bot_auth/admin';
    return $build;
  }

  /**
   * Wraps a table in a region that scrolls sideways on narrow screens.
   *
   * The region is focusable so keyboard users can scroll it (WCAG 2.1.1).
   *
   * @param \Stringable $label
   *   The accessible name of the region.
   * @param array<string, mixed> $table
   *   The table.
   *
   * @return array<string, mixed>
   *   The wrapped table.
   */
  public static function scrollable(\Stringable $label, array $table): array {
    return [
      '#type' => 'container',
      '#attributes' => [
        'class' => ['web-bot-auth-scroll'],
        'role' => 'region',
        'tabindex' => '0',
        'aria-label' => (string) $label,
      ],
      'table' => $table,
    ];
  }

  /**
   * Renders text as escaped inline code, left to right in any page direction.
   *
   * @return array<string, string>
   *   A render array.
   */
  private static function code(string $text): array {
    return ['#prefix' => '<code dir="ltr">', '#plain_text' => $text, '#suffix' => '</code>'];
  }

  /**
   * Formats a YYYYMMDD day.
   */
  private function formatDay(int $day): string {
    $date = \DateTimeImmutable::createFromFormat('!Ymd', (string) $day, new \DateTimeZone('UTC'));
    return $date === FALSE ? '' : $date->format('Y-m-d');
  }

  /**
   * Returns a translated outcome label.
   */
  private function outcomeLabel(string $outcome): string {
    return (string) match ($outcome) {
      'verified' => $this->t('Verified'),
      'invalid' => $this->t('Invalid'),
      'unverified' => $this->t('Unverified'),
      'impostor' => $this->t('Impostor'),
      default => $outcome,
    };
  }

}
