<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Traffic;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Database\Connection;

/**
 * Reads the aggregate traffic counts.
 */
class TrafficReport {

  /**
   * Most agent rows returned; the table is bounded per day anyway.
   */
  public const MAX_ROWS = 200;

  public function __construct(
    protected readonly Connection $database,
    protected readonly TimeInterface $time,
  ) {}

  /**
   * Returns per-agent totals for the last N days, busiest first.
   *
   * @return list<array{agent: string, claimed: bool, verified: int, invalid: int, unverified: int, impostor: int, total: int, last_day: int}>
   *   One row per agent identifier ('' for unattributed traffic), with
   *   requests that only claimed the agent in a row of their own.
   */
  public function byAgent(int $days): array {
    $query = $this->database->select(TrafficRecorder::TABLE, 't');
    // Grouping on the short hash rather than the identifier itself; every
    // row of a group holds the same identifier, so MAX() just picks it.
    $query->addExpression('MAX([t].[agent])', 'agent');
    $query->addField('t', 'claimed');
    $query->addField('t', 'outcome');
    $query->addExpression('SUM([t].[requests])', 'requests');
    $query->addExpression('MAX([t].[day])', 'last_day');
    $query->condition('t.day', $this->firstDay($days), '>=');
    $query->groupBy('t.agent_hash');
    $query->groupBy('t.claimed');
    $query->groupBy('t.outcome');
    $rows = [];
    foreach ($query->execute() ?? [] as $record) {
      $agent = (string) $record->agent;
      $claimed = (bool) $record->claimed;
      $key = ($claimed ? 'claimed:' : 'verified:') . $agent;
      $rows[$key] ??= [
        'agent' => $agent,
        'claimed' => $claimed,
        'verified' => 0,
        'invalid' => 0,
        'unverified' => 0,
        'impostor' => 0,
        'total' => 0,
        'last_day' => 0,
      ];
      $outcome = (string) $record->outcome;
      if (in_array($outcome, ['verified', 'invalid', 'unverified', 'impostor'], TRUE)) {
        $rows[$key][$outcome] += (int) $record->requests;
      }
      $rows[$key]['total'] += (int) $record->requests;
      $rows[$key]['last_day'] = max($rows[$key]['last_day'], (int) $record->last_day);
    }
    usort($rows, static fn (array $a, array $b): int => [$b['total'], $a['agent']] <=> [$a['total'], $b['agent']]);
    return array_slice($rows, 0, self::MAX_ROWS);
  }

  /**
   * Returns totals per outcome and reason for the last N days.
   *
   * @return list<array{outcome: string, reason: string, requests: int}>
   *   Rows, most frequent first.
   */
  public function byReason(int $days): array {
    $query = $this->database->select(TrafficRecorder::TABLE, 't');
    $query->addField('t', 'outcome');
    $query->addField('t', 'reason');
    $query->addExpression('SUM([t].[requests])', 'requests');
    $query->condition('t.day', $this->firstDay($days), '>=');
    $query->groupBy('t.outcome');
    $query->groupBy('t.reason');
    $query->orderBy('requests', 'DESC');
    // Ties are broken the same way on every database engine.
    $query->orderBy('t.outcome');
    $query->orderBy('t.reason');
    $query->range(0, self::MAX_ROWS);
    $rows = [];
    foreach ($query->execute() ?? [] as $record) {
      $rows[] = [
        'outcome' => (string) $record->outcome,
        'reason' => (string) $record->reason,
        'requests' => (int) $record->requests,
      ];
    }
    return $rows;
  }

  /**
   * Returns the requests counted for one outcome and reason in N days.
   */
  public function count(int $days, string $outcome, ?string $reason = NULL): int {
    $query = $this->database->select(TrafficRecorder::TABLE, 't');
    $query->addExpression('SUM([t].[requests])', 'requests');
    $query->condition('t.day', $this->firstDay($days), '>=');
    $query->condition('t.outcome', $outcome);
    if ($reason !== NULL) {
      $query->condition('t.reason', $reason);
    }
    return (int) $query->execute()?->fetchField();
  }

  /**
   * Returns the first day (YYYYMMDD, UTC) of an N-day window ending today.
   */
  protected function firstDay(int $days): int {
    return (int) gmdate('Ymd', $this->time->getRequestTime() - (max(1, $days) - 1) * 86400);
  }

}
