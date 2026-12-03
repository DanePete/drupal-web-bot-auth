<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Traffic;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Cache\CacheBackendInterface;
use Drupal\Core\Database\Connection;
use Drupal\web_bot_auth\Verification\AgentRegistry;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;

/**
 * Aggregate counts of signed-agent traffic, per day, with no addresses.
 *
 * Rows carry a day, an agent identifier, an outcome, a reason and a request
 * count; nothing about the client. Identifiers are attacker-influenced, so
 * only verified identifiers and known agents get their own rows, and at most
 * MAX_AGENTS_PER_DAY distinct unknown identifiers are kept per day; the rest
 * are counted together without an identifier.
 */
class TrafficRecorder {

  /**
   * The table.
   */
  public const TABLE = 'web_bot_auth_traffic';

  /**
   * Distinct unknown verified identifiers recorded per day.
   */
  public const MAX_AGENTS_PER_DAY = 500;

  /**
   * Outcome stored for requests impersonating a known agent.
   */
  public const IMPOSTOR = 'impostor';

  public function __construct(
    protected readonly Connection $database,
    protected readonly CacheBackendInterface $cache,
    protected readonly AgentRegistry $agentRegistry,
    protected readonly TimeInterface $time,
  ) {}

  /**
   * Counts one request.
   */
  public function record(RequestVerification $verification): void {
    $day = (int) gmdate('Ymd', $this->time->getRequestTime());
    // One row per request, so totals count requests. A failed signature is
    // the stronger evidence, so it wins over a borrowed User-Agent; any other
    // impostor, signed or not, is counted as the impostor it is.
    if ($verification->impostorOf !== NULL && $verification->outcome() !== Outcome::Invalid) {
      $agent = $this->agentRegistry->load($verification->impostorOf)?->getIdentifier() ?? '';
      $this->increment($day, $agent, $agent !== '', self::IMPOSTOR, Reason::Impostor->value);
      return;
    }
    if (!$verification->isSigned()) {
      return;
    }
    $primary = $verification->primary();
    $outcome = $verification->outcome();
    $reason = $verification->reason();
    $agent = '';
    $claimed = FALSE;
    if ($primary !== NULL && $outcome === Outcome::Verified) {
      $agent = (string) $primary->agent;
      if ($primary->knownAgentId === NULL && !$this->admitAgent($day, $agent)) {
        $agent = '';
      }
    }
    elseif ($primary?->claimedAgent !== NULL && $this->agentRegistry->findByIdentifier($primary->claimedAgent) !== NULL) {
      // A failed claim is only attributed when it names a known agent, which
      // keeps the number of rows bounded, and is kept apart from what that
      // agent verifiably sent: anyone can claim to be anyone.
      $agent = $primary->claimedAgent;
      $claimed = TRUE;
    }
    $this->increment($day, $agent, $claimed, $outcome->value, $reason->value);
  }

  /**
   * Deletes counts older than the retention period.
   */
  public function purge(int $days): int {
    $oldest = (int) gmdate('Ymd', $this->time->getRequestTime() - $days * 86400);
    return (int) $this->database->delete(self::TABLE)
      ->condition('day', $oldest, '<')
      ->execute();
  }

  /**
   * Adds one to a counter row, creating it when needed.
   */
  protected function increment(int $day, string $agent, bool $claimed, string $outcome, string $reason): void {
    // The hash is the key rather than the identifier itself: MySQL and SQLite
    // compare text case-insensitively by default and PostgreSQL does not, and
    // identifiers can be longer than an index allows.
    $keys = [
      'day' => $day,
      'agent_hash' => hash('sha256', $agent),
      'claimed' => (int) $claimed,
      'outcome' => $outcome,
      'reason' => $reason,
    ];
    // insertFields() replaces the insert values, so it carries the keys too.
    $this->database->merge(self::TABLE)
      ->insertFields($keys + ['agent' => $agent, 'requests' => 1])
      ->keys($keys)
      ->expression('requests', '[requests] + 1')
      ->execute();
  }

  /**
   * Whether a new unknown identifier may have its own row today.
   */
  protected function admitAgent(int $day, string $agent): bool {
    $cid = 'traffic_agents:' . $day;
    $item = $this->cache->get($cid);
    $seen = $item !== FALSE && is_array($item->data) ? $item->data : [];
    $hash = hash('sha256', $agent);
    if (isset($seen[$hash])) {
      return TRUE;
    }
    if (count($seen) >= self::MAX_AGENTS_PER_DAY) {
      return FALSE;
    }
    $seen[$hash] = TRUE;
    $this->cache->set($cid, $seen, $this->time->getRequestTime() + 2 * 86400);
    return TRUE;
  }

}
