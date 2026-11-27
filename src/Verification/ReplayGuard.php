<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Database\IntegrityConstraintViolationException;

/**
 * Rejects a nonce seen before (RFC 9421 section 7.2.2).
 *
 * Draft appendix C.6 requires an atomic check-and-record: this inserts into
 * a table whose primary key is the nonce, so two concurrent requests with
 * the same nonce cannot both succeed. Entries live until the signature
 * expires, then cron removes them.
 */
class ReplayGuard {

  /**
   * The table nonces are recorded in.
   */
  public const TABLE = 'web_bot_auth_nonce';

  public function __construct(
    protected readonly Connection $database,
    protected readonly TimeInterface $time,
  ) {}

  /**
   * Records a nonce, returning FALSE when it was already recorded.
   *
   * @param string $agent
   *   The agent identifier.
   * @param string $keyId
   *   The key thumbprint; nonces are unique per key.
   * @param string $nonce
   *   The nonce.
   * @param int $expires
   *   When the signature expires; the record is kept until then.
   */
  public function record(string $agent, string $keyId, string $nonce, int $expires): bool {
    try {
      $this->database->insert(self::TABLE)
        ->fields([
          'hash' => hash('sha256', $agent . "\n" . $keyId . "\n" . $nonce),
          'expires' => $expires,
        ])
        ->execute();
      return TRUE;
    }
    catch (IntegrityConstraintViolationException) {
      return FALSE;
    }
  }

  /**
   * Deletes nonces whose signatures have expired.
   */
  public function garbageCollect(int $skew): void {
    $this->database->delete(self::TABLE)
      ->condition('expires', $this->time->getCurrentTime() - $skew, '<')
      ->execute();
  }

}
