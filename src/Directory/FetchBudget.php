<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * What one request may spend on key directory fetches.
 *
 * A request can carry up to eight signatures, each naming a different
 * directory. Without a per-request budget that is eight fetches, each up to
 * the fetch timeout, on one PHP worker. One fetch per request bounds the
 * time verification adds to any request to the fetch timeout; signatures
 * that would need a second fetch come out unverified, never refused.
 */
final class FetchBudget {

  /**
   * Constructs a budget.
   *
   * @param string $client
   *   The client address, for the per-client fetch limit.
   * @param int $fetches
   *   How many directory fetches the request may start.
   */
  public function __construct(
    public readonly string $client,
    private int $fetches = 1,
  ) {}

  /**
   * Uses one fetch, returning FALSE when none is left.
   */
  public function take(): bool {
    if ($this->fetches < 1) {
      return FALSE;
    }
    $this->fetches--;
    return TRUE;
  }

  /**
   * Returns the fetches left.
   */
  public function remaining(): int {
    return $this->fetches;
  }

}
