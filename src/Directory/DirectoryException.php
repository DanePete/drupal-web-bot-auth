<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\web_bot_auth\Verification\Reason;

/**
 * Thrown when a key directory cannot be obtained.
 *
 * Carries a stable reason, how long to wait before trying again when the
 * server said, and whether the host was reached before the fetch failed: a
 * failure after that is about the URL, not about everything on the host.
 */
final class DirectoryException extends \RuntimeException {

  public function __construct(
    public readonly Reason $reason,
    string $message = '',
    public readonly ?int $retryAfter = NULL,
    ?\Throwable $previous = NULL,
    public readonly bool $reachedHost = FALSE,
  ) {
    parent::__construct($message !== '' ? $message : $reason->value, 0, $previous);
  }

}
