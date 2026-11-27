<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\web_bot_auth\Verification\Reason;

/**
 * Thrown when a key directory cannot be obtained.
 *
 * Carries a stable reason and, when the server sent one, how long to wait
 * before trying again.
 */
final class DirectoryException extends \RuntimeException {

  public function __construct(
    public readonly Reason $reason,
    string $message = '',
    public readonly ?int $retryAfter = NULL,
    ?\Throwable $previous = NULL,
  ) {
    parent::__construct($message !== '' ? $message : $reason->value, 0, $previous);
  }

}
