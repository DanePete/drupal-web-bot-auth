<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

/**
 * Raised inside the verifier to stop checking one signature.
 *
 * Internal control flow only; callers receive a SignatureResult instead.
 */
final class VerificationFailure extends \RuntimeException {

  public function __construct(
    public readonly Reason $reason,
    string $detail = '',
    ?\Throwable $previous = NULL,
  ) {
    parent::__construct($detail !== '' ? $detail : $reason->value, 0, $previous);
  }

}
