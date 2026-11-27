<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Date (RFC 9651 section 3.3.7): seconds since the epoch.
 */
final class Date {

  public function __construct(
    public readonly int $timestamp,
  ) {}

}
