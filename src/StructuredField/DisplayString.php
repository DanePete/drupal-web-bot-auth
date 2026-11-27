<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Display String (RFC 9651 section 3.3.8), as UTF-8.
 */
final class DisplayString implements \Stringable {

  public function __construct(
    public readonly string $value,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function __toString(): string {
    return $this->value;
  }

}
