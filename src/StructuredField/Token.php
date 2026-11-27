<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Token (RFC 9651 section 3.3.4).
 *
 * Tokens and Strings are both PHP strings once parsed, so Tokens are wrapped
 * to keep the two apart when re-serializing.
 */
final class Token implements \Stringable {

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
