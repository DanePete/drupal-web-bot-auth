<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Item: a bare value plus its parameters.
 *
 * Bare values map to PHP as follows: Integer to int, Decimal to float, String
 * to string, Boolean to bool, and Token, Byte Sequence, Date and Display
 * String to their wrapper classes.
 */
final class Item {

  /**
   * Constructs an Item.
   *
   * @param int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString $value
   *   The bare item value.
   * @param array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString> $parameters
   *   Ordered parameters, keyed by parameter name.
   */
  public function __construct(
    public readonly int|float|string|bool|Token|ByteSequence|Date|DisplayString $value,
    public readonly array $parameters = [],
  ) {}

  /**
   * Returns a parameter value, or NULL when absent.
   */
  public function parameter(string $name): int|float|string|bool|Token|ByteSequence|Date|DisplayString|null {
    return $this->parameters[$name] ?? NULL;
  }

}
