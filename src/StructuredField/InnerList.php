<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Inner List: ordered Items plus list parameters.
 */
final class InnerList {

  /**
   * Constructs an InnerList.
   *
   * @param list<\Drupal\web_bot_auth\StructuredField\Item> $items
   *   The member items, in order.
   * @param array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString> $parameters
   *   Ordered parameters, keyed by parameter name.
   */
  public function __construct(
    public readonly array $items,
    public readonly array $parameters = [],
  ) {}

  /**
   * Returns a parameter value, or NULL when absent.
   */
  public function parameter(string $name): int|float|string|bool|Token|ByteSequence|Date|DisplayString|null {
    return $this->parameters[$name] ?? NULL;
  }

}
