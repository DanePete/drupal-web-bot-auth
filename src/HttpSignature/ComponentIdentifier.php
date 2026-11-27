<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\Serializer;

/**
 * A covered component identifier: a component name plus its parameters.
 *
 * Parameter order is preserved for serialization (it is part of the signed
 * bytes) but ignored for equality, as RFC 9421 section 2 requires.
 */
final class ComponentIdentifier {

  /**
   * Constructs a component identifier.
   *
   * @param string $name
   *   The component name: a lowercased field name or a derived "@" name.
   * @param array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString> $parameters
   *   The component parameters, in order.
   */
  public function __construct(
    public readonly string $name,
    public readonly array $parameters = [],
  ) {}

  /**
   * Builds an identifier from one member of a covered components list.
   *
   * @throws \Drupal\web_bot_auth\HttpSignature\MalformedSignatureException
   */
  public static function fromItem(Item $item): self {
    if (!is_string($item->value)) {
      throw new MalformedSignatureException('Covered component identifiers must be strings.');
    }
    return new self($item->value, $item->parameters);
  }

  /**
   * Returns the identifier as a Structured Field item.
   */
  public function toItem(): Item {
    return new Item($this->name, $this->parameters);
  }

  /**
   * Serializes the identifier as it appears in the signature base.
   */
  public function serialize(): string {
    return Serializer::serializeItem($this->toItem());
  }

  /**
   * Whether this is a derived component ("@method", "@authority" and so on).
   */
  public function isDerived(): bool {
    return str_starts_with($this->name, '@');
  }

  /**
   * Whether a parameter is present.
   */
  public function hasParameter(string $name): bool {
    return array_key_exists($name, $this->parameters);
  }

  /**
   * Compares two identifiers, ignoring parameter order.
   */
  public function equals(self $other): bool {
    if ($this->name !== $other->name || count($this->parameters) !== count($other->parameters)) {
      return FALSE;
    }
    foreach ($this->parameters as $key => $value) {
      if (!array_key_exists($key, $other->parameters) || Serializer::serializeBareItem($value) !== Serializer::serializeBareItem($other->parameters[$key])) {
        return FALSE;
      }
    }
    return TRUE;
  }

}
