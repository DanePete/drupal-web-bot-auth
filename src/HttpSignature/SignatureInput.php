<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Drupal\web_bot_auth\StructuredField\InnerList;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\Serializer;

/**
 * One labeled member of a Signature-Input field (RFC 9421 section 4.1).
 */
final class SignatureInput {

  /**
   * Constructs a signature input.
   *
   * @param string $label
   *   The signature label (the dictionary key).
   * @param list<\Drupal\web_bot_auth\HttpSignature\ComponentIdentifier> $components
   *   The covered components, in signed order.
   * @param \Drupal\web_bot_auth\StructuredField\InnerList $innerList
   *   The parsed member value, kept so "@signature-params" is rebuilt from
   *   exactly what the signer sent.
   */
  public function __construct(
    public readonly string $label,
    public readonly array $components,
    public readonly InnerList $innerList,
  ) {}

  /**
   * Builds a signature input from a parsed dictionary member.
   *
   * @throws \Drupal\web_bot_auth\HttpSignature\MalformedSignatureException
   */
  public static function fromMember(string $label, Item|InnerList $member): self {
    if (!$member instanceof InnerList) {
      throw new MalformedSignatureException(sprintf('Signature-Input member "%s" is not an inner list.', $label));
    }
    $components = array_map(ComponentIdentifier::fromItem(...), $member->items);
    return new self($label, $components, $member);
  }

  /**
   * Returns the signature parameters, in order.
   *
   * @return array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString>
   *   The parameters.
   */
  public function parameters(): array {
    return $this->innerList->parameters;
  }

  /**
   * Returns an integer parameter, failing on any other type.
   *
   * @throws \Drupal\web_bot_auth\HttpSignature\MalformedSignatureException
   */
  public function integerParameter(string $name): ?int {
    $value = $this->innerList->parameter($name);
    if ($value === NULL) {
      return NULL;
    }
    if (!is_int($value)) {
      throw new MalformedSignatureException(sprintf('The "%s" signature parameter must be an integer.', $name));
    }
    return $value;
  }

  /**
   * Returns a string parameter, failing on any other type.
   *
   * @throws \Drupal\web_bot_auth\HttpSignature\MalformedSignatureException
   */
  public function stringParameter(string $name): ?string {
    $value = $this->innerList->parameter($name);
    if ($value === NULL) {
      return NULL;
    }
    if (!is_string($value)) {
      throw new MalformedSignatureException(sprintf('The "%s" signature parameter must be a string.', $name));
    }
    return $value;
  }

  /**
   * Serializes the "@signature-params" value (RFC 9421 section 2.3).
   */
  public function serializeParameters(): string {
    return Serializer::serializeInnerList($this->innerList);
  }

  /**
   * Whether the covered components include an identifier.
   */
  public function covers(ComponentIdentifier $identifier): bool {
    foreach ($this->components as $component) {
      if ($component->equals($identifier)) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Whether any covered component has this name, whatever its parameters.
   */
  public function coversName(string $name): bool {
    foreach ($this->components as $component) {
      if ($component->name === $name) {
        return TRUE;
      }
    }
    return FALSE;
  }

}
