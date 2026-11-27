<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * Knows which HTTP fields are Structured Fields, and of which type.
 *
 * The "sf" and "key" component parameters only work when the verifier knows
 * a field's type (RFC 9421 section 2.1.1); for any other field they must
 * produce an error rather than a guess.
 */
final class FieldTypes {

  public const DICTIONARY = 'dictionary';

  public const LIST = 'list';

  public const ITEM = 'item';

  /**
   * Fields registered as Structured Fields, with their top-level type.
   *
   * @var array<string, string>
   */
  private const KNOWN = [
    'accept-ch' => self::LIST,
    'accept-signature' => self::DICTIONARY,
    'cache-status' => self::LIST,
    'cdn-cache-control' => self::DICTIONARY,
    'content-digest' => self::DICTIONARY,
    'priority' => self::DICTIONARY,
    'proxy-status' => self::LIST,
    'repr-digest' => self::DICTIONARY,
    'signature' => self::DICTIONARY,
    'signature-agent' => self::DICTIONARY,
    'signature-input' => self::DICTIONARY,
    'want-content-digest' => self::DICTIONARY,
    'want-repr-digest' => self::DICTIONARY,
  ];

  /**
   * Field types, keyed by lowercased field name.
   *
   * @var array<string, string>
   */
  private readonly array $types;

  /**
   * Constructs the registry.
   *
   * @param array<string, string> $additional
   *   Extra field types keyed by lowercased name, for site-specific fields.
   */
  public function __construct(array $additional = []) {
    $this->types = $additional + self::KNOWN;
  }

  /**
   * Returns the type of a field, or NULL when it is not a known type.
   */
  public function typeOf(string $name): ?string {
    return $this->types[$name] ?? NULL;
  }

}
