<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * Strict serializer for Structured Field Values (RFC 9651 section 4.1).
 *
 * HTTP Message Signatures rebuilds "@signature-params", "sf" and "key"
 * component values from parsed structures, so the output must be the exact
 * canonical form the signer produced: one space after commas, no optional
 * whitespace, padded base64 and so on.
 */
final class Serializer {

  /**
   * Serializes a Dictionary.
   *
   * @param array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $dictionary
   *   Members keyed by member key.
   */
  public static function serializeDictionary(array $dictionary): string {
    $members = [];
    foreach ($dictionary as $key => $member) {
      $output = self::serializeKey((string) $key);
      if ($member instanceof Item && $member->value === TRUE) {
        $output .= self::serializeParameters($member->parameters);
      }
      else {
        $output .= '=' . self::serializeMember($member);
      }
      $members[] = $output;
    }
    return implode(', ', $members);
  }

  /**
   * Serializes a List.
   *
   * @param list<\Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $list
   *   The members.
   */
  public static function serializeList(array $list): string {
    return implode(', ', array_map(self::serializeMember(...), $list));
  }

  /**
   * Serializes an Item or an Inner List with its parameters.
   */
  public static function serializeMember(Item|InnerList $member): string {
    return $member instanceof InnerList ? self::serializeInnerList($member) : self::serializeItem($member);
  }

  /**
   * Serializes an Inner List (RFC 9651 section 4.1.1.1).
   */
  public static function serializeInnerList(InnerList $list): string {
    return '(' . implode(' ', array_map(self::serializeItem(...), $list->items)) . ')' . self::serializeParameters($list->parameters);
  }

  /**
   * Serializes an Item (RFC 9651 section 4.1.3).
   */
  public static function serializeItem(Item $item): string {
    return self::serializeBareItem($item->value) . self::serializeParameters($item->parameters);
  }

  /**
   * Serializes Parameters (RFC 9651 section 4.1.1.2).
   *
   * @param array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString> $parameters
   *   The parameters.
   */
  public static function serializeParameters(array $parameters): string {
    $output = '';
    foreach ($parameters as $key => $value) {
      $output .= ';' . self::serializeKey((string) $key);
      if ($value !== TRUE) {
        $output .= '=' . self::serializeBareItem($value);
      }
    }
    return $output;
  }

  /**
   * Serializes a Key (RFC 9651 section 4.1.1.3).
   */
  public static function serializeKey(string $key): string {
    if (preg_match('/^[a-z*][a-z0-9_\-.*]*$/D', $key) !== 1) {
      throw new SerializeException(sprintf('Invalid key "%s".', $key));
    }
    return $key;
  }

  /**
   * Serializes a bare Item (RFC 9651 section 4.1.3.1).
   */
  public static function serializeBareItem(int|float|string|bool|Token|ByteSequence|Date|DisplayString $value): string {
    return match (TRUE) {
      is_int($value) => self::serializeInteger($value),
      is_float($value) => self::serializeDecimal($value),
      is_string($value) => self::serializeString($value),
      is_bool($value) => $value ? '?1' : '?0',
      $value instanceof Token => self::serializeToken($value->value),
      $value instanceof ByteSequence => ':' . base64_encode($value->bytes) . ':',
      $value instanceof Date => '@' . self::serializeInteger($value->timestamp),
      $value instanceof DisplayString => self::serializeDisplayString($value->value),
    };
  }

  /**
   * Serializes an Integer (RFC 9651 section 4.1.4).
   */
  public static function serializeInteger(int $value): string {
    if ($value < -999_999_999_999_999 || $value > 999_999_999_999_999) {
      throw new SerializeException('Integer out of range.');
    }
    return (string) $value;
  }

  /**
   * Serializes a Decimal (RFC 9651 section 4.1.5).
   */
  public static function serializeDecimal(float $value): string {
    if (!is_finite($value)) {
      throw new SerializeException('Decimal is not finite.');
    }
    $rounded = round($value, 3, PHP_ROUND_HALF_EVEN);
    [$integer, $fraction] = explode('.', sprintf('%.3F', abs($rounded)));
    if (strlen($integer) > 12) {
      throw new SerializeException('Decimal out of range.');
    }
    $fraction = rtrim($fraction, '0');
    return ($rounded < 0 ? '-' : '') . $integer . '.' . ($fraction === '' ? '0' : $fraction);
  }

  /**
   * Serializes a String (RFC 9651 section 4.1.6).
   */
  public static function serializeString(string $value): string {
    if (preg_match('/[^\x20-\x7E]/', $value) === 1) {
      throw new SerializeException('Strings may contain only printable ASCII.');
    }
    return '"' . addcslashes($value, '"\\') . '"';
  }

  /**
   * Serializes a Token (RFC 9651 section 4.1.7).
   */
  public static function serializeToken(string $value): string {
    if (preg_match('~^[A-Za-z*][!#$%&\'*+\-.^_`|\~0-9A-Za-z:/]*$~D', $value) !== 1) {
      throw new SerializeException(sprintf('Invalid token "%s".', $value));
    }
    return $value;
  }

  /**
   * Serializes a Display String (RFC 9651 section 4.1.11).
   */
  public static function serializeDisplayString(string $value): string {
    if (!mb_check_encoding($value, 'UTF-8')) {
      throw new SerializeException('Display strings must be valid UTF-8.');
    }
    $output = '%"';
    $length = strlen($value);
    for ($i = 0; $i < $length; $i++) {
      $ord = ord($value[$i]);
      if ($ord === 0x25 || $ord === 0x22 || $ord <= 0x1F || $ord >= 0x7F) {
        $output .= '%' . sprintf('%02x', $ord);
      }
      else {
        $output .= $value[$i];
      }
    }
    return $output . '"';
  }

}
