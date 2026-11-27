<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * Strict parser for Structured Field Values (RFC 9651 section 4.2).
 *
 * Signature-Input, Signature and Signature-Agent arrive from untrusted
 * clients, so this follows the RFC algorithms exactly and fails the whole
 * value on any deviation. It is a single forward pass over the input with no
 * backtracking, so its cost is linear in the (caller-bounded) input length.
 */
final class Parser {

  /**
   * Characters allowed in a token after the first one: tchar, ":" and "/".
   */
  private const TOKEN_CHARS = "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ:/";

  /**
   * Characters allowed in a key after the first one.
   */
  private const KEY_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789_-.*';

  /**
   * Current read position.
   */
  private int $position = 0;

  /**
   * Length of the input.
   */
  private readonly int $length;

  /**
   * The parsed value.
   *
   * @var array<string|int, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList>|\Drupal\web_bot_auth\StructuredField\Item
   */
  private readonly array|Item $result;

  /**
   * Parses the whole input as one top-level type.
   *
   * @throws \Drupal\web_bot_auth\StructuredField\ParseException
   */
  private function __construct(
    private readonly string $input,
    string $type,
  ) {
    if (preg_match('/[^\x00-\x7F]/', $input) === 1) {
      throw new ParseException('Structured field values must be ASCII.');
    }
    $this->length = strlen($input);
    $this->skipSpaces();
    $this->result = match ($type) {
      'dictionary' => $this->dictionary(),
      'list' => $this->list(),
      default => $this->item(),
    };
    $this->finish();
  }

  /**
   * Parses a Dictionary field value.
   *
   * @return array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList>
   *   Members keyed by member key, in field order.
   *
   * @throws \Drupal\web_bot_auth\StructuredField\ParseException
   */
  public static function parseDictionary(string $input): array {
    $result = (new self($input, 'dictionary'))->result;
    assert(is_array($result));
    /** @var array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $result */
    return $result;
  }

  /**
   * Parses a List field value.
   *
   * @return list<\Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList>
   *   The list members, in order.
   *
   * @throws \Drupal\web_bot_auth\StructuredField\ParseException
   */
  public static function parseList(string $input): array {
    $result = (new self($input, 'list'))->result;
    assert(is_array($result));
    /** @var list<\Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $result */
    return $result;
  }

  /**
   * Parses an Item field value.
   *
   * @throws \Drupal\web_bot_auth\StructuredField\ParseException
   */
  public static function parseItem(string $input): Item {
    $result = (new self($input, 'item'))->result;
    assert($result instanceof Item);
    return $result;
  }

  /**
   * Fails unless only spaces remain.
   */
  private function finish(): void {
    $this->skipSpaces();
    if ($this->position < $this->length) {
      throw new ParseException(sprintf('Unexpected character at offset %d.', $this->position));
    }
  }

  /**
   * Parses a Dictionary (RFC 9651 section 4.2.2).
   *
   * @return array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList>
   *   The members.
   */
  private function dictionary(): array {
    $dictionary = [];
    while ($this->position < $this->length) {
      $key = $this->key();
      if ($this->peek() === '=') {
        $this->position++;
        $member = $this->itemOrInnerList();
      }
      else {
        $member = new Item(TRUE, $this->parameters());
      }
      // PHP keeps the original position when a key is overwritten, which is
      // exactly what the RFC asks for with duplicate keys.
      $dictionary[$key] = $member;
      if ($this->endOfMember()) {
        return $dictionary;
      }
    }
    return $dictionary;
  }

  /**
   * Parses a List (RFC 9651 section 4.2.1).
   *
   * @return list<\Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList>
   *   The members.
   */
  private function list(): array {
    $members = [];
    while ($this->position < $this->length) {
      $members[] = $this->itemOrInnerList();
      if ($this->endOfMember()) {
        return $members;
      }
    }
    return $members;
  }

  /**
   * Consumes the separator after a List or Dictionary member.
   *
   * @return bool
   *   TRUE when the input is exhausted, FALSE when another member follows.
   */
  private function endOfMember(): bool {
    $this->skipOptionalWhitespace();
    if ($this->position >= $this->length) {
      return TRUE;
    }
    if ($this->input[$this->position] !== ',') {
      throw new ParseException(sprintf('Expected "," at offset %d.', $this->position));
    }
    $this->position++;
    $this->skipOptionalWhitespace();
    if ($this->position >= $this->length) {
      throw new ParseException('Trailing comma.');
    }
    return FALSE;
  }

  /**
   * Parses an Item or an Inner List (RFC 9651 section 4.2.1.1).
   */
  private function itemOrInnerList(): Item|InnerList {
    if ($this->peek() === '(') {
      return $this->innerList();
    }
    return $this->item();
  }

  /**
   * Parses an Inner List (RFC 9651 section 4.2.1.2).
   */
  private function innerList(): InnerList {
    $this->expect('(');
    $items = [];
    while ($this->position < $this->length) {
      $this->skipSpaces();
      if ($this->peek() === ')') {
        $this->position++;
        return new InnerList($items, $this->parameters());
      }
      $items[] = $this->item();
      $next = $this->peek();
      if ($next !== ' ' && $next !== ')') {
        throw new ParseException(sprintf('Expected " " or ")" at offset %d.', $this->position));
      }
    }
    throw new ParseException('Unterminated inner list.');
  }

  /**
   * Parses an Item (RFC 9651 section 4.2.3).
   */
  private function item(): Item {
    $value = $this->bareItem();
    return new Item($value, $this->parameters());
  }

  /**
   * Parses a bare Item (RFC 9651 section 4.2.3.1).
   */
  private function bareItem(): int|float|string|bool|Token|ByteSequence|Date|DisplayString {
    $char = $this->peek();
    return match (TRUE) {
      $char === '-' || ($char !== NULL && ctype_digit($char)) => $this->number(),
      $char === '"' => $this->string(),
      $char === '*' || ($char !== NULL && ctype_alpha($char)) => $this->token(),
      $char === ':' => $this->byteSequence(),
      $char === '?' => $this->boolean(),
      $char === '@' => $this->date(),
      $char === '%' => $this->displayString(),
      default => throw new ParseException(sprintf('Unrecognized item type at offset %d.', $this->position)),
    };
  }

  /**
   * Parses Parameters (RFC 9651 section 4.2.3.2).
   *
   * @return array<string, int|float|string|bool|\Drupal\web_bot_auth\StructuredField\Token|\Drupal\web_bot_auth\StructuredField\ByteSequence|\Drupal\web_bot_auth\StructuredField\Date|\Drupal\web_bot_auth\StructuredField\DisplayString>
   *   The parameters, in order.
   */
  private function parameters(): array {
    $parameters = [];
    while ($this->position < $this->length && $this->input[$this->position] === ';') {
      $this->position++;
      $this->skipSpaces();
      $key = $this->key();
      $value = TRUE;
      if ($this->peek() === '=') {
        $this->position++;
        $value = $this->bareItem();
      }
      $parameters[$key] = $value;
    }
    return $parameters;
  }

  /**
   * Parses a Key (RFC 9651 section 4.2.3.3).
   */
  private function key(): string {
    $char = $this->peek();
    if ($char === NULL || ($char !== '*' && ($char < 'a' || $char > 'z'))) {
      throw new ParseException(sprintf('Invalid key at offset %d.', $this->position));
    }
    $span = strspn($this->input, self::KEY_CHARS, $this->position);
    $key = substr($this->input, $this->position, $span);
    $this->position += $span;
    return $key;
  }

  /**
   * Parses an Integer or Decimal (RFC 9651 section 4.2.4).
   */
  private function number(): int|float {
    $decimal = FALSE;
    $sign = 1;
    $number = '';
    if ($this->peek() === '-') {
      $this->position++;
      $sign = -1;
    }
    $char = $this->peek();
    if ($char === NULL || !ctype_digit($char)) {
      throw new ParseException(sprintf('Expected a digit at offset %d.', $this->position));
    }
    while ($this->position < $this->length) {
      $char = $this->input[$this->position];
      if (ctype_digit($char)) {
        $number .= $char;
      }
      elseif (!$decimal && $char === '.') {
        if (strlen($number) > 12) {
          throw new ParseException('Decimal integer component too long.');
        }
        $number .= '.';
        $decimal = TRUE;
      }
      else {
        break;
      }
      $this->position++;
      if (!$decimal && strlen($number) > 15) {
        throw new ParseException('Integer too long.');
      }
      if ($decimal && strlen($number) > 16) {
        throw new ParseException('Decimal too long.');
      }
    }
    if (!$decimal) {
      return $sign * (int) $number;
    }
    if (str_ends_with($number, '.')) {
      throw new ParseException('Decimal ends with ".".');
    }
    if (strlen($number) - strpos($number, '.') - 1 > 3) {
      throw new ParseException('Decimal has more than three fractional digits.');
    }
    return $sign * (float) $number;
  }

  /**
   * Parses a String (RFC 9651 section 4.2.5).
   */
  private function string(): string {
    $this->expect('"');
    $output = '';
    while ($this->position < $this->length) {
      // Copy runs of ordinary characters in one step.
      $run = strcspn($this->input, "\"\\\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x7F", $this->position);
      if ($run > 0) {
        $output .= substr($this->input, $this->position, $run);
        $this->position += $run;
        continue;
      }
      $char = $this->input[$this->position++];
      if ($char === '\\') {
        if ($this->position >= $this->length) {
          throw new ParseException('Unterminated escape in string.');
        }
        $next = $this->input[$this->position++];
        if ($next !== '"' && $next !== '\\') {
          throw new ParseException('Invalid escape in string.');
        }
        $output .= $next;
      }
      elseif ($char === '"') {
        return $output;
      }
      else {
        throw new ParseException('Invalid character in string.');
      }
    }
    throw new ParseException('Unterminated string.');
  }

  /**
   * Parses a Token (RFC 9651 section 4.2.6).
   */
  private function token(): Token {
    $span = 1 + strspn($this->input, self::TOKEN_CHARS, $this->position + 1);
    $token = substr($this->input, $this->position, $span);
    $this->position += $span;
    return new Token($token);
  }

  /**
   * Parses a Byte Sequence (RFC 9651 section 4.2.7).
   */
  private function byteSequence(): ByteSequence {
    $this->expect(':');
    $end = strpos($this->input, ':', $this->position);
    if ($end === FALSE) {
      throw new ParseException('Unterminated byte sequence.');
    }
    $content = substr($this->input, $this->position, $end - $this->position);
    $this->position = $end + 1;
    if (strspn($content, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=') !== strlen($content)) {
      throw new ParseException('Invalid character in byte sequence.');
    }
    $bytes = self::decodeBase64($content);
    if ($bytes === NULL) {
      throw new ParseException('Invalid base64 in byte sequence.');
    }
    return new ByteSequence($bytes);
  }

  /**
   * Decodes base64, synthesizing missing padding as RFC 9651 recommends.
   */
  private static function decodeBase64(string $content): ?string {
    $trimmed = rtrim($content, '=');
    if (str_contains($trimmed, '=') || strlen($content) - strlen($trimmed) > 2) {
      return NULL;
    }
    $remainder = strlen($trimmed) % 4;
    if ($remainder === 1) {
      return NULL;
    }
    $padded = $remainder === 0 ? $trimmed : $trimmed . str_repeat('=', 4 - $remainder);
    $decoded = base64_decode($padded, TRUE);
    return $decoded === FALSE ? NULL : $decoded;
  }

  /**
   * Parses a Boolean (RFC 9651 section 4.2.8).
   */
  private function boolean(): bool {
    $this->expect('?');
    $char = $this->peek();
    if ($char === '1' || $char === '0') {
      $this->position++;
      return $char === '1';
    }
    throw new ParseException('Invalid boolean.');
  }

  /**
   * Parses a Date (RFC 9651 section 4.2.9).
   */
  private function date(): Date {
    $this->expect('@');
    $value = $this->number();
    if (!is_int($value)) {
      throw new ParseException('Dates must be integers.');
    }
    return new Date($value);
  }

  /**
   * Parses a Display String (RFC 9651 section 4.2.10).
   */
  private function displayString(): DisplayString {
    if (substr($this->input, $this->position, 2) !== '%"') {
      throw new ParseException('Invalid display string.');
    }
    $this->position += 2;
    $bytes = '';
    while ($this->position < $this->length) {
      $char = $this->input[$this->position++];
      $ord = ord($char);
      if ($ord <= 0x1F || $ord >= 0x7F) {
        throw new ParseException('Invalid character in display string.');
      }
      if ($char === '%') {
        $hex = substr($this->input, $this->position, 2);
        if (strlen($hex) !== 2 || strspn($hex, '0123456789abcdef') !== 2) {
          throw new ParseException('Invalid percent-encoding in display string.');
        }
        $bytes .= (string) hex2bin($hex);
        $this->position += 2;
      }
      elseif ($char === '"') {
        if (!mb_check_encoding($bytes, 'UTF-8')) {
          throw new ParseException('Display string is not valid UTF-8.');
        }
        return new DisplayString($bytes);
      }
      else {
        $bytes .= $char;
      }
    }
    throw new ParseException('Unterminated display string.');
  }

  /**
   * Returns the next character without consuming it, or NULL at the end.
   */
  private function peek(): ?string {
    return $this->position < $this->length ? $this->input[$this->position] : NULL;
  }

  /**
   * Consumes one expected character.
   */
  private function expect(string $char): void {
    if ($this->peek() !== $char) {
      throw new ParseException(sprintf('Expected "%s" at offset %d.', $char, $this->position));
    }
    $this->position++;
  }

  /**
   * Skips SP characters.
   */
  private function skipSpaces(): void {
    $this->position += strspn($this->input, ' ', $this->position);
  }

  /**
   * Skips OWS (SP and HTAB) characters.
   */
  private function skipOptionalWhitespace(): void {
    $this->position += strspn($this->input, " \t", $this->position);
  }

}
