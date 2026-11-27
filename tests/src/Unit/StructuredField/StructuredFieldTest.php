<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\StructuredField;

use Drupal\Tests\UnitTestCase;
use Drupal\web_bot_auth\StructuredField\ByteSequence;
use Drupal\web_bot_auth\StructuredField\Date;
use Drupal\web_bot_auth\StructuredField\DisplayString;
use Drupal\web_bot_auth\StructuredField\InnerList;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\ParseException;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\StructuredField\SerializeException;
use Drupal\web_bot_auth\StructuredField\Serializer;
use Drupal\web_bot_auth\StructuredField\Token;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests the RFC 9651 Structured Field parser and serializer.
 */
#[Group('web_bot_auth')]
#[CoversClass(Parser::class)]
#[CoversClass(Serializer::class)]
final class StructuredFieldTest extends UnitTestCase {

  /**
   * Parses and re-serializes the RFC 9421 examples.
   */
  public function testRfc9421Examples(): void {
    $dictionary = Parser::parseDictionary('a=1,    b=2;x=1;y=2,   c=(a   b   c)');
    $this->assertSame('a=1, b=2;x=1;y=2, c=(a b c)', Serializer::serializeDictionary($dictionary));

    $dictionary = Parser::parseDictionary('a=1, b=2;x=1;y=2, c=(a   b    c), d');
    $this->assertSame('1', Serializer::serializeMember($dictionary['a']));
    $this->assertSame('?1', Serializer::serializeMember($dictionary['d']));
    $this->assertSame('2;x=1;y=2', Serializer::serializeMember($dictionary['b']));
    $this->assertSame('(a b c)', Serializer::serializeMember($dictionary['c']));
  }

  /**
   * Parses a Signature-Input member into its parts.
   */
  public function testSignatureInput(): void {
    $dictionary = Parser::parseDictionary('sig1=("@method" "@authority" "signature-agent";key="sig1");created=1618884475;keyid="test-key-rsa-pss";tag="web-bot-auth"');
    $member = $dictionary['sig1'];
    $this->assertInstanceOf(InnerList::class, $member);
    $this->assertCount(3, $member->items);
    $this->assertSame('@method', $member->items[0]->value);
    $this->assertSame(['key' => 'sig1'], $member->items[2]->parameters);
    $this->assertSame(1618884475, $member->parameter('created'));
    $this->assertSame('web-bot-auth', $member->parameter('tag'));
  }

  /**
   * Parses every bare item type.
   */
  public function testBareItems(): void {
    $item = Parser::parseItem('-42');
    $this->assertSame(-42, $item->value);
    $this->assertSame(4.5, Parser::parseItem('4.5')->value);
    $this->assertSame('a "quoted" \\ string', Parser::parseItem('"a \\"quoted\\" \\\\ string"')->value);
    $token = Parser::parseItem('text/html;q=1.0');
    $this->assertInstanceOf(Token::class, $token->value);
    $this->assertSame('text/html', $token->value->value);
    $this->assertSame(1.0, $token->parameter('q'));
    $bytes = Parser::parseItem(':aGVsbG8=:')->value;
    $this->assertInstanceOf(ByteSequence::class, $bytes);
    $this->assertSame('hello', $bytes->bytes);
    // Missing padding is synthesized, as RFC 9651 section 4.2.7 recommends.
    $unpadded = Parser::parseItem(':aGVsbG8:')->value;
    $this->assertInstanceOf(ByteSequence::class, $unpadded);
    $this->assertSame('hello', $unpadded->bytes);
    $this->assertFalse(Parser::parseItem('?0')->value);
    $date = Parser::parseItem('@1659578233')->value;
    $this->assertInstanceOf(Date::class, $date);
    $this->assertSame(1659578233, $date->timestamp);
    $display = Parser::parseItem('%"f%c3%bc%c3%bc"')->value;
    $this->assertInstanceOf(DisplayString::class, $display);
    $this->assertSame('füü', $display->value);
  }

  /**
   * Values that must fail parsing.
   */
  #[DataProvider('invalidValues')]
  public function testInvalid(string $type, string $value): void {
    $this->expectException(ParseException::class);
    match ($type) {
      'dictionary' => Parser::parseDictionary($value),
      'list' => Parser::parseList($value),
      default => Parser::parseItem($value),
    };
  }

  /**
   * Provides invalid values.
   *
   * @return array<string, array{0: string, 1: string}>
   *   The type and the value.
   */
  public static function invalidValues(): array {
    return [
      'trailing comma' => ['dictionary', 'a=1,'],
      'uppercase key' => ['dictionary', 'A=1'],
      'unterminated inner list' => ['dictionary', 'sig=("@authority"'],
      'unterminated string' => ['item', '"abc'],
      'control character in string' => ['item', "\"a\x07b\""],
      'bad escape' => ['item', '"a\\b"'],
      'non-ascii' => ['item', '"é"'],
      'integer too long' => ['item', '1234567890123456'],
      'decimal too precise' => ['item', '1.2345'],
      'decimal ending in dot' => ['item', '1.'],
      'byte sequence alphabet' => ['item', ':aGVs*G8=:'],
      'byte sequence unterminated' => ['item', ':aGVsbG8='],
      'boolean' => ['item', '?2'],
      'decimal date' => ['item', '@1.5'],
      'display string uppercase hex' => ['item', '%"%C3%BC"'],
      'display string invalid utf-8' => ['item', '%"%ff"'],
      'trailing garbage' => ['item', '1 2'],
      'empty item' => ['item', ''],
      'list missing comma' => ['list', 'a b'],
      'inner list bad separator' => ['list', '(a,b)'],
    ];
  }

  /**
   * Duplicate keys keep the first position and the last value.
   */
  public function testDuplicateKeys(): void {
    $dictionary = Parser::parseDictionary('a=1, b=2, a=3');
    $this->assertSame(['a', 'b'], array_keys($dictionary));
    $this->assertSame('a=3, b=2', Serializer::serializeDictionary($dictionary));
  }

  /**
   * Values the serializer must refuse.
   */
  public function testSerializeFailures(): void {
    $failures = [
      static fn () => Serializer::serializeString("line\nbreak"),
      static fn () => Serializer::serializeKey('Upper'),
      static fn () => Serializer::serializeToken('1token'),
      static fn () => Serializer::serializeInteger(1_000_000_000_000_000),
      static fn () => Serializer::serializeDecimal(INF),
    ];
    foreach ($failures as $index => $failure) {
      try {
        $failure();
        $this->fail(sprintf('Serialization %d should have failed.', $index));
      }
      catch (SerializeException) {
        $this->addToAssertionCount(1);
      }
    }
  }

  /**
   * Decimals are rounded half to even at three places.
   */
  public function testDecimalSerialization(): void {
    $this->assertSame('1.5', Serializer::serializeDecimal(1.5));
    $this->assertSame('0.0', Serializer::serializeDecimal(-0.0));
    $this->assertSame('-3.142', Serializer::serializeDecimal(-3.14159));
    $this->assertSame('2.0', Serializer::serializeItem(new Item(2.0)));
  }

  /**
   * Runs the httpwg structured-field-tests suite when it is available.
   *
   * Set WEB_BOT_AUTH_SF_TESTS to a checkout of
   * https://github.com/httpwg/structured-field-tests to run it.
   */
  public function testConformanceSuite(): void {
    $directory = getenv('WEB_BOT_AUTH_SF_TESTS');
    if (!is_string($directory) || !is_dir($directory)) {
      $this->markTestSkipped('Set WEB_BOT_AUTH_SF_TESTS to a checkout of httpwg/structured-field-tests to run the conformance suite.');
    }
    $checked = 0;
    foreach (glob($directory . '/*.json') ?: [] as $file) {
      foreach (json_decode((string) file_get_contents($file), TRUE) as $case) {
        $input = implode(', ', $case['raw']);
        $name = basename($file) . ': ' . $case['name'];
        try {
          $parsed = match ($case['header_type']) {
            'dictionary' => Serializer::serializeDictionary(Parser::parseDictionary($input)),
            'list' => Serializer::serializeList(Parser::parseList($input)),
            default => Serializer::serializeItem(Parser::parseItem($input)),
          };
          $this->assertFalse($case['must_fail'] ?? FALSE, $name . ' must fail.');
          if (!($case['can_fail'] ?? FALSE)) {
            $canonical = $case['canonical'] ?? $case['raw'];
            $this->assertSame($canonical === [] ? '' : implode(', ', $canonical), $parsed, $name);
          }
        }
        catch (ParseException | SerializeException) {
          $this->assertTrue(($case['must_fail'] ?? FALSE) || ($case['can_fail'] ?? FALSE), $name . ' must parse.');
        }
        $checked++;
      }
    }
    $this->assertGreaterThan(1000, $checked);
  }

}
