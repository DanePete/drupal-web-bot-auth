<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\HttpSignature;

use Drupal\Tests\UnitTestCase;
use Drupal\Tests\web_bot_auth\RfcVectors;
use Drupal\web_bot_auth\HttpSignature\ComponentException;
use Drupal\web_bot_auth\HttpSignature\FieldTypes;
use Drupal\web_bot_auth\HttpSignature\HttpMessageInterface;
use Drupal\web_bot_auth\HttpSignature\HttpRequestMessage;
use Drupal\web_bot_auth\HttpSignature\HttpResponseMessage;
use Drupal\web_bot_auth\HttpSignature\ParseCache;
use Drupal\web_bot_auth\HttpSignature\QueryParameters;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\HttpSignature\SignatureInput;
use Drupal\web_bot_auth\StructuredField\Parser;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\HttpFoundation\Request;

// cspell:ignore amultiline gxvd hdpd
/**
 * Tests signature base creation against RFC 9421, byte for byte.
 */
#[Group('web_bot_auth')]
#[CoversClass(SignatureBaseBuilder::class)]
#[CoversClass(HttpRequestMessage::class)]
#[CoversClass(QueryParameters::class)]
final class SignatureBaseBuilderTest extends UnitTestCase {

  /**
   * Builds the base for a Signature-Input member value.
   */
  private function base(string $components, HttpMessageInterface $message, string $parameters = ';created=1618884473;keyid="k"', ?FieldTypes $types = NULL): string {
    $member = Parser::parseDictionary('s=(' . $components . ')' . $parameters)['s'];
    return (new SignatureBaseBuilder($types ?? new FieldTypes()))->build(SignatureInput::fromMember('s', $member), $message);
  }

  /**
   * Returns every line of a base except "@signature-params".
   */
  private function lines(string $components, HttpMessageInterface $message, ?FieldTypes $types = NULL): string {
    $lines = explode("\n", $this->base($components, $message, ';created=1618884473;keyid="k"', $types));
    array_pop($lines);
    return implode("\n", $lines);
  }

  /**
   * The appendix B signature bases RFC 9421 prints.
   */
  #[DataProvider('appendixB')]
  public function testAppendixSignatureBases(string $input, string $expected): void {
    $label = (string) array_key_first(Parser::parseDictionary($input));
    $member = Parser::parseDictionary($input)[$label];
    $base = (new SignatureBaseBuilder())->build(SignatureInput::fromMember($label, $member), RfcVectors::testRequest());
    $this->assertSame($expected, $base);
  }

  /**
   * Provides the printed bases.
   *
   * @return array<string, array{0: string, 1: string}>
   *   The Signature-Input value and its base.
   */
  public static function appendixB(): array {
    $cases = [];
    foreach (RfcVectors::REQUEST_SIGNATURES as $name => [$input, , , , $base]) {
      if ($base !== NULL) {
        $cases[$name] = [$input, $base];
      }
    }
    return $cases;
  }

  /**
   * The section 2.1 field examples.
   */
  public function testFieldValues(): void {
    $message = new HttpRequestMessage('GET', 'https', 'www.example.com', '/', [
      'Host' => 'www.example.com',
      'Date' => 'Tue, 20 Apr 2021 02:07:56 GMT',
      'X-OWS-Header' => '   Leading and trailing whitespace.   ',
      'X-Obs-Fold-Header' => "Obsolete\r\n    line folding.",
      'Cache-Control' => ['max-age=60', '   must-revalidate'],
      'Example-Dict' => ' a=1,    b=2;x=1;y=2,   c=(a   b   c)',
      'X-Empty-Header' => '',
    ]);
    $this->assertSame(
      "\"host\": www.example.com\n\"date\": Tue, 20 Apr 2021 02:07:56 GMT\n\"x-ows-header\": Leading and trailing whitespace.\n\"x-obs-fold-header\": Obsolete line folding.\n\"cache-control\": max-age=60, must-revalidate\n\"example-dict\": a=1,    b=2;x=1;y=2,   c=(a   b   c)\n\"x-empty-header\": ",
      $this->lines('"host" "date" "x-ows-header" "x-obs-fold-header" "cache-control" "example-dict" "x-empty-header"', $message),
    );
  }

  /**
   * The sf, key and bs parameters (sections 2.1.1 to 2.1.3).
   */
  public function testFieldParameters(): void {
    $types = new FieldTypes(['example-dict' => FieldTypes::DICTIONARY]);
    $message = new HttpRequestMessage('GET', 'https', 'example.com', '/', [
      'Example-Dict' => ' a=1, b=2;x=1;y=2, c=(a   b    c), d',
    ]);
    $this->assertSame('"example-dict";sf: a=1, b=2;x=1;y=2, c=(a b c), d', $this->lines('"example-dict";sf', $message, $types));
    $this->assertSame(
      "\"example-dict\";key=\"a\": 1\n\"example-dict\";key=\"d\": ?1\n\"example-dict\";key=\"b\": 2;x=1;y=2\n\"example-dict\";key=\"c\": (a b c)",
      $this->lines('"example-dict";key="a" "example-dict";key="d" "example-dict";key="b" "example-dict";key="c"', $message, $types),
    );

    $twoLines = new HttpRequestMessage('GET', 'https', 'example.com', '/', [
      'Example-Header' => ['value, with, lots', 'of, commas'],
    ]);
    $oneLine = new HttpRequestMessage('GET', 'https', 'example.com', '/', ['Example-Header' => 'value, with, lots, of, commas']);
    $this->assertSame('"example-header": value, with, lots, of, commas', $this->lines('"example-header"', $twoLines));
    $this->assertSame('"example-header";bs: :dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:', $this->lines('"example-header";bs', $twoLines));
    $this->assertSame('"example-header";bs: :dmFsdWUsIHdpdGgsIGxvdHMsIG9mLCBjb21tYXM=:', $this->lines('"example-header";bs', $oneLine));
  }

  /**
   * The derived component examples of section 2.2.
   */
  public function testDerivedComponents(): void {
    $message = new HttpRequestMessage('POST', 'https', 'www.example.com', '/path?param=value', ['Host' => 'www.example.com']);
    $this->assertSame(
      "\"@method\": POST\n\"@target-uri\": https://www.example.com/path?param=value\n\"@authority\": www.example.com\n\"@scheme\": https\n\"@request-target\": /path?param=value\n\"@path\": /path\n\"@query\": ?param=value",
      $this->lines('"@method" "@target-uri" "@authority" "@scheme" "@request-target" "@path" "@query"', $message),
    );

    $noQuery = new HttpRequestMessage('GET', 'http', 'www.example.com', '', []);
    $this->assertSame("\"@path\": /\n\"@query\": ?\n\"@scheme\": http", $this->lines('"@path" "@query" "@scheme"', $noQuery));

    // Section 2.2.3: lowercase, and the default port is dropped.
    $this->assertSame('"@authority": www.example.com', $this->lines('"@authority"', new HttpRequestMessage('GET', 'https', 'WWW.Example.COM:443', '/', [])));
    $this->assertSame('"@authority": www.example.com:8443', $this->lines('"@authority"', new HttpRequestMessage('GET', 'https', 'www.example.com:8443', '/', [])));
    // Section 2.2.1: the method is case sensitive.
    $this->assertSame('"@method": get', $this->lines('"@method"', new HttpRequestMessage('get', 'https', 'example.com', '/', [])));
  }

  /**
   * The query parameter examples of section 2.2.8.
   */
  public function testQueryParameters(): void {
    $message = new HttpRequestMessage('GET', 'https', 'www.example.com', '/path?param=value&foo=bar&baz=batman&qux=', []);
    $this->assertSame(
      "\"@query-param\";name=\"baz\": batman\n\"@query-param\";name=\"qux\": \n\"@query-param\";name=\"param\": value",
      $this->lines('"@query-param";name="baz" "@query-param";name="qux" "@query-param";name="param"', $message),
    );
    $encoded = new HttpRequestMessage('GET', 'https', 'www.example.com', '/parameters?var=this%20is%20a%20big%0Amultiline%20value&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something', []);
    $this->assertSame(
      "\"@query-param\";name=\"var\": this%20is%20a%20big%0Amultiline%20value\n\"@query-param\";name=\"bar\": with%20plus%20whitespace\n\"@query-param\";name=\"fa%C3%A7ade%22%3A%20\": something",
      $this->lines('"@query-param";name="var" "@query-param";name="bar" "@query-param";name="fa%C3%A7ade%22%3A%20"', $encoded),
    );
    $this->assertSame('*%7E', QueryParameters::encode('*~'));
  }

  /**
   * The section 2.4 request-response example.
   */
  public function testRequestComponentsInResponse(): void {
    $response = new HttpResponseMessage(503, [
      'Content-Type' => 'application/json',
      'Content-Digest' => 'sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:',
    ], RfcVectors::testRequest());
    $this->assertSame(
      "\"@status\": 503\n\"content-digest\": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:\n\"content-type\": application/json\n\"@authority\";req: example.com\n\"@method\";req: POST\n\"@path\";req: /foo\n\"content-digest\";req: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n\"@signature-params\": (\"@status\" \"content-digest\" \"content-type\" \"@authority\";req \"@method\";req \"@path\";req \"content-digest\";req);created=1618884479;keyid=\"test-key-ecc-p256\"",
      $this->base('"@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req', $response, ';created=1618884479;keyid="test-key-ecc-p256"'),
    );
  }

  /**
   * Building from a Symfony request keeps the raw, unnormalized target.
   */
  public function testSymfonyRequest(): void {
    $request = Request::create('https://Example.TEST/a%2Fb/./c?z=1&a=2', 'POST');
    $request->headers->set('accept', ['text/html', '*/*']);
    $message = HttpRequestMessage::fromSymfony($request);
    $this->assertSame('POST', $message->method);
    $this->assertSame('example.test', $message->authority);
    $this->assertSame('/a%2Fb/./c', $message->path());
    $this->assertSame('z=1&a=2', $message->rawQuery());
    $this->assertSame(['text/html', '*/*'], $message->fieldValues('accept'));
  }

  /**
   * Every condition section 2.5 says must fail base creation.
   */
  #[DataProvider('unresolvable')]
  public function testUnresolvableComponents(string $components, bool $response = FALSE): void {
    $message = $response ? RfcVectors::testResponse() : new HttpRequestMessage('GET', 'https', 'example.com', '/?a=1&a=2&b=x&d=1&d=1&e=1&+e=2', [
      'X-Dict' => 'a=1',
      'X-Text' => 'café',
    ]);
    $this->expectException(ComponentException::class);
    $this->base($components, $message);
  }

  /**
   * Provides components that cannot be resolved.
   *
   * @return array<string, array{0: string, 1?: bool}>
   *   The covered components and whether to use a response.
   */
  public static function unresolvable(): array {
    return [
      'missing field' => ['"x-missing"'],
      'unknown derived component' => ['"@nonsense"'],
      'duplicate component' => ['"@authority" "@authority"'],
      'duplicate with reordered parameters' => ['"x-dict";key="a";sf "x-dict";sf;key="a"'],
      'signature params covered' => ['"@signature-params"'],
      'req on a request' => ['"@authority";req'],
      'status on a request' => ['"@status"'],
      'request component on a response without request' => ['"@method";req', TRUE],
      'unknown parameter' => ['"x-dict";foo'],
      'bs with sf' => ['"x-dict";bs;sf'],
      'sf on unknown field' => ['"x-dict";sf'],
      'key on unknown field' => ['"x-dict";key="a"'],
      'trailer' => ['"x-dict";tr'],
      'uppercase field name' => ['"X-Dict"'],
      'repeated query parameter' => ['"@query-param";name="a"'],
      'repeated query parameter, same value' => ['"@query-param";name="d"'],
      'query parameter PHP reads otherwise' => ['"@query-param";name="e"'],
      'absent query parameter' => ['"@query-param";name="c"'],
      'query parameter without name' => ['"@query-param"'],
      'non-ascii field value' => ['"x-text"'],
      'missing dictionary key' => ['"signature-agent";key="sig9"'],
    ];
  }

  /**
   * One parse per field, however many signatures cover its members.
   */
  public function testSharedParses(): void {
    $members = [];
    for ($i = 0; $i < 100; $i++) {
      $members[] = 'k' . $i . '=' . $i;
    }
    $message = new HttpRequestMessage('GET', 'https', 'example.com', '/?a=1&b=2', [
      'Priority' => implode(', ', $members),
      'Signature-Agent' => 'sig1="https://agent.example"',
    ]);
    $builder = new SignatureBaseBuilder();
    $cache = new ParseCache();
    for ($i = 0; $i < 20; $i++) {
      $input = SignatureInput::fromMember('sig1', Parser::parseDictionary('sig1=("priority";key="k' . $i . '" "priority";sf "signature-agent";key="sig1" "@query-param";name="b");created=1')['sig1']);
      $this->assertStringContainsString('"priority";key="k' . $i . '": ' . $i, $builder->build($input, $message, $cache));
    }
    // Priority as a dictionary and re-serialized, Signature-Agent, and the
    // query as RFC 9421 reads it and as PHP does.
    $this->assertSame(5, $cache->parses());

    // A large field is refused rather than parsed for "key" or "sf".
    $large = new HttpRequestMessage('GET', 'https', 'example.com', '/', ['Priority' => str_repeat('a=1, ', 2000)]);
    $input = SignatureInput::fromMember('sig1', Parser::parseDictionary('sig1=("priority";key="a");created=1')['sig1']);
    $cache = new ParseCache();
    try {
      $builder->build($input, $large, $cache);
      $this->fail('A field over the size limit must not be parsed.');
    }
    catch (ComponentException) {
      $this->assertSame(0, $cache->parses());
    }
    // A malformed field fails as cheaply the second time.
    $broken = new HttpRequestMessage('GET', 'https', 'example.com', '/', ['Priority' => 'a=(']);
    $cache = new ParseCache();
    for ($i = 0; $i < 3; $i++) {
      try {
        $builder->build($input, $broken, $cache);
      }
      catch (ComponentException) {
        // Expected.
      }
    }
    $this->assertSame(1, $cache->parses());
  }

  /**
   * A known dictionary field lacking the member fails too.
   */
  public function testMissingDictionaryMember(): void {
    $message = new HttpRequestMessage('GET', 'https', 'example.com', '/', ['Signature-Agent' => 'sig1="https://agent.example"']);
    $this->assertSame('"signature-agent";key="sig1": "https://agent.example"', $this->lines('"signature-agent";key="sig1"', $message));
    $this->expectException(ComponentException::class);
    $this->lines('"signature-agent";key="sig2"', $message);
  }

}
