<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Drupal\web_bot_auth\StructuredField\ByteSequence;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\ParseException;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\StructuredField\Serializer;

/**
 * Creates the signature base of RFC 9421 section 2.5.
 *
 * Every rule that can make two parties disagree about the signed bytes lives
 * here, so it is written straight from the RFC and tested byte-for-byte
 * against its Appendix B vectors. Any component that cannot be resolved
 * fails the whole base: a signature must never verify over a subset.
 */
final class SignatureBaseBuilder {

  /**
   * Derived component names this implementation understands.
   */
  private const DERIVED = [
    '@method',
    '@target-uri',
    '@authority',
    '@scheme',
    '@request-target',
    '@path',
    '@query',
    '@query-param',
    '@status',
  ];

  /**
   * Whether a request signature can cover a component of this name.
   *
   * A derived component other than @status, which exists only on responses
   * (RFC 9421 section 2.2.9), or a lowercase HTTP field name (RFC 9110
   * section 5.1, a token).
   */
  public static function isRequestComponentName(string $name): bool {
    if (str_starts_with($name, '@')) {
      return $name !== '@status' && in_array($name, self::DERIVED, TRUE);
    }
    return preg_match('/^[!#$%&\'*+\-.^_`|~0-9a-z]+$/', $name) === 1;
  }

  /**
   * Parameters each kind of component may carry.
   */
  private const FIELD_PARAMETERS = ['sf', 'key', 'bs', 'req', 'tr'];

  /**
   * Largest field value parsed for "sf" or "key", in bytes.
   *
   * Larger values are refused rather than parsed: every signature on a
   * request may ask for them, and the request costs its sender nothing.
   */
  public const MAX_STRUCTURED_FIELD_BYTES = 8192;

  public function __construct(
    private readonly FieldTypes $fieldTypes = new FieldTypes(),
  ) {}

  /**
   * Builds the signature base for one signature over a message.
   *
   * @param \Drupal\web_bot_auth\HttpSignature\SignatureInput $input
   *   The signature's covered components and parameters.
   * @param \Drupal\web_bot_auth\HttpSignature\HttpMessageInterface $message
   *   The message.
   * @param \Drupal\web_bot_auth\HttpSignature\ParseCache|null $cache
   *   Parses shared by every signature on the same message, so a field
   *   covered many times is parsed once.
   *
   * @throws \Drupal\web_bot_auth\HttpSignature\ComponentException
   *   When any covered component cannot be resolved.
   */
  public function build(SignatureInput $input, HttpMessageInterface $message, ?ParseCache $cache = NULL): string {
    $cache ??= new ParseCache();
    $lines = [];
    $seen = [];
    foreach ($input->components as $component) {
      if ($component->name === '@signature-params') {
        throw new ComponentException('"@signature-params" must not be a covered component.');
      }
      foreach ($seen as $previous) {
        if ($previous->equals($component)) {
          throw new ComponentException(sprintf('Component %s is covered twice.', $component->serialize()));
        }
      }
      $seen[] = $component;
      foreach ($this->values($component, $message, $cache) as $value) {
        $lines[] = $component->serialize() . ': ' . $value;
      }
    }
    $lines[] = '"@signature-params": ' . $input->serializeParameters();
    $base = implode("\n", $lines);
    if (preg_match('/[^\x00-\x7F]/', $base) === 1) {
      throw new ComponentException('The signature base contains non-ASCII characters.');
    }
    return $base;
  }

  /**
   * Resolves the value(s) of one covered component.
   *
   * @return list<string>
   *   Usually one value; never empty.
   */
  private function values(ComponentIdentifier $component, HttpMessageInterface $message, ParseCache $cache): array {
    $target = $this->targetMessage($component, $message);
    if ($component->isDerived()) {
      $value = $this->derivedValue($component, $target, $cache);
      if (preg_match('/^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$|^$/D', $value) !== 1) {
        throw new ComponentException(sprintf('The value of %s contains characters not allowed in a signature base.', $component->name));
      }
      return [$value];
    }
    return [$this->fieldValue($component, $target, $cache)];
  }

  /**
   * Applies the "req" parameter (RFC 9421 section 2.4).
   */
  private function targetMessage(ComponentIdentifier $component, HttpMessageInterface $message): HttpMessageInterface {
    if (!$component->hasParameter('req')) {
      return $message;
    }
    if ($component->parameters['req'] !== TRUE) {
      throw new ComponentException('The "req" parameter must be a boolean true.');
    }
    if ($message->isRequest()) {
      throw new ComponentException('The "req" parameter is not allowed when signing a request.');
    }
    if (!$message instanceof HttpResponseMessage || $message->request === NULL) {
      throw new ComponentException('The request for this response is not available.');
    }
    return $message->request;
  }

  /**
   * Derives a "@" component value (RFC 9421 section 2.2).
   */
  private function derivedValue(ComponentIdentifier $component, HttpMessageInterface $message, ParseCache $cache): string {
    if (!in_array($component->name, self::DERIVED, TRUE)) {
      throw new ComponentException(sprintf('Unknown derived component %s.', $component->name));
    }
    $allowed = $component->name === '@query-param' ? ['name', 'req'] : ['req'];
    foreach (array_keys($component->parameters) as $parameter) {
      if (!in_array($parameter, $allowed, TRUE)) {
        throw new ComponentException(sprintf('Parameter "%s" is not valid on %s.', $parameter, $component->name));
      }
    }
    if ($component->name === '@status') {
      if (!$message instanceof HttpResponseMessage) {
        throw new ComponentException('"@status" applies only to responses.');
      }
      return sprintf('%03d', $message->status);
    }
    if (!$message instanceof HttpRequestMessage) {
      throw new ComponentException(sprintf('%s applies only to requests.', $component->name));
    }
    if ($component->name === '@method' && $message->effectiveMethod !== NULL) {
      // The signed method would not be the one this site acts on.
      throw new ComponentException('The request method is overridden (X-HTTP-Method-Override), so "@method" does not cover the method acted on.');
    }
    return match ($component->name) {
      '@method' => $message->method,
      '@target-uri' => $message->targetUri(),
      '@authority' => $message->authority,
      '@scheme' => $message->scheme,
      '@request-target' => $message->requestTarget,
      '@path' => $message->path(),
      '@query' => '?' . ($message->rawQuery() ?? ''),
      '@query-param' => $this->queryParameter($component, $message, $cache),
    };
  }

  /**
   * Resolves "@query-param" (RFC 9421 section 2.2.8).
   */
  private function queryParameter(ComponentIdentifier $component, HttpRequestMessage $message, ParseCache $cache): string {
    $name = $component->parameters['name'] ?? NULL;
    if (!is_string($name)) {
      throw new ComponentException('"@query-param" requires a string "name" parameter.');
    }
    $found = [];
    /** @var list<array{0: string, 1: string}> $parameters */
    $parameters = $cache->remember('query', $message->rawQuery() ?? '', static function (string $query): array {
      $encoded = [];
      foreach (QueryParameters::parse($query) as [$parameter, $value]) {
        $encoded[] = [QueryParameters::encode($parameter), QueryParameters::encode($value)];
      }
      return $encoded;
    });
    foreach ($parameters as [$parameter, $value]) {
      if ($parameter === $name) {
        $found[] = $value;
      }
    }
    if ($found === []) {
      throw new ComponentException(sprintf('Query parameter "%s" is not present.', $name));
    }
    if (count($found) > 1) {
      // Section 2.2.8: a repeated parameter must not be signed this way.
      throw new ComponentException(sprintf('Query parameter "%s" occurs more than once.', $name));
    }
    /** @var array<mixed> $php */
    $php = $cache->remember('php-query', $message->rawQuery() ?? '', static function (string $query): array {
      // Past max_input_vars PHP warns, as it did when it built $_GET from
      // this query; once is enough.
      @parse_str($query, $parsed);
      return $parsed;
    });
    if (!QueryParameters::phpAgrees($php, $name, $found[0])) {
      // Another parameter under a name PHP reads as the same one.
      throw new ComponentException(sprintf('Query parameter "%s" is read by PHP with another value.', $name));
    }
    return $found[0];
  }

  /**
   * Canonicalizes an HTTP field value (RFC 9421 section 2.1).
   */
  private function fieldValue(ComponentIdentifier $component, HttpMessageInterface $message, ParseCache $cache): string {
    if (preg_match('/^[!#$%&\'*+\-.^_`|~0-9a-z]+$/D', $component->name) !== 1) {
      throw new ComponentException(sprintf('"%s" is not a lowercased field name.', $component->name));
    }
    foreach ($component->parameters as $parameter => $value) {
      if (!in_array($parameter, self::FIELD_PARAMETERS, TRUE)) {
        throw new ComponentException(sprintf('Parameter "%s" is not valid on a field.', $parameter));
      }
      if ($parameter !== 'key' && $value !== TRUE) {
        throw new ComponentException(sprintf('The "%s" parameter must be a boolean true.', $parameter));
      }
    }
    if ($component->hasParameter('tr')) {
      // PHP exposes no request trailers, so a trailer can never be resolved.
      throw new ComponentException('Trailer fields are not available.');
    }
    if ($component->hasParameter('bs') && ($component->hasParameter('sf') || $component->hasParameter('key'))) {
      throw new ComponentException('The "bs" parameter cannot be combined with "sf" or "key".');
    }

    $lines = $message->fieldValues($component->name);
    if ($lines === NULL) {
      throw new ComponentException(sprintf('Field "%s" is not present.', $component->name));
    }
    $lines = array_map(self::cleanLine(...), $lines);

    if ($component->hasParameter('bs')) {
      $value = Serializer::serializeList(array_map(static fn (string $line): Item => new Item(new ByteSequence($line)), $lines));
    }
    elseif ($component->hasParameter('key') || $component->hasParameter('sf')) {
      $combined = implode(', ', $lines);
      if (strlen($combined) > self::MAX_STRUCTURED_FIELD_BYTES) {
        throw new ComponentException(sprintf('Field "%s" is too large to parse as a structured field.', $component->name));
      }
      $value = $component->hasParameter('key')
        ? $this->dictionaryMember($component, $combined, $cache)
        : $this->strictValue($component->name, $combined, $cache);
    }
    else {
      $value = implode(', ', $lines);
    }

    if (preg_match('/^[\x09\x20-\x7E]*$/D', $value) !== 1) {
      throw new ComponentException(sprintf('Field "%s" contains characters not allowed in a signature base.', $component->name));
    }
    return $value;
  }

  /**
   * Trims a field line and replaces obsolete line folding with one space.
   */
  private static function cleanLine(string $line): string {
    return (string) preg_replace('/\r?\n[ \t]+/', ' ', trim($line, " \t"));
  }

  /**
   * Re-serializes a known Structured Field strictly (RFC 9421 section 2.1.1).
   */
  private function strictValue(string $name, string $combined, ParseCache $cache): string {
    try {
      return match ($this->fieldTypes->typeOf($name)) {
        FieldTypes::DICTIONARY => (string) $cache->remember('sf-dictionary', $combined, static fn (string $value): string => Serializer::serializeDictionary(Parser::parseDictionary($value))),
        FieldTypes::LIST => (string) $cache->remember('sf-list', $combined, static fn (string $value): string => Serializer::serializeList(Parser::parseList($value))),
        FieldTypes::ITEM => (string) $cache->remember('sf-item', $combined, static fn (string $value): string => Serializer::serializeItem(Parser::parseItem($value))),
        default => throw new ComponentException(sprintf('Field "%s" is not a known structured field.', $name)),
      };
    }
    catch (ParseException $e) {
      throw new ComponentException(sprintf('Field "%s" is not a valid structured field.', $name), 0, $e);
    }
  }

  /**
   * Serializes one Dictionary member (RFC 9421 section 2.1.2).
   */
  private function dictionaryMember(ComponentIdentifier $component, string $combined, ParseCache $cache): string {
    $key = $component->parameters['key'];
    if (!is_string($key)) {
      throw new ComponentException('The "key" parameter must be a string.');
    }
    if ($this->fieldTypes->typeOf($component->name) !== FieldTypes::DICTIONARY) {
      throw new ComponentException(sprintf('Field "%s" is not a known dictionary field.', $component->name));
    }
    try {
      /** @var array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $dictionary */
      $dictionary = $cache->remember('dictionary', $combined, Parser::parseDictionary(...));
    }
    catch (ParseException $e) {
      throw new ComponentException(sprintf('Field "%s" is not a valid dictionary.', $component->name), 0, $e);
    }
    if (!array_key_exists($key, $dictionary)) {
      throw new ComponentException(sprintf('Dictionary field "%s" has no member "%s".', $component->name, $key));
    }
    return Serializer::serializeMember($dictionary[$key]);
  }

}
