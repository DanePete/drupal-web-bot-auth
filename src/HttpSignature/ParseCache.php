<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * Remembers parsed field values while one message's signatures are checked.
 *
 * A request may carry several signatures, each covering several members of
 * the same Dictionary field ("priority";key="a", "priority";key="b", …).
 * Parsing the whole field again for every member would let one request buy
 * hundreds of full parses of a large header; with this, each distinct value
 * is parsed once per message. Create one per message: entries are keyed by
 * what was parsed, so sharing one between messages is safe but pointless.
 */
final class ParseCache {

  /**
   * Parse results or failures, keyed by kind and a digest of the input.
   *
   * @var array<string, array{value?: mixed, error?: \Exception}>
   */
  private array $values = [];

  /**
   * How many parses actually ran.
   */
  private int $parses = 0;

  /**
   * Returns the parse of an input, running the parser only the first time.
   *
   * @param string $kind
   *   What the input is parsed as, such as "dictionary".
   * @param string $input
   *   The input.
   * @param callable(string): mixed $parse
   *   The parser. An exception it throws is remembered too, and thrown
   *   again on every later call: a malformed field fails as cheaply as a
   *   valid one succeeds.
   *
   * @throws \Exception
   *   Whatever the parser threw for this input.
   */
  public function remember(string $kind, string $input, callable $parse): mixed {
    $key = $kind . ':' . hash('xxh128', $input);
    if (!array_key_exists($key, $this->values)) {
      $this->parses++;
      try {
        $this->values[$key] = ['value' => $parse($input)];
      }
      catch (\Exception $e) {
        $this->values[$key] = ['error' => $e];
      }
    }
    $entry = $this->values[$key];
    if (isset($entry['error'])) {
      throw $entry['error'];
    }
    return $entry['value'] ?? NULL;
  }

  /**
   * Returns how many parses ran, for tests and diagnostics.
   */
  public function parses(): int {
    return $this->parses;
  }

}
