<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\web_bot_auth\Crypto\Algorithm;
use Drupal\web_bot_auth\Crypto\Jwk;

/**
 * The keys one agent URL provided at fetch time.
 *
 * Draft section 5.4: key lookup is keyed on the (URL, key) pair, never on
 * the key alone, so a directory always carries the identifier it was
 * fetched for and keys are only ever looked up inside one directory.
 */
final class KeyDirectory {

  /**
   * Version of the cached array shape; bump when it changes.
   */
  private const CACHE_VERSION = 1;

  /**
   * Constructs a directory.
   *
   * @param string $identifier
   *   The normalized agent identifier (the URL fetched, without query).
   * @param string $fetchUrl
   *   The URL that was fetched.
   * @param bool $wellKnown
   *   Whether the URL is the registered well-known directory URI.
   * @param int $fetchedAt
   *   When the directory was fetched.
   * @param int $freshUntil
   *   Until when it may be used without refetching.
   * @param array<string, \Drupal\web_bot_auth\Crypto\Jwk> $keys
   *   Usable keys, keyed by thumbprint.
   * @param array<string, int> $proofs
   *   For keys with a valid directory response signature (draft appendix
   *   B), the time that proof expires, keyed by thumbprint.
   * @param list<string> $notes
   *   Why directory entries were skipped, for operators.
   */
  public function __construct(
    public readonly string $identifier,
    public readonly string $fetchUrl,
    public readonly bool $wellKnown,
    public readonly int $fetchedAt,
    public readonly int $freshUntil,
    public readonly array $keys,
    public readonly array $proofs = [],
    public readonly array $notes = [],
  ) {}

  /**
   * Returns the key with this thumbprint, if the directory provides it.
   */
  public function key(string $thumbprint): ?Jwk {
    return $this->keys[$thumbprint] ?? NULL;
  }

  /**
   * Whether a key carries an unexpired directory response proof.
   */
  public function hasValidProof(string $thumbprint, int $now): bool {
    return isset($this->proofs[$thumbprint]) && $this->proofs[$thumbprint] >= $now;
  }

  /**
   * Whether the directory is still fresh.
   */
  public function isFresh(int $now): bool {
    return $now < $this->freshUntil;
  }

  /**
   * Returns a plain array for the cache, independent of class changes.
   *
   * @return array<string, mixed>
   *   The cacheable representation.
   */
  public function toArray(): array {
    $keys = [];
    foreach ($this->keys as $thumbprint => $key) {
      $keys[$thumbprint] = [
        'kty' => $key->kty,
        'material' => $key->material,
        'alg' => $key->algorithm?->value,
        'kid' => $key->kid,
        'nbf' => $key->notBefore,
        'exp' => $key->expires,
      ];
    }
    return [
      'v' => self::CACHE_VERSION,
      'identifier' => $this->identifier,
      'fetch_url' => $this->fetchUrl,
      'well_known' => $this->wellKnown,
      'fetched_at' => $this->fetchedAt,
      'fresh_until' => $this->freshUntil,
      'keys' => $keys,
      'proofs' => $this->proofs,
      'notes' => $this->notes,
    ];
  }

  /**
   * Rebuilds a directory from ::toArray() output.
   *
   * @param mixed $data
   *   Cached data.
   *
   * @return self|null
   *   The directory, or NULL when the data is from another version.
   */
  public static function fromArray(mixed $data): ?self {
    if (!is_array($data) || ($data['v'] ?? NULL) !== self::CACHE_VERSION) {
      return NULL;
    }
    $keys = [];
    foreach ($data['keys'] as $key) {
      // Thumbprints are recomputed rather than trusted from storage, and
      // keys are looked up by the recomputed value.
      $jwk = new Jwk(
        $key['kty'],
        $key['material'],
        Jwk::computeThumbprint($key['kty'], $key['material']),
        $key['alg'] === NULL ? NULL : Algorithm::from($key['alg']),
        $key['kid'],
        $key['nbf'],
        $key['exp'],
      );
      $keys[$jwk->thumbprint] = $jwk;
    }
    return new self(
      $data['identifier'],
      $data['fetch_url'],
      $data['well_known'],
      $data['fetched_at'],
      $data['fresh_until'],
      $keys,
      $data['proofs'],
      $data['notes'],
    );
  }

}
