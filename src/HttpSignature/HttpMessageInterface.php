<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * An HTTP message as the signature base algorithm sees it.
 *
 * Kept independent of Symfony and PSR-7 so the RFC 9421 algorithm can be
 * tested byte-for-byte against the published vectors, and reused for both
 * incoming requests and fetched key directory responses.
 */
interface HttpMessageInterface {

  /**
   * Whether this message is a request (as opposed to a response).
   */
  public function isRequest(): bool;

  /**
   * Returns the field line values for a field, in message order.
   *
   * @param string $name
   *   The lowercased field name.
   *
   * @return list<string>|null
   *   One string per field line, or NULL when the field is absent.
   */
  public function fieldValues(string $name): ?array;

}
