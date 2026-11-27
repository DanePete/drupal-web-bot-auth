<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * A Structured Field Byte Sequence (RFC 9651 section 3.3.5).
 *
 * Holds the decoded bytes; serialization re-encodes them with padding.
 */
final class ByteSequence {

  public function __construct(
    public readonly string $bytes,
  ) {}

}
