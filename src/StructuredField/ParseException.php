<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StructuredField;

/**
 * Thrown when a field value is not a valid Structured Field.
 *
 * RFC 9651 requires the whole field to be ignored (or the message treated as
 * malformed) on any parse failure, so callers never see partial results.
 */
final class ParseException extends \InvalidArgumentException {

}
