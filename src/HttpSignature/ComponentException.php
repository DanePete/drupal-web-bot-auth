<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * Thrown when a covered component cannot be resolved to a value.
 *
 * RFC 9421 section 2.5 requires signature base creation to fail outright in
 * this case; no partial base is ever produced.
 */
final class ComponentException extends \RuntimeException {

}
