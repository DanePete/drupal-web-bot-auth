<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

/**
 * Thrown when Signature-Input or Signature members are structurally invalid.
 */
final class MalformedSignatureException extends \InvalidArgumentException {

}
