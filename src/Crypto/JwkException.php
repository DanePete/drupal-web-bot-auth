<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * Thrown when a JSON Web Key is malformed or unusable for verification.
 */
final class JwkException extends \InvalidArgumentException {

}
