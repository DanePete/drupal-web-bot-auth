<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Thrown when a Signature-Agent value is not a fetchable https URL.
 */
final class InvalidAgentUrlException extends \InvalidArgumentException {

}
