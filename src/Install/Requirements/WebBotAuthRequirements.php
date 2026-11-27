<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Install\Requirements;

use Drupal\Core\Extension\InstallRequirementsInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Install-time requirements: the PHP extensions verification needs.
 */
final class WebBotAuthRequirements implements InstallRequirementsInterface {

  /**
   * {@inheritdoc}
   *
   * @return array<string, array<string, mixed>>
   *   The requirements.
   */
  public static function getRequirements(): array {
    $requirements = [];
    $extensions = [
      'sodium' => new TranslatableMarkup('Ed25519 signatures'),
      'openssl' => new TranslatableMarkup('RSA and ECDSA signatures'),
      'curl' => new TranslatableMarkup('key directory fetches tied to the checked address'),
    ];
    foreach ($extensions as $extension => $purpose) {
      if (!extension_loaded($extension)) {
        $requirements['web_bot_auth_' . $extension] = [
          'title' => new TranslatableMarkup('Web Bot Auth'),
          'description' => new TranslatableMarkup('The PHP @extension extension is required, for @purpose.', [
            '@extension' => $extension,
            '@purpose' => $purpose,
          ]),
          'severity' => RequirementSeverity::Error,
        ];
      }
    }
    return $requirements;
  }

}
