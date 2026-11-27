<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit;

use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Group;

/**
 * Drush is optional: only the classes Drush itself loads may depend on it.
 *
 * Drush discovers src/Drush/Commands on its own, so nothing else in the
 * module ever loads those classes. A Drush class named anywhere else
 * would be a fatal error on sites without Drush.
 */
#[Group('web_bot_auth')]
#[CoversNothing]
final class OptionalDependencyTest extends UnitTestCase {

  /**
   * No code outside src/Drush refers to Drush or its libraries.
   */
  public function testDrushStaysOptional(): void {
    $root = dirname(__DIR__, 3);
    $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src', \FilesystemIterator::SKIP_DOTS));
    $checked = 0;
    foreach ($files as $file) {
      $path = $file->getPathname();
      if ($file->getExtension() !== 'php' || str_starts_with($path, $root . '/src/Drush/')) {
        continue;
      }
      $code = (string) file_get_contents($path);
      $this->assertDoesNotMatchRegularExpression('/\b(Drush|Consolidation)\\\\/', $code, substr($path, strlen($root) + 1));
      $checked++;
    }
    foreach (['web_bot_auth.module', 'web_bot_auth.install', 'web_bot_auth.services.yml'] as $name) {
      if (is_file($root . '/' . $name)) {
        $this->assertDoesNotMatchRegularExpression('/\b(Drush|Consolidation)\\\\/', (string) file_get_contents($root . '/' . $name), $name);
      }
    }
    $this->assertGreaterThan(50, $checked);
  }

}
