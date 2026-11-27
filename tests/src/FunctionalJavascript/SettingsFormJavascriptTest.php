<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\FunctionalJavascript;

use Drupal\FunctionalJavascriptTests\WebDriverTestBase;
use Drupal\web_bot_auth\Form\SettingsForm;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the settings form's client-side behavior.
 */
#[Group('web_bot_auth')]
#[CoversClass(SettingsForm::class)]
#[RunTestsInSeparateProcesses]
final class SettingsFormJavascriptTest extends WebDriverTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['web_bot_auth'];

  /**
   * {@inheritdoc}
   *
   * Stark exists in every core version; admin themes come and go (Claro is
   * not in Drupal 12), and AdminUiTest covers the ones present.
   */
  protected $defaultTheme = 'stark';

  /**
   * The retention field follows the traffic report checkbox.
   */
  public function testRetentionFollowsReport(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth']));
    $this->drupalGet('/admin/config/services/web-bot-auth');
    $page = $this->getSession()->getPage();
    $retention = $this->assertSession()->fieldExists('traffic_retention');
    $this->assertTrue($retention->isVisible());

    $page->uncheckField('traffic_report');
    // #states hides the field's wrapper; wait until the field has no box.
    $this->assertJsCondition('document.querySelector(\'[name="traffic_retention"]\').offsetParent === null');
    $this->assertFalse($retention->isVisible());

    $page->checkField('traffic_report');
    $this->assertNotNull($this->assertSession()->waitForElementVisible('css', '[name="traffic_retention"]'));

    // The key directory limits sit in a closed details element.
    $this->assertFalse($this->assertSession()->fieldExists('timeout')->isVisible());
    $this->assertSession()->elementExists('css', 'details[data-drupal-selector="edit-discovery"] > summary')->click();
    $this->assertNotNull($this->assertSession()->waitForElementVisible('css', '[name="timeout"]'));
    $this->submitForm(['traffic_retention' => '30'], 'Save configuration');
    $this->assertSession()->pageTextContains('The configuration options have been saved.');
    $this->assertSame(30, $this->config('web_bot_auth.settings')->get('traffic_retention'));
  }

}
