<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Functional;

use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\Form\DirectoryCheckForm;
use Drupal\web_bot_auth\Form\KnownAgentForm;
use Drupal\web_bot_auth\Form\SettingsForm;
use Drupal\web_bot_auth\KnownAgentListBuilder;
use Drupal\web_bot_auth_test\FakeDirectoryServer;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the admin pages: access, the forms and the directory check.
 */
#[Group('web_bot_auth')]
#[CoversClass(SettingsForm::class)]
#[CoversClass(KnownAgentForm::class)]
#[CoversClass(KnownAgentListBuilder::class)]
#[CoversClass(DirectoryCheckForm::class)]
#[RunTestsInSeparateProcesses]
final class AdminUiTest extends WebBotAuthBrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['block'];

  /**
   * Admin paths and the permission each needs.
   */
  private const PATHS = [
    '/admin/config/services/web-bot-auth' => 'administer web bot auth',
    '/admin/config/services/web-bot-auth/agents' => 'administer web bot auth',
    '/admin/config/services/web-bot-auth/agents/add' => 'administer web bot auth',
    '/admin/config/services/web-bot-auth/check' => 'administer web bot auth',
    '/admin/reports/web-bot-auth' => 'view web bot auth report',
  ];

  /**
   * Every route denies anonymous users and users without the permission.
   */
  public function testRouteAccess(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    $paths = self::PATHS + [
      '/admin/config/services/web-bot-auth/agents/acme' => 'administer web bot auth',
      '/admin/config/services/web-bot-auth/agents/acme/delete' => 'administer web bot auth',
    ];
    foreach (array_keys($paths) as $path) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals(403);
    }

    $this->drupalLogin($this->drupalCreateUser(['view web bot auth report']));
    foreach ($paths as $path => $permission) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals($permission === 'view web bot auth report' ? 200 : 403);
    }

    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth']));
    foreach ($paths as $path => $permission) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals($permission === 'administer web bot auth' ? 200 : 403);
    }
  }

  /**
   * Every screen works in each core admin theme, in both text directions.
   */
  public function testAdminThemes(): void {
    $this->container->get('module_installer')->install(['language']);
    $this->rebuildContainer();
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    $this->drupalLogin($this->drupalCreateUser([
      'administer web bot auth',
      'view web bot auth report',
      'view the administration theme',
    ]));
    $paths = [...array_keys(self::PATHS), '/admin/config/services/web-bot-auth/agents/acme'];
    // Each core admin theme present: Claro is not in Drupal 12, where
    // Default Admin replaces it.
    $themes = array_values(array_intersect(['claro', 'default_admin'], array_keys($this->container->get('extension.list.theme')->getList())));
    $this->assertNotEmpty($themes);
    $this->container->get('theme_installer')->install($themes);
    $this->container->get('entity_type.manager')->getStorage('configurable_language')->create([
      'id' => 'ar',
      'label' => 'Arabic',
      'direction' => 'rtl',
    ])->save();
    foreach ($themes as $theme) {
      $this->config('system.theme')->set('admin', $theme)->save();
      foreach (['en' => 'ltr', 'ar' => 'rtl'] as $langcode => $direction) {
        $this->config('system.site')->set('default_langcode', $langcode)->save();
        foreach ($paths as $path) {
          $this->drupalGet($path);
          $this->assertSession()->statusCodeEquals(200);
          $this->assertSession()->elementAttributeContains('css', 'html', 'dir', $direction);
          // Stylesheets load from the theme, directly or as an aggregate.
          $this->assertMatchesRegularExpression('@/themes/' . $theme . '/|[?&]theme=' . $theme . '\b@', $this->getSession()->getPage()->getContent());
        }
        // Identifiers and thumbprints keep their order on right-to-left pages.
        $this->drupalGet('/admin/config/services/web-bot-auth/agents');
        $this->assertSession()->elementTextContains('css', 'code[dir="ltr"]', 'https://acme.example');
        $this->drupalGet('/admin/config/services/web-bot-auth/check');
        $this->submitForm(['url' => 'https://agent.example'], 'Fetch directory');
        $this->assertSession()->elementTextContains('css', 'code[dir="ltr"]', $this->agentKey['thumbprint']);
      }
    }
  }

  /**
   * The settings form saves through the schema and checks related fields.
   */
  public function testSettingsForm(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth', 'access administration pages']));
    $this->drupalGet('/admin/config/services/web-bot-auth');
    $this->assertSession()->fieldValueEquals('clock_skew', '60');

    $this->submitForm([
      'clock_skew' => '30',
      'max_validity' => '600',
      'replay_protection' => 'nonce_required',
      'required_components' => "@method\n\n@path\n@method",
      'mode' => 'known',
      'max_bytes' => '20000',
      'invalid' => 'block',
      'unsigned_claims' => 'off',
      'flood_exempt_events' => "crawler.limit\r\nsearch.limit",
      'logging' => 'all',
      'traffic_report' => FALSE,
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('The configuration options have been saved.');
    $config = $this->config('web_bot_auth.settings');
    $this->assertSame(30, $config->get('clock_skew'));
    $this->assertSame(600, $config->get('max_validity'));
    $this->assertSame('nonce_required', $config->get('replay_protection'));
    $this->assertSame(['@method', '@path'], $config->get('required_components'));
    $this->assertSame('known', $config->get('discovery.mode'));
    $this->assertSame(20000, $config->get('discovery.max_bytes'));
    $this->assertSame('block', $config->get('policy.invalid'));
    $this->assertSame(['crawler.limit', 'search.limit'], $config->get('flood_exempt_events'));
    $this->assertFalse($config->get('traffic_report'));

    // Cross-field and schema validation.
    $this->submitForm(['min_ttl' => '7200', 'max_ttl' => '3600', 'default_ttl' => '3600'], 'Save configuration');
    $this->assertSession()->pageTextContains('The shortest cache time cannot be longer than the longest.');
    $this->submitForm(['min_ttl' => '300', 'connect_timeout' => '5', 'timeout' => '2'], 'Save configuration');
    $this->assertSession()->pageTextContains('The connect timeout cannot be longer than the fetch timeout.');
    // Nonces are kept until their signatures expire: never, without a limit.
    $this->submitForm(['connect_timeout' => '2', 'max_validity' => '0', 'replay_protection' => 'nonce'], 'Save configuration');
    $this->assertSession()->pageTextContains('Nonce checks need a longest signature lifetime');
    $this->submitForm(['connect_timeout' => '1', 'flood_exempt_events' => 'not a valid name!'], 'Save configuration');
    $this->assertSession()->pageTextContains('A flood event name contains only letters');
    $this->assertSame(['crawler.limit', 'search.limit'], $this->config('web_bot_auth.settings')->get('flood_exempt_events'));

    // A component no request signature can cover would fail every request.
    $valid = ['flood_exempt_events' => "crawler.limit\nsearch.limit", 'max_validity' => '600'];
    $this->submitForm($valid + ['required_components' => "@method\n@nonsense"], 'Save configuration');
    $this->assertSession()->pageTextContains('A request signature cannot cover @nonsense.');
    $this->submitForm($valid + ['required_components' => '@status'], 'Save configuration');
    $this->assertSession()->pageTextContains('A request signature cannot cover @status.');
    $this->assertSame(['@method', '@path'], $this->config('web_bot_auth.settings')->get('required_components'));
    // Names are stored in lowercase, as signatures carry them.
    $this->submitForm($valid + ['required_components' => "@Method\nContent-Digest"], 'Save configuration');
    $this->assertSession()->pageTextContains('The configuration options have been saved.');
    $this->assertSame(['@method', 'content-digest'], $this->config('web_bot_auth.settings')->get('required_components'));
  }

  /**
   * Known agents can be added, listed, edited and deleted.
   */
  public function testKnownAgents(): void {
    $this->drupalPlaceBlock('local_actions_block');
    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth']));
    $this->drupalGet('/admin/config/services/web-bot-auth/agents');
    $this->assertSession()->pageTextContains('No known agents yet.');
    $this->clickLink('Add known agent');
    $this->submitForm([
      'label' => 'Acme crawler',
      'id' => 'acme',
      'identifier' => 'https://ACME.example',
      'trust' => 'allow',
      'user_agent_patterns' => "AcmeBot/\n\nacme-crawler",
      'exempt_flood' => TRUE,
    ], 'Save');
    $this->assertSession()->pageTextContains('Added known agent Acme crawler.');
    $this->assertSession()->pageTextContains('https://acme.example/.well-known/http-message-signatures-directory');
    $agent = KnownAgent::load('acme');
    $this->assertInstanceOf(KnownAgent::class, $agent);
    $this->assertSame(['AcmeBot/', 'acme-crawler'], $agent->getUserAgentPatterns());
    $this->assertTrue($agent->isFloodExempt());

    // The same agent cannot be added twice, and bad URLs are explained.
    $this->drupalGet('/admin/config/services/web-bot-auth/agents/add');
    $this->submitForm(['label' => 'Again', 'id' => 'again', 'identifier' => 'https://acme.example/'], 'Save');
    $this->assertSession()->pageTextContains('Another known agent already has this identifier.');
    $this->submitForm(['label' => 'Again', 'id' => 'again', 'identifier' => 'https://intranet/'], 'Save');
    $this->assertSession()->pageTextContains('The identifier is not usable');
    // Keys are never fetched from private or reserved addresses.
    $this->submitForm(['label' => 'Again', 'id' => 'again', 'identifier' => 'https://127.0.0.1'], 'Save');
    $this->assertSession()->pageTextContains('The identifier points to a private or reserved address');
    $this->submitForm(['label' => 'Again', 'id' => 'again', 'identifier' => 'https://[fd00::1]'], 'Save');
    $this->assertSession()->pageTextContains('The identifier points to a private or reserved address');
    $this->submitForm([
      'label' => 'Again',
      'id' => 'again',
      'identifier' => 'https://b.example',
      'user_agent_patterns' => 'bot',
    ], 'Save');
    $this->assertSession()->pageTextContains('Each User-Agent string must be 6 to 128 characters long.');
    // A pattern ordinary browsers send would turn them all into impostors.
    $this->submitForm([
      'label' => 'Again',
      'id' => 'again',
      'identifier' => 'https://c.example',
      'user_agent_patterns' => 'Mozilla/5.0',
    ], 'Save');
    $this->assertSession()->pageTextContains('also appears in ordinary browser or crawler User-Agents');
    // Patterns are plain text: a wildcard would never match anything.
    $this->submitForm([
      'label' => 'Again',
      'id' => 'again',
      'identifier' => 'https://d.example',
      'user_agent_patterns' => 'NorthwindBot/*',
    ], 'Save');
    $this->assertSession()->pageTextContains('User-Agent strings are matched as plain text, so "*" is not a wildcard: enter NorthwindBot/ instead.');

    $this->drupalGet('/admin/config/services/web-bot-auth/agents/acme');
    $this->submitForm(['trust' => 'deny'], 'Save');
    $this->assertSession()->pageTextContains('Saved known agent Acme crawler.');
    $this->assertSession()->pageTextContains('Denied');

    $this->drupalGet('/admin/config/services/web-bot-auth/agents/acme/delete');
    $this->submitForm([], 'Delete');
    $this->assertNull(KnownAgent::load('acme'));
  }

  /**
   * The directory check shows what an agent publishes, or why not.
   */
  public function testDirectoryCheck(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer web bot auth']));
    $this->drupalGet('/admin/config/services/web-bot-auth/check');
    $this->submitForm(['url' => 'https://agent.example'], 'Fetch directory');
    $this->assertSession()->pageTextContains('Agent identifier: https://agent.example/.well-known/http-message-signatures-directory');
    $this->assertSession()->elementTextContains('css', 'table caption', 'Keys in the directory');
    $this->assertSession()->pageTextContains($this->agentKey['thumbprint']);
    $this->assertSession()->pageTextContains('Usable');

    // A key valid from a date, with no end, says so rather than "… to …".
    // 31 March 2025, 19:00 UTC.
    $from = 1743447600;
    $this->serveDirectory('https://dated.example/.well-known/http-message-signatures-directory', $this->jwks([$this->agentKey['jwk'] + ['nbf' => $from]]));
    $this->submitForm(['url' => 'https://dated.example'], 'Fetch directory');
    $this->assertSession()->pageTextContains('From ' . $this->container->get('date.formatter')->format($from, 'short'));
    $this->assertSession()->pageTextNotContains(' to …');

    $this->submitForm(['url' => 'https://missing.example'], 'Fetch directory');
    $this->assertSession()->pageTextContains('could not be used: Directory returned an error status (http_status)');

    $this->submitForm(['url' => 'http://agent.example'], 'Fetch directory');
    $this->assertSession()->pageTextContains('This URL cannot be a key directory: The agent URL must use https.');

    $before = count(FakeDirectoryServer::requests($this->container->get('state')));
    $this->submitForm([], 'Clear all cached directories');
    $this->assertSession()->pageTextContains('Cached key directories were cleared.');
    $this->assertCount($before, FakeDirectoryServer::requests($this->container->get('state')), 'Clearing fetches nothing.');
  }

  /**
   * The help page and the status report.
   */
  public function testHelpAndStatus(): void {
    $this->container->get('module_installer')->install(['help']);
    $this->drupalLogin($this->drupalCreateUser([
      'access help pages',
      'administer site configuration',
      'administer web bot auth',
      'view web bot auth report',
    ]));
    $this->drupalGet('/admin/help/web_bot_auth');
    $this->assertSession()->pageTextContains('HTTP Message Signatures (RFC 9421)');
    $this->assertSession()->linkExists('Web Bot Auth traffic report');
    $this->drupalGet('/admin/reports/status');
    $this->assertSession()->pageTextContains('Web Bot Auth');
    $this->assertSession()->pageTextContains('settings.php allows key directories on non-public addresses');
    // The test module has a route with the "_web_bot_auth_agent" requirement,
    // and signatures need not cover the method and path by default.
    $this->assertSession()->pageTextContains('A captured signature can then be replayed to any route until it expires.');
    $this->config('web_bot_auth.settings')->set('required_components', ['@method', '@path'])->save();
    $this->drupalGet('/admin/reports/status');
    $this->assertSession()->pageTextNotContains('A captured signature can then be replayed to any route until it expires.');
  }

}
