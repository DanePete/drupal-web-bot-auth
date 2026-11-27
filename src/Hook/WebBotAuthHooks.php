<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Hook;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Routing\RouteProviderInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\HostResolverInterface;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drupal\web_bot_auth\Entity\KnownAgentInterface;
use Drupal\web_bot_auth\Traffic\TrafficRecorder;
use Drupal\web_bot_auth\Traffic\TrafficReport;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\ReplayGuard;
use Drupal\web_bot_auth\VerifierSettings;

/**
 * Hook implementations for Web Bot Auth.
 */
final class WebBotAuthHooks {

  use StringTranslationTrait;

  /**
   * Most known agents' directories refreshed per cron run.
   */
  private const WARM_PER_RUN = 5;

  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly TrafficRecorder $trafficRecorder,
    private readonly TrafficReport $trafficReport,
    private readonly ReplayGuard $replayGuard,
    private readonly Settings $settings,
    private readonly HostResolverInterface $resolver,
    private readonly RouteProviderInterface $routeProvider,
    private readonly KeyDirectoryRepository $directories,
    private readonly EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    if ($route_name !== 'help.page.web_bot_auth') {
      return NULL;
    }
    $output = '<h2>' . $this->t('About') . '</h2>';
    $output .= '<p>' . $this->t('Web Bot Auth verifies requests from AI agents and bots that sign them with HTTP Message Signatures (RFC 9421), as profiled by the IETF Web Bot Auth working group. A signed request names the URL of its key directory in a Signature-Agent header; the site fetches that directory (once, then from cache), checks the signature, and records the agent as verified, invalid or unverified. Nothing is sent to a third-party service.') . '</p>';
    $output .= '<h2>' . $this->t('Uses') . '</h2>';
    $output .= '<dl>';
    $output .= '<dt>' . $this->t('Knowing which agents visit') . '</dt>';
    $output .= '<dd>' . $this->t('The <a href=":report">Web Bot Auth traffic report</a> counts verified, invalid and unverified agent requests per day, without storing addresses.', [':report' => Url::fromRoute('web_bot_auth.report')->toString()]) . '</dd>';
    $output .= '<dt>' . $this->t('Allowing and denying agents') . '</dt>';
    $output .= '<dd>' . $this->t('<a href=":agents">Known agents</a> lists agents by their identifier. Allowed agents can be exempted from rate limits and selected in conditions; denied agents are refused. A known agent can also list the User-Agent strings it sends, so requests that claim that User-Agent without its signature can be tagged or blocked.', [':agents' => Url::fromRoute('entity.web_bot_auth_agent.collection')->toString()]) . '</dd>';
    $output .= '<dt>' . $this->t('Using the result') . '</dt>';
    $output .= '<dd>' . $this->t('Use the "Verified agent (Web Bot Auth)" condition (for example in block visibility), the <code>_web_bot_auth_agent</code> route requirement, or the <code>web_bot_auth.agent_context</code> service in code. Pages that vary by agent are kept out of the anonymous page cache automatically when they carry the <code>web_bot_auth_agent</code> cache context.') . '</dd>';
    $output .= '<dd>' . $this->t('A verified signature identifies an agent; it does not make it trustworthy. Anyone can publish keys on a domain they own, so the condition and the route requirement match known agents unless "any verified agent" is chosen explicitly. The minimum signature does not cover the method or path, so a captured one can be replayed to any route until it expires: where verification grants something, require <code>@method</code> and <code>@path</code> and keep nonce checks on.') . '</dd>';
    $output .= '<dt>' . $this->t('Checking an agent') . '</dt>';
    $output .= '<dd>' . $this->t("The <a href=\":check\">directory check</a> fetches an agent's key directory and shows its keys, so you can see what a signed request would be verified against.", [':check' => Url::fromRoute('web_bot_auth.directory_check')->toString()]) . '</dd>';
    $output .= '</dl>';
    $output .= '<p>' . $this->t('Configure verification on the <a href=":settings">Web Bot Auth settings</a> page. The README describes the protocol versions implemented and how rate limiters can use the result.', [':settings' => Url::fromRoute('web_bot_auth.settings')->toString()]) . '</p>';
    return $output;
  }

  /**
   * Implements hook_cron().
   */
  #[Hook('cron')]
  public function cron(): void {
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    $this->trafficRecorder->purge($settings->trafficRetention);
    $this->replayGuard->garbageCollect($settings->clockSkew);
    if (!$settings->enabled) {
      return;
    }
    // Known agents' directories are fetched ahead of their requests, so a
    // deploy that clears every cache does not leave them unverified until
    // a request gets to fetch again.
    $targets = [];
    $agents = $this->entityTypeManager->getStorage('web_bot_auth_agent')->loadByProperties([
      'status' => TRUE,
      'trust' => KnownAgentInterface::TRUST_ALLOW,
    ]);
    foreach ($agents as $agent) {
      assert($agent instanceof KnownAgentInterface);
      try {
        $targets[] = DiscoveryTarget::fromMemberValue($agent->getIdentifier());
      }
      catch (InvalidAgentUrlException) {
        // The form and schema keep this from happening; skip it if it does.
      }
    }
    $this->directories->warm($targets, self::WARM_PER_RUN);
  }

  /**
   * Implements hook_runtime_requirements().
   *
   * @return array<string, array<string, mixed>>
   *   The requirements.
   */
  #[Hook('runtime_requirements')]
  public function runtimeRequirements(): array {
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    $requirements = [];
    $title = $this->t('Web Bot Auth');

    $missing = array_values(array_filter(['sodium', 'openssl', 'curl'], static fn (string $extension): bool => !extension_loaded($extension)));
    if ($missing !== []) {
      $requirements['web_bot_auth_extensions'] = [
        'title' => $title,
        'value' => $this->t('Missing PHP extensions'),
        'description' => $this->t('Signatures cannot be verified without these PHP extensions: @extensions.', ['@extensions' => implode(', ', $missing)]),
        'severity' => RequirementSeverity::Error,
      ];
    }

    $warnings = [];
    if (!$settings->enabled) {
      $warnings[] = $this->t('Signature verification is switched off.');
    }
    if ($this->settings->get('trusted_host_patterns', []) === []) {
      $warnings[] = $this->t('No trusted host patterns are set, so a signature made for another host name this site answers to would verify here. Set <code>@setting</code> in settings.php.', ['@setting' => "\$settings['trusted_host_patterns']"]);
    }
    if ($settings->allowTestKeys) {
      $warnings[] = $this->t('Published test keys are accepted. Anyone can sign with them; turn this off outside testing.');
    }
    if ($settings->allowInsecureTransport) {
      $warnings[] = $this->t('Signatures received over plain HTTP are considered, so they could have been observed and replayed.');
    }
    if ($this->settings->get('web_bot_auth_allowed_ip_ranges', []) !== []) {
      $warnings[] = $this->t('settings.php allows key directories on non-public addresses (<code>web_bot_auth_allowed_ip_ranges</code>).');
    }
    $proxy = $this->settings->get('http_client_config', [])['proxy'] ?? NULL;
    if ((is_string($proxy) && $proxy !== '') || (is_array($proxy) && !empty($proxy['https']))) {
      $warnings[] = $this->t('Outbound requests go through a proxy (<code>http_client_config</code>), which resolves key directory hosts itself, so connections cannot be tied to the addresses this module checked. Make sure the proxy refuses private addresses.');
    }
    if (!$this->resolver->isBounded()) {
      $warnings[] = $this->t('No nameserver was found in /etc/resolv.conf or in <code>@setting</code>, so key directory hosts are looked up through the system resolver, which has no time limit: a slow nameserver can hold a PHP worker for many seconds. List your resolvers in settings.php.', ['@setting' => "\$settings['web_bot_auth_resolvers']"]);
    }
    if ($this->grantsSomething($settings) && array_diff(['@method', '@path'], $settings->requiredComponents) !== []) {
      $warnings[] = $this->t('Verified agents are granted access by a route requirement or exempted from flood limits, but signatures need not cover the method and path. A captured signature can then be replayed to any route until it expires. Require <code>@method</code> and <code>@path</code>, keep nonce checks on, and keep the longest signature lifetime short.');
    }
    if ($settings->maxValidity === 0 && $settings->replayProtection !== 'none') {
      $warnings[] = $this->t('Signature lifetimes are unlimited, so nonces are only remembered for @hours hours: a signature can be replayed after that.', ['@hours' => 24]);
    }
    if ($settings->trafficReport && $this->trafficReport->count(7, 'invalid', Reason::InsecureTransport->value) > 0) {
      $warnings[] = $this->t('Signed requests reached this site over plain HTTP in the last week and were refused. If the site is behind a TLS-terminating proxy, configure the reverse proxy settings in settings.php so Drupal sees the original scheme.');
    }

    $requirements['web_bot_auth'] = [
      'title' => $title,
      'value' => $settings->enabled ? $this->t('Verifying signed agents') : $this->t('Disabled'),
      'description' => $warnings === []
        ? $this->t('Signed agent requests are verified locally. See the <a href=":report">traffic report</a>.', [':report' => Url::fromRoute('web_bot_auth.report')->toString()])
        : ['#theme' => 'item_list', '#items' => $warnings],
      'severity' => $warnings === [] ? RequirementSeverity::OK : RequirementSeverity::Warning,
    ];

    if ($settings->trafficReport) {
      $failures = 0;
      foreach ($this->trafficReport->byReason(1) as $row) {
        if (Reason::tryFrom($row['reason'])?->isDiscoveryFailure()) {
          $failures += $row['requests'];
        }
      }
      if ($failures > 0) {
        $requirements['web_bot_auth_discovery'] = [
          'title' => $this->t('Web Bot Auth key directories'),
          'value' => $this->formatPlural($failures, '1 request could not be verified today', '@count requests could not be verified today'),
          'description' => $this->t('Key directories could not be fetched for these requests; they were treated as unverified, not as forged. The <a href=":report">traffic report</a> lists the reasons.', [':report' => Url::fromRoute('web_bot_auth.report')->toString()]),
          'severity' => RequirementSeverity::Info,
        ];
      }
    }
    return $requirements;
  }

  /**
   * Whether verification grants anything a replayed signature could reuse.
   */
  private function grantsSomething(VerifierSettings $settings): bool {
    if ($settings->floodExemptEvents !== []) {
      return TRUE;
    }
    foreach ($this->routeProvider->getAllRoutes() as $route) {
      if ($route->hasRequirement('_web_bot_auth_agent')) {
        return TRUE;
      }
    }
    return FALSE;
  }

}
