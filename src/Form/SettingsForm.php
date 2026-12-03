<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Form;

use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\ConfigTarget;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Url;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;

/**
 * Configures Web Bot Auth verification.
 *
 * Every element writes through #config_target, so the configuration schema's
 * constraints validate the input; only cross-field rules are checked here.
 */
final class SettingsForm extends ConfigFormBase {

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'web_bot_auth_settings';
  }

  /**
   * {@inheritdoc}
   *
   * @return list<string>
   *   The configuration names.
   */
  protected function getEditableConfigNames(): array {
    return ['web_bot_auth.settings'];
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    // Callables are strings, not closures, so the form stays serializable.
    $int = [self::class, 'toInteger'];
    $float = [self::class, 'toFloat'];
    $bool = [self::class, 'toBoolean'];

    $form['verification'] = [
      '#type' => 'details',
      '#title' => $this->t('Verification'),
      '#open' => TRUE,
    ];
    $form['verification']['enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Verify Web Bot Auth signatures'),
      '#description' => $this->t("When off, signed requests are treated like any other request, and the check for requests using a known agent's User-Agent is off too."),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'enabled', toConfig: $bool),
    ];
    $form['verification']['clock_skew'] = [
      '#type' => 'number',
      '#title' => $this->t('Allowed clock difference'),
      '#field_suffix' => $this->t('seconds'),
      '#min' => 0,
      '#max' => 600,
      '#description' => $this->t("How far the signature's created and expires times may be off from this server's clock."),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'clock_skew', toConfig: $int),
    ];
    $form['verification']['max_validity'] = [
      '#type' => 'number',
      '#title' => $this->t('Longest signature lifetime accepted'),
      '#field_suffix' => $this->t('seconds'),
      '#min' => 0,
      '#max' => 604800,
      '#description' => $this->t('Signatures valid for longer than this are rejected. A captured signature can be replayed until it expires, so keep this short wherever verification grants something. The protocol allows at most 24 hours (86400 seconds); the default is one hour. 0 accepts any lifetime.'),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'max_validity', toConfig: $int),
    ];
    $form['verification']['replay_protection'] = [
      '#type' => 'radios',
      '#title' => $this->t('Replay protection'),
      '#options' => [
        'none' => $this->t('None: a signature may be reused until it expires'),
        'nonce' => $this->t('Reject a nonce used before (signatures without a nonce are still accepted)'),
        'nonce_required' => $this->t('Require a nonce, and reject one used before'),
      ],
      '#description' => $this->t("Nonces are checked for known agents' signatures, recording one row per verified signature until it expires. Agents not on the known agents list are identified but not protected against replay, so anyone publishing keys cannot fill the table."),
      '#config_target' => 'web_bot_auth.settings:replay_protection',
    ];
    $form['verification']['required_components'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Components every signature must cover'),
      '#rows' => 3,
      '#description' => $this->t('One per line, in addition to what the protocol requires (@authority or @target-uri, and the Signature-Agent member). The protocol minimum does not cover the method or path, so a captured signature verifies on any route until it expires; where verification grants access or flood exemptions, require <code>@method</code> and <code>@path</code>. Agents that sign only the minimum will then be invalid.'),
      '#config_target' => new ConfigTarget(
        'web_bot_auth.settings',
        'required_components',
        [self::class, 'linesFromList'],
        [self::class, 'componentsFromLines'],
      ),
    ];
    $form['verification']['allow_insecure_transport'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Consider signatures received over plain HTTP'),
      '#description' => $this->t('Only for development. A signature sent in the clear can be observed and replayed. Behind a TLS-terminating proxy, configure the reverse proxy settings in settings.php instead.'),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'allow_insecure_transport', toConfig: $bool),
    ];
    $form['verification']['allow_test_keys'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Accept published test keys'),
      '#description' => $this->t('Only for testing. The example keys in RFC 9421 and the Web Bot Auth drafts have public private keys, so anyone can sign with them.'),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'allow_test_keys', toConfig: $bool),
    ];

    $form['discovery'] = [
      '#type' => 'details',
      '#title' => $this->t('Key directories'),
      '#description' => $this->t('A signed request names the URL of its key directory. That URL comes from the client, so fetches are limited to public https addresses, never follow redirects, and are bounded in time, size and number.'),
    ];
    $form['discovery']['mode'] = [
      '#type' => 'radios',
      '#title' => $this->t('Fetch key directories for'),
      '#options' => [
        'any' => $this->t('Any agent'),
        'known' => $this->t('Only agents on the <a href=":agents">known agents</a> list', [':agents' => Url::fromRoute('entity.web_bot_auth_agent.collection')->toString()]),
      ],
      '#config_target' => 'web_bot_auth.settings:discovery.mode',
    ];
    $form['discovery']['require_proof'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Require a signed directory response'),
      '#description' => $this->t("Accept only keys whose directory response carries a valid signature by that key (the protocol's optional proof of possession). Not every agent signs its directory yet."),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'discovery.require_proof', toConfig: $bool),
    ];
    $numbers = [
      'timeout' => [$this->t('Fetch timeout'), $this->t('seconds'), 0.5, 10, 0.5, $float],
      'connect_timeout' => [$this->t('Connect timeout'), $this->t('seconds'), 0.5, 10, 0.5, $float],
      'max_bytes' => [$this->t('Largest directory'), $this->t('bytes'), 1024, 1048576, 1, $int],
      'max_keys' => [$this->t('Most keys per directory'), $this->t('keys'), 1, 256, 1, $int],
      'min_ttl' => [$this->t('Shortest cache time'), $this->t('seconds'), 60, 86400, 1, $int],
      'default_ttl' => [$this->t('Cache time when the directory gives none'), $this->t('seconds'), 60, 604800, 1, $int],
      'max_ttl' => [$this->t('Longest cache time'), $this->t('seconds'), 60, 604800, 1, $int],
      'stale_ttl' => [$this->t("Keep known agents' failing directories"), $this->t('seconds'), 0, 604800, 1, $int],
      'negative_ttl' => [$this->t('Wait after a failed fetch'), $this->t('seconds'), 1, 300, 1, $int],
      'client_fetch_limit' => [$this->t('Fetches per client address'), $this->t('per window'), 1, 1000, 1, $int],
      'global_fetch_limit' => [$this->t('Fetches for the whole site'), $this->t('per window'), 1, 10000, 1, $int],
      'fetch_window' => [$this->t('Fetch limit window'), $this->t('seconds'), 1, 3600, 1, $int],
    ];
    foreach ($numbers as $key => [$title, $suffix, $min, $max, $step, $cast]) {
      $form['discovery'][$key] = [
        '#type' => 'number',
        '#title' => $title,
        '#field_suffix' => $suffix,
        '#min' => $min,
        '#max' => $max,
        '#step' => $step,
        '#config_target' => new ConfigTarget('web_bot_auth.settings', 'discovery.' . $key, toConfig: $cast),
      ];
    }
    $form['discovery']['stale_ttl']['#description'] = $this->t("An agent's outage must not revoke its keys on every site at once, so a known agent's directory that fails to refresh stays usable this long. Directories of agents not on the known agents list are dropped once their cache lifetime ends, so that made-up ones cannot fill the cache.");
    $form['discovery']['min_ttl']['#description'] = $this->t('Applied even when a directory says "no-store", so that signed requests do not each cause a fetch.');
    $form['discovery']['timeout']['#description'] = $this->t("One deadline for the whole fetch: looking up the host, connecting and reading. A request starts at most one fetch and never waits for another request's, so this is the most verification can add to any request.");
    $form['discovery']['connect_timeout']['#description'] = $this->t('Also the limit for looking up the host.');
    $form['discovery']['client_fetch_limit']['#description'] = $this->t('Counted per client address (an IPv6 client per /64), and separately per known agent.');
    $form['discovery']['global_fetch_limit']['#description'] = $this->t('For directories not on the known agents list, which have their own counters, so that traffic naming made-up directories cannot use up the fetches known agents need.');

    $form['policy'] = [
      '#type' => 'details',
      '#title' => $this->t('Policy'),
      '#open' => TRUE,
      '#description' => $this->t('"Record" keeps the result for the traffic report, conditions and other modules. "Refuse" answers 403 Forbidden (400 Bad Request when the signature fields cannot be parsed) before the page cache. A signature whose key directory could not be fetched is never the reason for a refusal: that says nothing about the sender.'),
    ];
    $tagOrBlock = [
      'tag' => $this->t('Record'),
      'block' => $this->t('Refuse'),
    ];
    $form['policy']['invalid'] = [
      '#type' => 'radios',
      '#title' => $this->t('Requests with an invalid signature'),
      '#options' => $tagOrBlock,
      '#config_target' => 'web_bot_auth.settings:policy.invalid',
    ];
    $form['policy']['denied'] = [
      '#type' => 'radios',
      '#title' => $this->t('Requests verified as a denied agent'),
      '#options' => $tagOrBlock,
      '#description' => $this->t('Applies once a signature has verified. When any agent may be verified, a denied agent can still sign as a different agent of its own making; the deny list identifies, it cannot exclude.'),
      '#config_target' => 'web_bot_auth.settings:policy.denied',
    ];
    $form['policy']['unsigned_claims'] = [
      '#type' => 'radios',
      '#title' => $this->t("Requests using a known agent's User-Agent without its signature"),
      '#options' => ['off' => $this->t('Do not check')] + $tagOrBlock,
      '#description' => $this->t("Uses the User-Agent strings listed on each allowed known agent. A request counts as an impostor when it carries no signature from that agent, or only signatures that are invalid, whatever the setting for invalid signatures. A signature from the agent that could not be checked yet (its directory is unreachable) is given the benefit of the doubt. This is the only check made on unsigned requests; it reads no configuration at request time."),
      '#config_target' => 'web_bot_auth.settings:policy.unsigned_claims',
    ];
    $form['policy']['flood_exempt_events'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Flood events verified agents may bypass'),
      '#rows' => 3,
      '#description' => $this->t('One flood event name per line. Requests verified as a known agent marked "exempt" pass these flood checks. Leave login and password events (such as <code>user.failed_login_ip</code>) off this list. Anyone who sees one of that agent\'s signed requests can reuse it until it expires, so require <code>@method</code> and <code>@path</code> above.'),
      '#config_target' => new ConfigTarget(
        'web_bot_auth.settings',
        'flood_exempt_events',
        [self::class, 'linesFromList'],
        [self::class, 'listFromLines'],
      ),
    ];

    $form['reporting'] = [
      '#type' => 'details',
      '#title' => $this->t('Logging and report'),
      '#open' => TRUE,
    ];
    $form['reporting']['logging'] = [
      '#type' => 'radios',
      '#title' => $this->t('Log'),
      '#options' => [
        'off' => $this->t('Nothing'),
        'daily' => $this->t('The first failure of each kind per day'),
        'all' => $this->t('Every signed request (for troubleshooting)'),
      ],
      '#description' => $this->t('Log entries name the agent and the reason, never the client address or User-Agent.'),
      '#config_target' => 'web_bot_auth.settings:logging',
    ];
    $form['reporting']['traffic_report'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Count signed traffic for the <a href=":report">traffic report</a>', [':report' => Url::fromRoute('web_bot_auth.report')->toString()]),
      '#description' => $this->t('Daily totals per agent and outcome, written after the response is sent. No addresses are stored.'),
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'traffic_report', toConfig: $bool),
    ];
    $form['reporting']['traffic_retention'] = [
      '#type' => 'number',
      '#title' => $this->t('Keep daily totals for'),
      '#field_suffix' => $this->t('days'),
      '#min' => 1,
      '#max' => 3650,
      '#config_target' => new ConfigTarget('web_bot_auth.settings', 'traffic_retention', toConfig: $int),
      '#states' => [
        'visible' => [
          ':input[name="traffic_report"]' => ['checked' => TRUE],
        ],
      ],
    ];

    return parent::buildForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    parent::validateForm($form, $form_state);
    $min = (int) $form_state->getValue('min_ttl');
    $default = (int) $form_state->getValue('default_ttl');
    $max = (int) $form_state->getValue('max_ttl');
    if ($min > $max) {
      $form_state->setErrorByName('min_ttl', $this->t('The shortest cache time cannot be longer than the longest.'));
    }
    if ($default < $min || $default > $max) {
      $form_state->setErrorByName('default_ttl', $this->t('The default cache time must lie between the shortest and the longest.'));
    }
    if ((float) $form_state->getValue('connect_timeout') > (float) $form_state->getValue('timeout')) {
      $form_state->setErrorByName('connect_timeout', $this->t('The connect timeout cannot be longer than the fetch timeout.'));
    }
    foreach (self::componentsFromLines($form_state->getValue('required_components')) as $component) {
      // Signatures could never cover it, so every request would fail.
      if (!SignatureBaseBuilder::isRequestComponentName($component)) {
        $form_state->setErrorByName('required_components', $this->t('A request signature cannot cover @component. Use derived components such as <code>@method</code> and <code>@path</code>, or header names such as <code>content-digest</code>.', ['@component' => $component]));
      }
    }
    if ((int) $form_state->getValue('max_validity') === 0 && $form_state->getValue('replay_protection') !== 'none') {
      // Nonces must be kept until their signatures expire, which an
      // unlimited lifetime never does (draft appendix C.6).
      $form_state->setErrorByName('max_validity', $this->t('Nonce checks need a longest signature lifetime: nonces are kept until their signatures expire.'));
    }
  }

  /**
   * Casts a submitted number to an integer.
   */
  public static function toInteger(mixed $value): int {
    return is_numeric($value) ? (int) $value : 0;
  }

  /**
   * Casts a submitted number to a float.
   */
  public static function toFloat(mixed $value): float {
    return is_numeric($value) ? (float) $value : 0.0;
  }

  /**
   * Casts a submitted checkbox to a boolean.
   */
  public static function toBoolean(mixed $value): bool {
    return (bool) $value;
  }

  /**
   * Turns a list from configuration into one item per line.
   *
   * @param mixed $value
   *   The configuration value.
   */
  public static function linesFromList(mixed $value): string {
    return implode("\n", array_filter((array) $value, 'is_string'));
  }

  /**
   * Turns one component name per line into a list for configuration.
   *
   * @param mixed $value
   *   The submitted text.
   *
   * @return list<string>
   *   The names in lowercase, without blanks or duplicates.
   */
  public static function componentsFromLines(mixed $value): array {
    // Component names are lowercase in signatures (RFC 9421 section 2.1).
    return array_values(array_unique(array_map('strtolower', self::listFromLines($value))));
  }

  /**
   * Turns one item per line into a list for configuration.
   *
   * @param mixed $value
   *   The submitted text.
   *
   * @return list<string>
   *   The non-empty lines, trimmed and without duplicates.
   */
  public static function listFromLines(mixed $value): array {
    $lines = array_map('trim', preg_split('/\R/', (string) $value) ?: []);
    return array_values(array_unique(array_filter($lines, static fn (string $line): bool => $line !== '')));
  }

}
