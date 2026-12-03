<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

use Drupal\Core\Cache\CacheableDependencyInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DrupalKernelInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Form\FormState;
use Drupal\Core\PageCache\ResponsePolicyInterface;
use Drupal\Core\Render\HtmlResponse;
use Drupal\Core\StringTranslation\TranslationInterface;
use Drupal\web_bot_auth\Access\VerifiedAgentAccessCheck;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\Cache\Context\AgentCacheContext;
use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\Event\RequestVerifiedEvent;
use Drupal\web_bot_auth\EventSubscriber\ConfigSubscriber;
use Drupal\web_bot_auth\Flood\AgentAwareFlood;
use Drupal\web_bot_auth\PageCache\DenyAgentVariedResponse;
use Drupal\web_bot_auth\Plugin\Condition\VerifiedAgent;
use Drupal\web_bot_auth\RequestPolicy;
use Drupal\web_bot_auth\Traffic\TrafficRecorder;
use Drupal\web_bot_auth\Traffic\TrafficReport;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\SignatureResult;
use Drupal\web_bot_auth\WebBotAuthServiceProvider;
use Drupal\web_bot_auth_test\FrozenTime;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Route;

/**
 * Tests how other code consumes the result: policy, caching, access, flood.
 */
#[Group('web_bot_auth')]
#[CoversClass(RequestPolicy::class)]
#[CoversClass(AgentCacheContext::class)]
#[CoversClass(VerifiedAgent::class)]
#[CoversClass(VerifiedAgentAccessCheck::class)]
#[CoversClass(AgentAwareFlood::class)]
#[CoversClass(DenyAgentVariedResponse::class)]
#[CoversClass(TrafficRecorder::class)]
#[CoversClass(TrafficReport::class)]
#[CoversClass(WebBotAuthServiceProvider::class)]
#[CoversClass(ConfigSubscriber::class)]
#[CoversClass(KnownAgent::class)]
#[RunTestsInSeparateProcesses]
final class IntegrationTest extends WebBotAuthKernelTestBase {

  /**
   * A verified result for a known agent.
   */
  private function verified(string $agent = 'https://acme.example/.well-known/http-message-signatures-directory', ?string $known = 'acme', bool $bound = FALSE): RequestVerification {
    return new RequestVerification([new SignatureResult('sig1', Reason::Verified, $agent, $agent, str_repeat('a', 43), domainBound: $bound, knownAgentId: $known)]);
  }

  /**
   * Attaches a verification result to the main request.
   */
  private function pushRequest(?RequestVerification $verification): void {
    $request = \Drupal::getContainer()->get('request_stack')->getMainRequest();
    $this->assertNotNull($request);
    $request->attributes->set(AgentContextInterface::ATTRIBUTE, $verification ?? RequestVerification::unsigned());
  }

  /**
   * The request policy: tag by default, refuse when configured.
   */
  public function testRequestPolicy(): void {
    $policy = \Drupal::getContainer()->get(RequestPolicy::class);
    $invalid = new RequestVerification([new SignatureResult('sig1', Reason::BadSignature)]);
    $unverified = new RequestVerification([new SignatureResult('sig1', Reason::DnsFailure)]);
    $denied = new RequestVerification([new SignatureResult('sig1', Reason::DeniedAgent)]);
    $request = Request::create('https://example.test/');

    $this->assertNull($policy->apply($request, $invalid), 'Invalid signatures are only recorded by default.');
    $this->assertSame(403, $policy->apply($request, $denied)?->getStatusCode(), 'Denied agents are refused by default.');

    $this->configure(['policy' => ['invalid' => 'block', 'denied' => 'tag', 'unsigned_claims' => 'tag']]);
    $refusal = $policy->apply($request, $invalid);
    $this->assertNotNull($refusal);
    $this->assertSame(403, $refusal->getStatusCode());
    $this->assertTrue($refusal->headers->hasCacheControlDirective('no-store'));
    $this->assertTrue($refusal->headers->hasCacheControlDirective('private'));
    $this->assertSame('sig1=("@authority" "signature-agent";key="sig1");created;expires;tag="web-bot-auth"', $refusal->headers->get('Accept-Signature'));
    $this->assertSame(400, $policy->apply($request, new RequestVerification([], Reason::MalformedHeaders))?->getStatusCode());
    $this->assertNull($policy->apply($request, $unverified), 'Unverified requests are never refused.');
    $this->assertNull($policy->apply($request, $denied));
    $this->assertNull($policy->apply($request, $this->verified()));
  }

  /**
   * A borrowed User-Agent is refused whatever else the request is signed as.
   */
  public function testImpostorPolicy(): void {
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => 'https://acme.example',
      'user_agent_patterns' => ['AcmeBot/'],
    ])->save();
    $this->configure(['policy' => ['invalid' => 'tag', 'denied' => 'block', 'unsigned_claims' => 'block']]);
    $this->rebuildContainerForClaims();
    $policy = \Drupal::getContainer()->get(RequestPolicy::class);
    $request = Request::create('https://example.test/');

    $this->assertSame(403, $policy->apply($request, RequestVerification::unsigned()->withImpostor('acme'))?->getStatusCode());
    // Anyone can publish keys and sign as an agent of their own making. That
    // signature verifies, and it is not the signature of the agent whose
    // User-Agent the request sends.
    $signedAsAnother = $this->verified('https://made-up.example/jwks', NULL)->withImpostor('acme');
    $this->assertTrue($signedAsAnother->isVerified());
    $refusal = $policy->apply($request, $signedAsAnother);
    $this->assertNotNull($refusal);
    $this->assertSame(403, $refusal->getStatusCode());
    $this->assertStringContainsString('reserved for an agent that signs its requests', (string) $refusal->getContent());
    // The agent itself passes.
    $this->assertNull($policy->apply($request, $this->verified()));

    // "Record" refuses nobody.
    $this->configure(['policy' => ['invalid' => 'tag', 'denied' => 'block', 'unsigned_claims' => 'tag']]);
    $this->rebuildContainerForClaims();
    $this->assertNull(\Drupal::getContainer()->get(RequestPolicy::class)->apply($request, $signedAsAnother));
  }

  /**
   * A refusal is a refusal even when its message cannot be translated.
   *
   * The policy runs in a middleware, earlier than translators expect to be
   * asked; whatever one of them throws, the request is still refused.
   */
  public function testRefusalSurvivesTranslationFailure(): void {
    $translation = $this->createStub(TranslationInterface::class);
    $translation->method('translateString')->willThrowException(new \LogicException('No translation this early.'));
    $container = \Drupal::getContainer();
    $policy = new RequestPolicy(
      $container->get('config.factory'),
      $container->get('event_dispatcher'),
      $container->get(ClaimMatcher::class),
      $translation,
      $container->get('request_stack'),
    );
    $denied = new RequestVerification([new SignatureResult('sig1', Reason::DeniedAgent)]);
    $refusal = $policy->apply(Request::create('https://example.test/'), $denied);
    $this->assertNotNull($refusal);
    $this->assertSame(403, $refusal->getStatusCode());
    $this->assertSame("Requests from this agent are not accepted.\n", $refusal->getContent());
  }

  /**
   * Subscribers can end a request through the event.
   */
  public function testEventCanRespond(): void {
    \Drupal::getContainer()->get('event_dispatcher')->addListener(RequestVerifiedEvent::class, static function (RequestVerifiedEvent $event): void {
      if (!$event->verification->isVerified()) {
        $event->setResponse(new HtmlResponse('Agents must sign', 401));
      }
    });
    $policy = \Drupal::getContainer()->get(RequestPolicy::class);
    $this->assertSame(401, $policy->apply(Request::create('/'), new RequestVerification([new SignatureResult('sig1', Reason::Expired)]))?->getStatusCode());
    $this->assertNull($policy->apply(Request::create('/'), $this->verified()));
  }

  /**
   * The cache context separates verified agents from everyone else.
   */
  public function testCacheContext(): void {
    $context = \Drupal::getContainer()->get('cache_context.web_bot_auth_agent');
    $this->pushRequest(NULL);
    $this->assertSame('none', $context->getContext());
    $this->pushRequest(new RequestVerification([new SignatureResult('sig1', Reason::BadSignature, NULL, 'https://acme.example/jwks')]));
    $this->assertSame('none', $context->getContext(), 'Failed claims share the unsigned variation.');
    $this->pushRequest($this->verified());
    $acme = $context->getContext();
    $this->pushRequest($this->verified(bound: TRUE));
    $bound = $context->getContext();
    $this->pushRequest($this->verified('https://other.example/jwks', NULL));
    $other = $context->getContext();
    $this->assertCount(3, array_unique([$acme, $bound, $other]));
    $this->assertStringStartsWith('agent:', $acme);
  }

  /**
   * Responses that vary by agent never reach the anonymous page cache.
   */
  public function testPageCachePolicy(): void {
    $policy = new DenyAgentVariedResponse();
    $plain = new HtmlResponse('page');
    $plain->addCacheableDependency((new CacheableMetadata())->setCacheContexts(['url.path']));
    $varied = new HtmlResponse('page');
    $varied->addCacheableDependency((new CacheableMetadata())->setCacheContexts([AgentContextInterface::CACHE_CONTEXT]));
    $request = Request::create('/');
    $this->assertNull($policy->check($plain, $request));
    $this->assertSame(ResponsePolicyInterface::DENY, $policy->check($varied, $request));
    $request->attributes->set(AgentContextInterface::ATTRIBUTE, $this->verified());
    $this->assertSame(ResponsePolicyInterface::DENY, $policy->check($plain, $request));
  }

  /**
   * The condition plugin, like a role condition for agents.
   */
  public function testCondition(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    $manager = \Drupal::getContainer()->get('plugin.manager.condition');
    /** @var \Drupal\web_bot_auth\Plugin\Condition\VerifiedAgent $known */
    $known = $manager->createInstance('web_bot_auth_agent');
    /** @var \Drupal\web_bot_auth\Plugin\Condition\VerifiedAgent $any */
    $any = $manager->createInstance('web_bot_auth_agent', ['scope' => 'any']);
    /** @var \Drupal\web_bot_auth\Plugin\Condition\VerifiedAgent $acme */
    $acme = $manager->createInstance('web_bot_auth_agent', ['agents' => ['acme']]);
    /** @var \Drupal\web_bot_auth\Plugin\Condition\VerifiedAgent $bound */
    $bound = $manager->createInstance('web_bot_auth_agent', ['require_domain_binding' => TRUE]);
    $this->assertContains(AgentContextInterface::CACHE_CONTEXT, $any->getCacheContexts());

    $this->pushRequest(NULL);
    $this->assertFalse($known->evaluate());
    $this->assertFalse($any->evaluate());
    // An agent anyone could have created matches only when asked for.
    $this->pushRequest($this->verified('https://other.example/jwks', NULL));
    $this->assertFalse($known->evaluate(), 'The default matches known agents only.');
    $this->assertTrue($any->evaluate());
    $this->assertFalse($acme->evaluate());
    $this->pushRequest($this->verified());
    $this->assertTrue($known->evaluate());
    $this->assertTrue($acme->evaluate());
    $this->assertFalse($bound->evaluate());
    $this->pushRequest($this->verified(bound: TRUE));
    $this->assertTrue($bound->evaluate());
    $this->assertSame('The request is verified as acme', (string) $acme->summary());
    $this->assertSame('The request is verified as any known agent', (string) $known->summary());
    $this->assertSame('The request is verified as any agent', (string) $any->summary());

    // The form offers "any" as its own, labelled choice.
    $form = $known->buildConfigurationForm([], new FormState());
    $this->assertSame('known', $form['scope']['#default_value']);
    $this->assertStringContainsString('including ones anyone can create', (string) $form['scope']['#options']['any']);
    $state = (new FormState())->setValues([
      'scope' => 'any',
      'agents' => ['acme' => 'acme'],
      'require_domain_binding' => 0,
      'negate' => 0,
    ]);
    $known->submitConfigurationForm($form, $state);
    $this->assertSame('any', $known->getConfiguration()['scope']);
    $this->assertSame([], $known->getConfiguration()['agents'], 'Choosing any agent clears the known agents.');
  }

  /**
   * The _web_bot_auth_agent route requirement.
   */
  public function testAccessCheck(): void {
    $check = \Drupal::getContainer()->get('web_bot_auth.access_check.agent');
    $known = new Route('/x', [], ['_web_bot_auth_agent' => 'TRUE']);
    $any = new Route('/x', [], ['_web_bot_auth_agent' => 'any']);
    $acme = new Route('/x', [], ['_web_bot_auth_agent' => 'acme, beta']);
    $unsigned = Request::create('/');
    $verified = Request::create('/');
    $verified->attributes->set(AgentContextInterface::ATTRIBUTE, $this->verified());
    $other = Request::create('/');
    $other->attributes->set(AgentContextInterface::ATTRIBUTE, $this->verified('https://other.example/jwks', NULL));

    $this->assertFalse($check->access($known, $unsigned)->isAllowed());
    $this->assertFalse($check->access($any, $unsigned)->isAllowed());
    $this->assertTrue($check->access($known, $verified)->isAllowed());
    $this->assertTrue($check->access($any, $verified)->isAllowed());
    $this->assertTrue($check->access($acme, $verified)->isAllowed());
    // "TRUE" means known agents; anyone's agent needs "any".
    $this->assertFalse($check->access($known, $other)->isAllowed());
    $this->assertTrue($check->access($any, $other)->isAllowed());
    $this->assertFalse($check->access($acme, $other)->isAllowed());
    $result = $check->access($any, $verified);
    $this->assertInstanceOf(CacheableDependencyInterface::class, $result);
    $this->assertContains(AgentContextInterface::CACHE_CONTEXT, $result->getCacheContexts());
  }

  /**
   * Flood exemptions apply only to listed events and exempt agents.
   */
  public function testFloodExemption(): void {
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => 'https://acme.example',
      'exempt_flood' => TRUE,
    ])->save();
    KnownAgent::create(['id' => 'beta', 'label' => 'Beta', 'identifier' => 'https://beta.example'])->save();
    $flood = \Drupal::getContainer()->get('flood');
    $this->assertInstanceOf(AgentAwareFlood::class, $flood);
    $flood->register('crawler.limit', 60, 'shared');

    $this->pushRequest($this->verified());
    $this->assertFalse($flood->isAllowed('crawler.limit', 1, 60, 'shared'), 'Nothing is exempt until an event is listed.');
    $this->configure(['flood_exempt_events' => ['crawler.limit']]);
    $this->assertTrue($flood->isAllowed('crawler.limit', 1, 60, 'shared'));
    $this->assertFalse($flood->isAllowed('user.failed_login_ip', 0, 60, 'shared'), 'Other events are untouched.');

    $this->pushRequest($this->verified('https://beta.example/.well-known/http-message-signatures-directory', 'beta'));
    $this->assertFalse($flood->isAllowed('crawler.limit', 1, 60, 'shared'), 'Only agents marked exempt.');
    $this->pushRequest(NULL);
    $this->assertFalse($flood->isAllowed('crawler.limit', 1, 60, 'shared'));
  }

  /**
   * Traffic counts, their bounds, the report and retention.
   */
  public function testTraffic(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    $acme = 'https://acme.example/.well-known/http-message-signatures-directory';
    $recorder = \Drupal::getContainer()->get(TrafficRecorder::class);
    $report = \Drupal::getContainer()->get(TrafficReport::class);

    $recorder->record($this->verified($acme));
    $recorder->record($this->verified($acme));
    $recorder->record(new RequestVerification([new SignatureResult('sig1', Reason::BadSignature, NULL, $acme)]));
    $recorder->record(new RequestVerification([new SignatureResult('sig1', Reason::BadSignature, NULL, 'https://made-up.example/jwks')]));
    $recorder->record(new RequestVerification([], Reason::MalformedHeaders));
    $recorder->record(RequestVerification::unsigned()->withImpostor('acme'));
    $recorder->record(RequestVerification::unsigned());

    $rows = [];
    foreach ($report->byAgent(1) as $row) {
      $rows[($row['claimed'] ? 'claims ' : '') . $row['agent']] = $row;
    }
    $this->assertSame(2, $rows[$acme]['verified']);
    $this->assertSame(0, $rows[$acme]['invalid'], 'Claims are never counted as the agent itself.');
    $this->assertSame(1, $rows['claims ' . $acme]['invalid'], 'A failed claim naming a known agent has a row of its own.');
    $this->assertSame(1, $rows['claims ' . $acme]['impostor']);
    $this->assertSame(0, $rows['claims ' . $acme]['verified']);
    $this->assertSame(2, $rows['']['invalid'], 'Unknown claims are not given their own row.');
    $this->assertArrayNotHasKey('https://made-up.example/jwks', $rows);
    $this->assertSame(1, $report->count(1, 'invalid', Reason::MalformedHeaders->value));

    // Identifiers differing only in case, or past 255 characters, are kept
    // apart on every database engine.
    $long = 'https://acme.example/' . str_repeat('k', 300);
    foreach (['https://acme.example/Keys', 'https://acme.example/keys', $long . 'a', $long . 'b'] as $identifier) {
      $recorder->record($this->verified($identifier, NULL));
    }
    $agents = array_column($report->byAgent(1), 'verified', 'agent');
    $this->assertSame(1, $agents['https://acme.example/Keys']);
    $this->assertSame(1, $agents['https://acme.example/keys']);
    $this->assertSame(1, $agents[$long . 'a']);
    $this->assertSame(1, $agents[$long . 'b']);

    // Unknown verified identifiers are capped per day.
    for ($i = 0; $i <= TrafficRecorder::MAX_AGENTS_PER_DAY; $i++) {
      $recorder->record($this->verified('https://agent' . $i . '.example/jwks', NULL));
    }
    $agents = array_column($report->byAgent(1), 'agent');
    $this->assertNotContains('https://agent' . TrafficRecorder::MAX_AGENTS_PER_DAY . '.example/jwks', $agents);
    $this->assertSame(2 + 4 + TrafficRecorder::MAX_AGENTS_PER_DAY + 1, $report->count(1, 'verified'));

    // Retention and the cron hook.
    FrozenTime::$now += 91 * 86400;
    \Drupal::getContainer()->get('cron')->run();
    $this->assertSame(0, $report->count(365, 'verified'));
  }

  /**
   * Each request is counted once, under one classification.
   */
  public function testTrafficCountsEachRequestOnce(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    $acme = 'https://acme.example/.well-known/http-message-signatures-directory';
    $recorder = \Drupal::getContainer()->get(TrafficRecorder::class);
    $report = \Drupal::getContainer()->get(TrafficReport::class);

    // A forged signature of Acme's under Acme's User-Agent: the failed
    // signature is the stronger evidence, and the one row.
    $recorder->record((new RequestVerification([new SignatureResult('sig1', Reason::BadSignature, NULL, $acme)]))->withImpostor('acme'));
    $rows = $report->byAgent(1);
    $this->assertCount(1, $rows);
    $this->assertSame(1, $rows[0]['total']);
    $this->assertSame(1, $rows[0]['invalid']);
    $this->assertSame(0, $rows[0]['impostor']);
    // Signed as an agent of one's own under Acme's User-Agent: an impostor.
    $recorder->record($this->verified('https://other.example/jwks', NULL)->withImpostor('acme'));
    $this->assertSame(2, array_sum(array_column($report->byAgent(1), 'total')));
    $this->assertSame(1, $report->count(1, 'impostor'));
    $this->assertSame(0, $report->count(1, 'verified'));
  }

  /**
   * The impostor check is compiled into the container and kept current.
   */
  public function testCompiledClaims(): void {
    $storage = \Drupal::getContainer()->get('config.storage');
    $this->assertSame(['action' => 'tag', 'agents' => []], WebBotAuthServiceProvider::compileClaims($storage));
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => 'https://acme.example',
      'user_agent_patterns' => [' AcmeBot/ ', 'acme-crawler'],
    ])->save();
    KnownAgent::create([
      'id' => 'denied',
      'label' => 'Denied',
      'identifier' => 'https://denied.example',
      'trust' => 'deny',
      'user_agent_patterns' => ['DeniedBot'],
    ])->save();
    KnownAgent::create([
      'id' => 'off',
      'label' => 'Off',
      'identifier' => 'https://off.example',
      'status' => FALSE,
      'user_agent_patterns' => ['OffBot'],
    ])->save();
    $this->assertSame([
      'action' => 'tag',
      'agents' => [
        'acme' => [
          'identifier' => 'https://acme.example/.well-known/http-message-signatures-directory',
          'patterns' => ['acmebot/', 'acme-crawler'],
        ],
      ],
    ], WebBotAuthServiceProvider::compileClaims($storage));

    // The subscriber rebuilds the container only when the result changes.
    $kernel = $this->createMock(DrupalKernelInterface::class);
    $kernel->expects($this->once())->method('invalidateContainer');
    $subscriber = new ConfigSubscriber(WebBotAuthServiceProvider::compileClaims($storage), $kernel, $storage);
    \Drupal::getContainer()->get('event_dispatcher')->addSubscriber($subscriber);
    $this->configure(['logging' => 'all']);
    $this->configure(['policy' => ['invalid' => 'tag', 'denied' => 'block', 'unsigned_claims' => 'block']]);

    $this->rebuildContainerForClaims();
    $this->assertSame(ClaimMatcher::ACTION_BLOCK, \Drupal::getContainer()->get(ClaimMatcher::class)->action);
  }

  /**
   * Rebuilds the container, as the next request would.
   */
  private function rebuildContainerForClaims(): void {
    $container = \Drupal::getContainer()->get('kernel')->rebuildContainer();
    assert($container instanceof ContainerBuilder);
    $this->container = $container;
  }

  /**
   * Known agents store normalized identifiers and validate against schema.
   */
  public function testKnownAgentEntity(): void {
    $agent = KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => 'https://ACME.example:443/',
      'user_agent_patterns' => ['AcmeBot', '', 'AcmeBot', ' OtherBot '],
    ]);
    $agent->save();
    $this->assertSame('https://acme.example/.well-known/http-message-signatures-directory', $agent->getIdentifier());
    $this->assertSame(['AcmeBot', 'OtherBot'], $agent->getUserAgentPatterns());
    $violations = $agent->getTypedData()->validate();
    $this->assertCount(0, $violations, (string) $violations);
    // Short patterns match too much of ordinary traffic (finding L7).
    $agent->set('user_agent_patterns', ['gpt']);
    $this->assertCount(1, $agent->getTypedData()->validate());
  }

  /**
   * Settings validate against their constraints.
   */
  public function testSettingsValidation(): void {
    $typed = \Drupal::getContainer()->get('config.typed');
    $valid = $typed->createFromNameAndData('web_bot_auth.settings', $this->config('web_bot_auth.settings')->getRawData());
    $this->assertCount(0, $valid->validate());
    $data = $this->config('web_bot_auth.settings')->getRawData();
    $data['replay_protection'] = 'sometimes';
    $data['discovery']['max_bytes'] = 10;
    $data['flood_exempt_events'] = ['bad event name!'];
    $paths = [];
    foreach ($typed->createFromNameAndData('web_bot_auth.settings', $data)->validate() as $violation) {
      $paths[] = $violation->getPropertyPath();
    }
    $this->assertEqualsCanonicalizing(['replay_protection', 'discovery.max_bytes', 'flood_exempt_events.0'], $paths);
  }

  /**
   * Status report entries.
   */
  public function testRequirements(): void {
    // The test module has a route with the "_web_bot_auth_agent"
    // requirement.
    \Drupal::getContainer()->get('router.builder')->rebuild();
    $this->setSetting('web_bot_auth_allowed_ip_ranges', []);
    $hooks = \Drupal::getContainer()->get('module_handler')->invoke('web_bot_auth', 'runtime_requirements');
    $this->assertIsArray($hooks);
    $this->assertSame(RequirementSeverity::Warning, $hooks['web_bot_auth']['severity'], 'Kernel tests have no trusted host patterns.');
    $this->setSetting('trusted_host_patterns', ['^example\.test$']);
    $hooks = \Drupal::getContainer()->get('module_handler')->invoke('web_bot_auth', 'runtime_requirements');
    $this->assertSame(RequirementSeverity::Warning, $hooks['web_bot_auth']['severity'], 'A route grants access while the method and path need not be signed.');
    $this->assertStringContainsString('replayed to any route', (string) $hooks['web_bot_auth']['description']['#items'][0]);
    $this->configure(['required_components' => ['@method', '@path']]);
    $hooks = \Drupal::getContainer()->get('module_handler')->invoke('web_bot_auth', 'runtime_requirements');
    $this->assertSame(RequirementSeverity::OK, $hooks['web_bot_auth']['severity']);
    $this->configure(['allow_test_keys' => TRUE]);
    $hooks = \Drupal::getContainer()->get('module_handler')->invoke('web_bot_auth', 'runtime_requirements');
    $this->assertSame(RequirementSeverity::Warning, $hooks['web_bot_auth']['severity']);
  }

  /**
   * Uninstalling leaves nothing behind.
   */
  public function testUninstall(): void {
    $this->installSchema('user', ['users_data']);
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => 'https://acme.example'])->save();
    \Drupal::getContainer()->get(TrafficRecorder::class)->record($this->verified());
    \Drupal::getContainer()->get('module_installer')->uninstall(['web_bot_auth_test', 'web_bot_auth']);
    $container = \Drupal::getContainer();
    $schema = $container->get('database')->schema();
    $this->assertFalse($schema->tableExists('web_bot_auth_traffic'));
    $this->assertFalse($schema->tableExists('web_bot_auth_nonce'));
    $this->assertSame([], $container->get('config.storage')->listAll('web_bot_auth.'));
    $this->assertFalse($container->has('cache.web_bot_auth'));
    $this->assertFalse($container->has('web_bot_auth.middleware'));
  }

}
