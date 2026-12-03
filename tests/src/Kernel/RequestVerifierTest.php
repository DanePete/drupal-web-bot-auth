<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Kernel;

// cspell:ignore Ealice
use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Tests\web_bot_auth\RfcVectors;
use Drupal\web_bot_auth\Crypto\SignatureVerifier;
use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\HttpSignature\ParseCache;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\RequestPolicy;
use Drupal\web_bot_auth\StructuredField\InnerList;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\StructuredField\Serializer;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerifier;
use Drupal\web_bot_auth\Verification\RequestVerifierInterface;
use Drupal\web_bot_auth_test\FakeHostResolver;
use Drupal\web_bot_auth_test\FrozenTime;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Verifies requests end to end: headers, directory fetch, signature, policy.
 */
#[Group('web_bot_auth')]
#[CoversClass(RequestVerifier::class)]
#[RunTestsInSeparateProcesses]
final class RequestVerifierTest extends WebBotAuthKernelTestBase {

  /**
   * The agent URL used by generated keys.
   */
  private const AGENT = 'https://agent.example';

  /**
   * The directory URL the agent URL resolves to.
   */
  private const DIRECTORY = 'https://agent.example/.well-known/http-message-signatures-directory';

  /**
   * A generated key served at self::DIRECTORY.
   *
   * @var array{secret: string, public: string, jwk: array<string, string>, thumbprint: string}
   */
  private array $key;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->key = $this->generateAgentKey();
    $this->serve(self::DIRECTORY, $this->jwks([$this->key['jwk']]));
  }

  /**
   * The draft-01 appendix E vectors verify, through the real fetch path.
   *
   * @param string $agent
   *   The Signature-Agent value.
   * @param string $input
   *   The Signature-Input value.
   * @param string $signature
   *   The Signature value.
   * @param array<string, string> $key
   *   The public key.
   */
  #[DataProvider('draftVectors')]
  public function testDraftVectors(string $agent, string $input, string $signature, array $key): void {
    $this->configure(['allow_test_keys' => TRUE, 'max_validity' => 0]);
    $directory = 'https://signature-agent.test/.well-known/http-message-signatures-directory';
    if ($key['kty'] === 'OKP') {
      // The signed directory response of appendix E.2.3.
      $this->serve($directory, RfcVectors::DIRECTORY_BODY, RfcVectors::DIRECTORY_HEADERS);
    }
    else {
      $this->serve($directory, $this->jwks([$key]));
    }
    $verification = $this->verify(['Signature-Agent' => $agent, 'Signature-Input' => $input, 'Signature' => $signature], 'https://example.com/');

    $this->assertSame(Outcome::Verified, $verification->outcome(), (string) $verification->primary()?->detail);
    $this->assertSame([$directory], $verification->verifiedAgents());
    $this->assertSame($key['kty'] === 'OKP', $verification->isDomainBound(), 'Only the E.2.3 directory carries a proof.');
    $this->assertCount(1, $this->fetches());
    $this->assertSame('::192.0.2.10:443', $this->fetches()[0]['connect_to'][0]);
  }

  /**
   * Provides the draft vectors.
   *
   * @return array<string, array{0: string, 1: string, 2: string, 3: array<string, string>}>
   *   Signature-Agent, Signature-Input, Signature and key.
   */
  public static function draftVectors(): array {
    return array_map(static fn (array $case): array => array_slice($case, 0, 4), RfcVectors::WEB_BOT_AUTH);
  }

  /**
   * Published test keys are refused by default, before any fetch.
   */
  public function testTestKeysRefused(): void {
    [$agent, $input, $signature] = RfcVectors::WEB_BOT_AUTH['E.2.1 ed25519, dictionary Signature-Agent'];
    $this->configure(['max_validity' => 0]);
    $verification = $this->verify(['Signature-Agent' => $agent, 'Signature-Input' => $input, 'Signature' => $signature], 'https://example.com/');
    $this->assertSame(Reason::TestKey, $verification->reason());
    $this->assertSame([], $this->fetches());
  }

  /**
   * A freshly signed request verifies, and the directory is fetched once.
   */
  public function testVerifiedAndCached(): void {
    $verification = $this->verify($this->signedHeaders($this->key, self::AGENT));
    $this->assertSame(Outcome::Verified, $verification->outcome());
    $result = $verification->primary();
    $this->assertNotNull($result);
    $this->assertSame(self::DIRECTORY, $result->agent);
    $this->assertSame($this->key['thumbprint'], $result->keyId);
    $this->assertFalse($result->domainBound);

    $again = $this->verify($this->signedHeaders($this->key, self::AGENT, ['legacy' => TRUE]));
    $this->assertTrue($again->isVerified(), 'The legacy sf-string Signature-Agent verifies too.');
    $this->assertCount(1, $this->fetches(), 'The second request was verified from cache.');
    $this->assertSame(self::DIRECTORY, $this->fetches()[0]['url']);
    $this->assertFalse($this->fetches()[0]['allow_redirects']);
    $this->assertSame(['https'], $this->fetches()[0]['protocols']);
    $this->assertSame('application/http-message-signatures-directory+json', $this->fetches()[0]['accept']);
  }

  /**
   * Signature lifetimes and clock skew.
   */
  public function testFreshness(): void {
    $now = FrozenTime::$now;
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['created' => $now + 60]))->isVerified(), 'Created within the allowed skew.');
    $this->assertSame(Reason::CreatedInFuture, $this->verify($this->signedHeaders($this->key, self::AGENT, ['created' => $now + 61]))->reason());
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, [
      'created' => $now - 400,
      'expires' => $now - 60,
    ]))->isVerified(), 'Expired within the allowed skew.');
    $this->assertSame(Reason::Expired, $this->verify($this->signedHeaders($this->key, self::AGENT, [
      'created' => $now - 400,
      'expires' => $now - 61,
    ]))->reason());
    $this->assertSame(Reason::Expired, $this->verify($this->signedHeaders($this->key, self::AGENT, [
      'created' => $now,
      'expires' => $now,
    ]))->reason());
    // One hour by default: a captured signature can be replayed until then.
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['expires' => $now + 3600]))->isVerified());
    $this->assertSame(Reason::ValidityTooLong, $this->verify($this->signedHeaders($this->key, self::AGENT, ['expires' => $now + 3601]))->reason());
    $this->configure(['max_validity' => 0]);
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['expires' => $now + 86400 * 365]))->isVerified());
  }

  /**
   * Required parameters and coverage.
   */
  public function testProfileRequirements(): void {
    $cases = [
      'no tag is not a Web Bot Auth signature' => [['tag' => NULL], Reason::Unsigned],
      'another application tag' => [['tag' => 'other-app'], Reason::Unsigned],
      'neither @authority nor @target-uri' => [
        ['components' => ['"@method"', '"signature-agent";key="sig1"']],
        Reason::InsufficientCoverage,
      ],
      'Signature-Agent member not covered' => [['components' => ['"@authority"']], Reason::SignatureAgentNotCovered],
      'key ID that is not a thumbprint' => [['keyid' => 'test-key-ed25519'], Reason::InvalidKeyId],
      'algorithm of another key type' => [['alg' => 'rsa-pss-sha512'], Reason::AlgorithmMismatch],
      'shared secret' => [['alg' => 'hmac-sha256'], Reason::SymmetricAlgorithm],
    ];
    foreach ($cases as $name => [$options, $reason]) {
      $this->assertSame($reason, $this->verify($this->signedHeaders($this->key, self::AGENT, $options))->reason(), $name);
    }
    // @target-uri satisfies the coverage rule on its own.
    $headers = $this->signedHeaders($this->key, self::AGENT, [
      'components' => ['"@target-uri"', '"signature-agent";key="sig1"'],
      'target' => '/path?q=1',
    ]);
    $this->assertTrue($this->verify($headers, 'https://example.test/path?q=1')->isVerified());

    $this->configure(['required_components' => ['@method']]);
    $this->assertSame(Reason::RequiredComponentMissing, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, [
      'components' => ['"@method"', '"@authority"', '"signature-agent";key="sig1"'],
    ]))->isVerified());
  }

  /**
   * Missing parameters in a hand-written Signature-Input.
   */
  public function testMissingParameters(): void {
    $headers = $this->signedHeaders($this->key, self::AGENT);
    $headers['Signature-Input'] = 'sig1=("@authority" "signature-agent";key="sig1");expires=' . (FrozenTime::$now + 60) . ';keyid="' . $this->key['thumbprint'] . '";tag="web-bot-auth"';
    $this->assertSame(Reason::MissingCreated, $this->verify($headers)->reason());
    $headers['Signature-Input'] = 'sig1=("@authority" "signature-agent";key="sig1");created=' . FrozenTime::$now . ';keyid="' . $this->key['thumbprint'] . '";tag="web-bot-auth"';
    $this->assertSame(Reason::MissingExpires, $this->verify($headers)->reason());
    $headers['Signature-Input'] = 'sig1=("@authority" "signature-agent";key="sig1");created="now";expires=1;keyid="x";tag="web-bot-auth"';
    $this->assertSame(Reason::MalformedHeaders, $this->verify($headers)->reason());
    $headers = $this->signedHeaders($this->key, self::AGENT);
    unset($headers['Signature']);
    $headers['Signature'] = 'other=:AAAA:';
    $this->assertSame(Reason::MissingSignatureValue, $this->verify($headers)->reason());
  }

  /**
   * Tampering, wrong hosts and unknown keys.
   */
  public function testSignatureFailures(): void {
    $headers = $this->signedHeaders($this->key, self::AGENT);
    $headers['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x01", 64)) . ':';
    $this->assertSame(Reason::BadSignature, $this->verify($headers)->reason());

    // Signed for another authority, then replayed at this one.
    $headers = $this->signedHeaders($this->key, self::AGENT, ['authority' => 'other.example']);
    $this->assertSame(Reason::BadSignature, $this->verify($headers)->reason());

    // A key the directory does not provide is unverified, not invalid.
    $stranger = $this->generateAgentKey();
    $verification = $this->verify($this->signedHeaders($stranger, self::AGENT));
    $this->assertSame(Reason::UnknownKey, $verification->reason());
    $this->assertSame(Outcome::Unverified, $verification->outcome());
  }

  /**
   * An algorithm that can never verify is refused before any fetch.
   */
  public function testUnusableAlgorithmNeedsNoFetch(): void {
    $this->assertSame(Reason::SymmetricAlgorithm, $this->verify($this->signedHeaders($this->key, self::AGENT, ['alg' => 'hmac-sha256']))->reason());
    $this->assertSame(Reason::UnsupportedAlgorithm, $this->verify($this->signedHeaders($this->key, self::AGENT, ['alg' => 'rsa-sha1']))->reason());
    $this->assertSame([], $this->fetches());
  }

  /**
   * A key added during a rotation is picked up without waiting for the TTL.
   */
  public function testRotationRefetch(): void {
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT))->isVerified());
    $rotated = $this->generateAgentKey();
    $this->serve(self::DIRECTORY, $this->jwks([$this->key['jwk'], $rotated['jwk']]));

    // Within a minute of the last fetch the cache is trusted.
    $this->assertSame(Reason::UnknownKey, $this->verify($this->signedHeaders($rotated, self::AGENT))->reason());
    $this->assertCount(1, $this->fetches());

    FrozenTime::$now += 61;
    $this->assertTrue($this->verify($this->signedHeaders($rotated, self::AGENT))->isVerified());
    $this->assertCount(2, $this->fetches());
  }

  /**
   * Key validity periods from the directory.
   */
  public function testKeyValidity(): void {
    $this->serve(self::DIRECTORY, $this->jwks([$this->key['jwk'] + ['exp' => FrozenTime::$now - 3600]]));
    $this->assertSame(Reason::KeyNotActive, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
  }

  /**
   * Nonce replay protection.
   */
  public function testReplay(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => self::AGENT])->save();
    $this->configure(['replay_protection' => 'none']);
    $headers = $this->signedHeaders($this->key, self::AGENT, ['nonce' => 'n-1']);
    $this->assertTrue($this->verify($headers)->isVerified());
    $this->assertTrue($this->verify($headers)->isVerified(), 'Without replay protection a signature may be reused until it expires.');

    // Nonce checks are on by default.
    $this->configure(['replay_protection' => 'nonce']);
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT))->isVerified(), 'Signatures without a nonce are still accepted.');
    $fresh = $this->signedHeaders($this->key, self::AGENT, ['nonce' => 'n-2']);
    // A forged signature carrying the same nonce must not use it up.
    $forged = $fresh;
    $forged['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x02", 64)) . ':';
    $this->assertSame(Reason::BadSignature, $this->verify($forged)->reason());
    $this->assertTrue($this->verify($fresh)->isVerified());
    $this->assertSame(Reason::ReplayedNonce, $this->verify($fresh)->reason());

    $this->configure(['replay_protection' => 'nonce_required']);
    $this->assertSame(Reason::NonceRequired, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
  }

  /**
   * Verifying a request again does not count its own nonce as a replay.
   *
   * The middleware verifies every signed request; code that then asks the
   * verifier about the same request, as the API invites, must get the same
   * answer, not "Nonce was already used".
   */
  public function testSameRequestVerifiedTwice(): void {
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => self::AGENT])->save();
    $request = $this->request($this->signedHeaders($this->key, self::AGENT, ['nonce' => 'once']));
    $verifier = \Drupal::getContainer()->get(RequestVerifierInterface::class);
    $this->assertTrue($verifier->verify($request)->isVerified());
    $this->assertTrue($verifier->verify($request)->isVerified());
    // A copy sent again is still a replay.
    $copy = $this->request($this->signedHeaders($this->key, self::AGENT, ['nonce' => 'once']));
    $this->assertSame(Reason::ReplayedNonce, $verifier->verify($copy)->reason());
  }

  /**
   * Nonce state is bounded in admission and retention (appendix C.6).
   */
  public function testNonceState(): void {
    $rows = static fn (): int => (int) \Drupal::database()->query('SELECT COUNT(*) FROM {web_bot_auth_nonce}')?->fetchField();
    // An agent anyone could create is identified, but adds no rows.
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['nonce' => 'u-1']))->isVerified());
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['nonce' => 'u-1']))->isVerified());
    $this->assertSame(0, $rows());

    // A known agent's nonces are kept until the signature expires, and
    // never past the longest lifetime accepted.
    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => self::AGENT])->save();
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, ['nonce' => 'k-1']))->isVerified());
    $this->configure(['max_validity' => 0]);
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT, [
      'nonce' => 'k-2',
      'expires' => FrozenTime::$now + 86400 * 365 * 100,
    ]))->isVerified());
    $expiries = \Drupal::database()->query('SELECT [expires] FROM {web_bot_auth_nonce} ORDER BY [expires]')?->fetchCol() ?? [];
    $this->assertSame([FrozenTime::$now + 300 + 60, FrozenTime::$now + RequestVerifier::MAX_NONCE_TTL + 60], array_map('intval', $expiries));
  }

  /**
   * One request makes at most one directory fetch, whatever it carries.
   */
  public function testFetchesPerRequest(): void {
    $state = \Drupal::getContainer()->get('state');
    $state->set(FakeHostResolver::CALLS, 0);
    $agents = [];
    $inputs = [];
    $signatures = [];
    for ($i = 0; $i < RequestVerifier::MAX_SIGNATURES; $i++) {
      $headers = $this->signedHeaders($this->key, 'https://host' . $i . '.example', ['label' => 's' . $i]);
      $agents[] = $headers['Signature-Agent'];
      $inputs[] = $headers['Signature-Input'];
      $signatures[] = $headers['Signature'];
    }
    $verification = $this->verify([
      'Signature-Agent' => implode(', ', $agents),
      'Signature-Input' => implode(', ', $inputs),
      'Signature' => implode(', ', $signatures),
    ]);
    // The first directory 404s; the other seven are not fetched at all.
    $this->assertCount(1, $this->fetches());
    $this->assertSame(1, $state->get(FakeHostResolver::CALLS));
    $reasons = array_map(static fn ($result): Reason => $result->reason, $verification->signatures);
    $this->assertSame(Reason::HttpStatus, $reasons[0]);
    $this->assertSame(array_fill(0, RequestVerifier::MAX_SIGNATURES - 1, Reason::FetchDeferred), array_slice($reasons, 1));
    $this->assertSame(Outcome::Unverified, $verification->outcome(), 'Deferred is unverified, never invalid.');
  }

  /**
   * A field covered by every signature is parsed once per request.
   */
  public function testBoundedParsing(): void {
    $verifier = new class(
      \Drupal::getContainer()->get('config.factory'),
      \Drupal::getContainer()->get('web_bot_auth.directories'),
      \Drupal::getContainer()->get(SignatureBaseBuilder::class),
      \Drupal::getContainer()->get(SignatureVerifier::class),
      \Drupal::getContainer()->get('web_bot_auth.agent_registry'),
      \Drupal::getContainer()->get('web_bot_auth.replay_guard'),
      \Drupal::getContainer()->get('web_bot_auth.claim_matcher'),
      \Drupal::getContainer()->get('datetime.time'),
    ) extends RequestVerifier {

      /**
       * The parse cache of the last request.
       */
      public ?ParseCache $lastParses = NULL;

      /**
       * {@inheritdoc}
       */
      protected function parseCache(): ParseCache {
        return $this->lastParses = parent::parseCache();
      }

    };
    // A large Priority dictionary, covered member by member by every
    // signature: without sharing, 8 x 6 full parses of 8 KB.
    $members = [];
    for ($i = 0; $i < 600; $i++) {
      $members[] = 'k' . $i . '=' . $i;
    }
    $priority = implode(', ', $members);
    $this->assertLessThanOrEqual(SignatureBaseBuilder::MAX_STRUCTURED_FIELD_BYTES, strlen($priority));
    $agents = [];
    $inputs = [];
    $signatures = [];
    for ($i = 0; $i < RequestVerifier::MAX_SIGNATURES; $i++) {
      $components = ['"@authority"', '"signature-agent";key="s' . $i . '"'];
      for ($k = 0; $k < 6; $k++) {
        $components[] = '"priority";key="k' . ($i * 6 + $k) . '"';
      }
      $headers = $this->signedHeaders($this->key, self::AGENT, [
        'label' => 's' . $i,
        'components' => $components,
        'headers' => ['Priority' => $priority],
      ]);
      $agents[] = 's' . $i . '="' . self::AGENT . '"';
      $inputs[] = $headers['Signature-Input'];
      $signatures[] = $headers['Signature'];
    }
    $request = $this->request([
      'Priority' => $priority,
      'Signature-Agent' => implode(', ', $agents),
      'Signature-Input' => implode(', ', $inputs),
      'Signature' => implode(', ', $signatures),
    ]);
    $verification = $verifier->verify($request);
    $this->assertCount(RequestVerifier::MAX_SIGNATURES, $verification->signatures);
    foreach ($verification->signatures as $result) {
      $this->assertSame(Reason::Verified, $result->reason, $result->detail);
    }
    // One parse of Priority and one of Signature-Agent, for 64 components.
    $this->assertSame(2, $verifier->lastParses?->parses());

    // More components than that in all is refused before any parsing.
    $inputs[0] = str_replace('"@authority"', '"@authority" "@method"', $inputs[0]);
    $request = $this->request([
      'Priority' => $priority,
      'Signature-Agent' => implode(', ', $agents),
      'Signature-Input' => implode(', ', $inputs),
      'Signature' => implode(', ', $signatures),
    ]);
    $verifier->lastParses = NULL;
    $this->assertSame(Reason::OversizedHeaders, $verifier->verify($request)->reason());
    $this->assertNull($verifier->lastParses);
  }

  /**
   * Bases written out by hand verify (review finding M5).
   *
   * Every other kernel test signs with the module's own builder, so a
   * canonicalization mistake shared by signer and verifier would pass them.
   */
  public function testIndependentBase(): void {
    $created = FrozenTime::$now;
    $expires = $created + 300;
    $parameters = '("@method" "@authority" "@path" "@query" "signature-agent";key="sig1");created=' . $created . ';expires=' . $expires . ';keyid="' . $this->key['thumbprint'] . '";tag="web-bot-auth"';
    // RFC 9421 section 2.2: the authority is lowercased without the default
    // port; path and query are the raw bytes, percent-encoding and order
    // untouched.
    $base = implode("\n", [
      '"@method": POST',
      '"@authority": example.test',
      '"@path": /Feed/%7Ealice',
      '"@query": ?b=2&a=%20',
      '"signature-agent";key="sig1": "https://agent.example"',
      '"@signature-params": ' . $parameters,
    ]);
    $secret = $this->key['secret'];
    assert($secret !== '');
    $headers = [
      'Signature-Agent' => 'sig1="https://agent.example"',
      'Signature-Input' => 'sig1=' . $parameters,
      'Signature' => 'sig1=:' . base64_encode(sodium_crypto_sign_detached($base, $secret)) . ':',
    ];
    \Drupal::getContainer()->get('web_bot_auth.agent_registry')->reset();
    $request = $this->request($headers, 'https://Example.TEST:443/Feed/%7Ealice?b=2&a=%20', 'POST');
    $verification = \Drupal::getContainer()->get(RequestVerifierInterface::class)->verify($request);
    $this->assertTrue($verification->isVerified(), (string) $verification->primary()?->detail);
    // One byte different, and it fails.
    $request = $this->request($headers, 'https://example.test/Feed/~alice?b=2&a=%20', 'POST');
    $this->assertSame(Reason::BadSignature, \Drupal::getContainer()->get(RequestVerifierInterface::class)->verify($request)->reason());
  }

  /**
   * A covered Content-Digest is checked against the body (RFC 9421 7.2.8).
   *
   * Otherwise requiring "content-digest" protects nothing: anyone replaying
   * the request can send another body under the same signed digest.
   */
  public function testContentDigestCheckedAgainstBody(): void {
    $body = '{"order":1}';
    $digest = 'sha-256=:' . base64_encode(hash('sha256', $body, TRUE)) . ':';
    $headers = $this->signedHeaders($this->key, self::AGENT, [
      'method' => 'POST',
      'components' => ['"@method"', '"@authority"', '"content-digest"', '"signature-agent";key="sig1"'],
      'headers' => ['Content-Digest' => $digest],
    ]);
    $verifier = \Drupal::getContainer()->get(RequestVerifierInterface::class);
    $signed = static function (array $headers, string $content): Request {
      $request = Request::create('https://example.test/', 'POST', [], [], [], [], $content);
      foreach ($headers as $name => $value) {
        $request->headers->set($name, $value);
      }
      return $request;
    };
    $this->assertTrue($verifier->verify($signed($headers, $body))->isVerified());

    $substituted = $verifier->verify($signed($headers, '{"order":2}'));
    $this->assertSame(Outcome::Invalid, $substituted->outcome());
    $this->assertSame(Reason::ContentDigestMismatch, $substituted->reason());
    // Checked before any fetch: the directory was fetched once, above.
    $this->assertCount(1, $this->fetches());
  }

  /**
   * A body PHP has already parsed cannot match a signed Content-Digest.
   *
   * PHP reads a multipart/form-data POST into $_POST and $_FILES and leaves
   * php://input empty, so the content seen here is "" whatever was sent. A
   * digest of the empty body, which any agent signs on a request without
   * one, must not vouch for the form fields Drupal goes on to read.
   */
  public function testContentDigestOfUnreadableBody(): void {
    $empty = 'sha-256=:' . base64_encode(hash('sha256', '', TRUE)) . ':';
    $headers = $this->signedHeaders($this->key, self::AGENT, [
      'method' => 'POST',
      'components' => ['"@method"', '"@authority"', '"content-digest"', '"signature-agent";key="sig1"'],
      'headers' => ['Content-Digest' => $empty],
    ]);
    $verifier = \Drupal::getContainer()->get(RequestVerifierInterface::class);
    $this->assertTrue($verifier->verify($this->request($headers, 'https://example.test/', 'POST'))->isVerified());

    // What PHP hands over for a multipart body: fields parsed, no content.
    $request = Request::create('https://example.test/', 'POST', ['order' => '2'], [], [], ['CONTENT_TYPE' => 'multipart/form-data; boundary=x'], '');
    foreach ($headers as $name => $value) {
      $request->headers->set($name, $value);
    }
    $this->assertSame('', $request->getContent());
    $verification = $verifier->verify($request);
    $this->assertFalse($verification->isVerified());
    $this->assertSame(Reason::ContentDigestMismatch, $verification->reason());
  }

  /**
   * A covered method is the one Drupal acts on, not only the request line's.
   *
   * Symfony routes a POST carrying X-HTTP-Method-Override as the method that
   * header names, so a captured POST signed over "@method" could otherwise
   * be replayed as a DELETE, PUT or PATCH of the same path.
   */
  public function testMethodOverrideIsNotSigned(): void {
    $headers = $this->signedHeaders($this->key, self::AGENT, [
      'method' => 'POST',
      'components' => ['"@method"', '"@authority"', '"@path"', '"signature-agent";key="sig1"'],
    ]);
    $verifier = \Drupal::getContainer()->get(RequestVerifierInterface::class);
    $this->assertTrue($verifier->verify($this->request($headers, 'https://example.test/', 'POST'))->isVerified());

    $overridden = $this->request($headers + ['X-HTTP-Method-Override' => 'DELETE'], 'https://example.test/', 'POST');
    $verification = $verifier->verify($overridden);
    $this->assertSame('DELETE', $overridden->getMethod());
    $this->assertFalse($verification->isVerified());
    $this->assertSame(Reason::ComponentUnresolvable, $verification->reason());

    // A signature that does not cover the method never claimed to bind it.
    $unbound = $this->signedHeaders($this->key, self::AGENT, ['method' => 'POST']);
    $this->assertTrue($verifier->verify($this->request($unbound + ['X-HTTP-Method-Override' => 'DELETE'], 'https://example.test/', 'POST'))->isVerified());
  }

  /**
   * A signed query parameter is the value Drupal reads, not just one of them.
   *
   * RFC 9421 parses the query as WHATWG does, while PHP, and so the request's
   * query bag, drops leading spaces from names, turns "." and " " into "_",
   * reads "[" as an array and stops a name at a NUL byte. A parameter added
   * under such a name must not slip a second value past the signed one.
   */
  public function testQueryParameterAsDrupalReadsIt(): void {
    $verifier = \Drupal::getContainer()->get(RequestVerifierInterface::class);
    $signed = function (string $name, string $target): array {
      return $this->signedHeaders($this->key, self::AGENT, [
        'target' => $target,
        'components' => ['"@authority"', '"@query-param";name="' . $name . '"', '"signature-agent";key="sig1"'],
      ]);
    };
    $this->assertTrue($verifier->verify($this->request($signed('id', '/?id=1&other=2'), 'https://example.test/?id=1&other=2'))->isVerified());
    $this->assertTrue($verifier->verify($this->request($signed('a.b', '/?a.b=1'), 'https://example.test/?a.b=1'))->isVerified());
    $this->assertTrue($verifier->verify($this->request($signed('ids%5B0%5D', '/?ids[0]=1&ids[1]=2'), 'https://example.test/?ids[0]=1&ids[1]=2'))->isVerified());

    foreach (['/?id=1&+id=2', '/?id=1&id%5B%5D=2', '/?id=1&id%00=2'] as $target) {
      $request = $this->request($signed('id', '/?id=1'), 'https://example.test' . $target);
      $this->assertNotSame('1', $request->query->all()['id'] ?? NULL, $target);
      $verification = $verifier->verify($request);
      $this->assertSame(Reason::ComponentUnresolvable, $verification->reason(), $target);
    }
    $request = $this->request($signed('a.b', '/?a.b=1'), 'https://example.test/?a.b=1&a_b=2');
    $this->assertSame('2', $request->query->get('a_b'));
    $this->assertSame(Reason::ComponentUnresolvable, $verifier->verify($request)->reason());
  }

  /**
   * Signatures sent in the clear are refused unless explicitly allowed.
   */
  public function testInsecureTransport(): void {
    $headers = $this->signedHeaders($this->key, self::AGENT);
    $this->assertSame(Reason::InsecureTransport, $this->verify($headers, 'http://example.test/')->reason());
    $this->assertSame([], $this->fetches());
    $this->configure(['allow_insecure_transport' => TRUE]);
    $this->assertTrue($this->verify($headers, 'http://example.test/')->isVerified());
  }

  /**
   * Allow and deny lists.
   */
  public function testKnownAgents(): void {
    KnownAgent::create([
      'id' => 'denied',
      'label' => 'Denied',
      'identifier' => 'https://denied.example',
      'trust' => 'deny',
    ])->save();
    $this->serve('https://denied.example/.well-known/http-message-signatures-directory', $this->jwks([$this->key['jwk']]));
    // A claim alone is not the agent (draft section 4.1): a forged
    // signature naming the denied agent is invalid, not denied.
    $forged = $this->signedHeaders($this->generateAgentKey(), 'https://denied.example');
    $this->assertSame(Reason::UnknownKey, $this->verify($forged)->reason());
    // Once its signature verifies, the deny list applies.
    $denied = $this->verify($this->signedHeaders($this->key, 'https://denied.example'));
    $this->assertSame(Reason::DeniedAgent, $denied->reason());
    $this->assertFalse($denied->isVerified(), 'A denied agent is never treated as verified.');
    $this->assertSame(Outcome::Invalid, $denied->outcome());

    $fetches = count($this->fetches());
    $this->configure(['discovery' => ['mode' => 'known'] + $this->config('web_bot_auth.settings')->get('discovery')]);
    $this->assertSame(Reason::UnknownAgent, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
    $this->assertCount($fetches, $this->fetches(), 'An unknown agent is not fetched in "known" mode.');

    KnownAgent::create(['id' => 'acme', 'label' => 'Acme', 'identifier' => self::AGENT])->save();
    $verification = $this->verify($this->signedHeaders($this->key, self::AGENT));
    $this->assertTrue($verification->isVerified());
    $this->assertSame(['acme'], $verification->verifiedKnownAgents());
  }

  /**
   * A denial wins over an allowed duplicate of the same identifier.
   *
   * The form refuses a second agent with an identifier already in use, but
   * a configuration import or code saving entities does not go through it.
   */
  public function testDuplicateIdentifierDenialWins(): void {
    KnownAgent::create([
      'id' => 'acme_denied',
      'label' => 'Acme (denied)',
      'identifier' => self::AGENT,
      'trust' => 'deny',
    ])->save();
    KnownAgent::create(['id' => 'acme_allowed', 'label' => 'Acme (allowed)', 'identifier' => self::AGENT])->save();
    $this->assertSame(Reason::DeniedAgent, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
  }

  /**
   * Several signatures, each verified on its own (draft section 5.2.2).
   */
  public function testMultipleSignatures(): void {
    $browser = $this->generateAgentKey();
    $this->serve('https://browser.example/.well-known/http-message-signatures-directory', $this->jwks([$browser['jwk']]));
    // Both directories cached first: a request fetches at most one.
    $this->assertTrue($this->verify($this->signedHeaders($browser, 'https://browser.example'))->isVerified());
    $this->assertTrue($this->verify($this->signedHeaders($this->key, self::AGENT))->isVerified());
    $agent = $this->signedHeaders($this->key, self::AGENT, ['label' => 'agent']);
    $other = $this->signedHeaders($browser, 'https://browser.example', ['label' => 'browser']);
    $headers = [
      'Signature-Agent' => $agent['Signature-Agent'] . ', ' . $other['Signature-Agent'],
      'Signature-Input' => $agent['Signature-Input'] . ', ' . $other['Signature-Input'],
      'Signature' => $agent['Signature'] . ', ' . str_replace(substr($other['Signature'], 9, 8), 'AAAAAAAA', $other['Signature']),
    ];
    $verification = $this->verify($headers);
    $this->assertTrue($verification->isVerified());
    $this->assertSame([self::DIRECTORY], $verification->verifiedAgents());
    $this->assertSame(Reason::BadSignature, $verification->signatures[1]->reason);
    $this->assertNull($verification->signatures[1]->agent, 'A failed signature is never attributed.');
  }

  /**
   * Covering another signature requires covering its inputs too.
   */
  public function testChainedCoverage(): void {
    $inner = $this->signedHeaders($this->key, self::AGENT, ['label' => 'inner']);
    $outer = $this->signedHeaders($this->key, self::AGENT, [
      'label' => 'outer',
      'components' => ['"@authority"', '"signature-agent";key="outer"', '"signature";key="inner"'],
      'headers' => ['Signature' => $inner['Signature']],
    ]);
    $headers = [
      'Signature-Agent' => $inner['Signature-Agent'] . ', ' . $outer['Signature-Agent'],
      'Signature-Input' => $inner['Signature-Input'] . ', ' . $outer['Signature-Input'],
      'Signature' => $inner['Signature'] . ', ' . $outer['Signature'],
    ];
    $verification = $this->verify($headers);
    $this->assertSame(Reason::Verified, $verification->signatures[0]->reason);
    $this->assertSame(Reason::IncompleteChainedCoverage, $verification->signatures[1]->reason);
  }

  /**
   * Hostile header values.
   */
  public function testHostileHeaders(): void {
    $headers = $this->signedHeaders($this->key, self::AGENT);
    $this->assertSame(Reason::MalformedHeaders, $this->verify([
      'Signature-Input' => 'sig1=("@authority";tag="web-bot-auth"',
      'Signature' => $headers['Signature'],
    ])->reason());
    $this->assertSame(Reason::OversizedHeaders, $this->verify([
      'Signature-Input' => str_repeat('a', 9000),
      'Signature' => $headers['Signature'],
      'Signature-Agent' => $headers['Signature-Agent'],
    ])->reason());
    // Fields this parser cannot read are another application's when
    // nothing marks them as Web Bot Auth: never counted or refused.
    $this->assertSame(Outcome::None, $this->verify([
      'Signature-Input' => 'sig1=("@authority"',
      'Signature' => $headers['Signature'],
    ])->outcome());
    $this->assertSame(Outcome::None, $this->verify([
      'Signature-Input' => str_repeat('a', 9000),
      'Signature' => $headers['Signature'],
    ])->outcome());
    $many = [];
    for ($i = 0; $i < 9; $i++) {
      $many[] = 's' . $i . '=("@authority");tag="web-bot-auth"';
    }
    $this->assertSame(Reason::OversizedHeaders, $this->verify([
      'Signature-Input' => implode(', ', $many),
      'Signature' => 's0=:AAAA:',
    ])->reason());

    $headers['Signature-Agent'] = 'sig1="http://agent.example"';
    $this->assertSame(Reason::InvalidSignatureAgent, $this->verify($headers)->reason());
    $headers['Signature-Agent'] = 'sig1="https://agent.example";type=jwks_uri';
    $this->assertSame(Reason::InvalidSignatureAgent, $this->verify($headers)->reason(), 'Draft -01: a member with parameters is ignored.');
    $headers['Signature-Agent'] = 'other="https://agent.example"';
    $this->assertSame(Reason::MissingSignatureAgent, $this->verify($headers)->reason());
    $headers['Signature-Agent'] = 'sig1=(';
    $this->assertSame(Reason::InvalidSignatureAgent, $this->verify($headers)->reason());
    unset($headers['Signature-Agent']);
    $this->assertSame(Reason::MissingSignatureAgent, $this->verify($headers)->reason());
    $this->assertSame([], $this->fetches(), 'Nothing hostile caused a fetch.');
  }

  /**
   * Directory response proofs bind well-known keys to their domain.
   */
  public function testDirectoryProofRequired(): void {
    $this->configure(['discovery' => ['require_proof' => TRUE] + $this->config('web_bot_auth.settings')->get('discovery')]);
    $this->assertSame(Reason::MissingDirectoryProof, $this->verify($this->signedHeaders($this->key, self::AGENT))->reason());
  }

  /**
   * A User-Agent claiming a known agent without its signature.
   */
  public function testImpostor(): void {
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => self::AGENT,
      'user_agent_patterns' => ['AcmeBot/'],
    ])->save();
    // The claims check is compiled into the container.
    $container = \Drupal::getContainer()->get('kernel')->rebuildContainer();
    assert($container instanceof ContainerBuilder);
    $this->container = $container;

    $verification = $this->verify(['User-Agent' => 'Mozilla/5.0 (compatible; AcmeBot/1.0)']);
    $this->assertSame('acme', $verification->impostorOf);
    $this->assertFalse($verification->isSigned());

    $headers = $this->signedHeaders($this->key, self::AGENT, ['headers' => ['User-Agent' => 'Mozilla/5.0 (compatible; AcmeBot/1.0)']]);
    $this->assertNull($this->verify($headers)->impostorOf, 'The real agent is not an impostor.');

    // Invalid signatures prove nothing, even when they claim the agent.
    $forged = $headers;
    $forged['Signature'] = 'sig1=:' . base64_encode(str_repeat("\x01", 64)) . ':';
    $this->assertSame('acme', $this->verify($forged)->impostorOf);
    // A signature from another directory that cannot be fetched does not
    // help either: anyone can name a directory that does not answer.
    $elsewhere = $this->signedHeaders($this->key, 'https://down.example', ['headers' => ['User-Agent' => 'AcmeBot/1.0']]);
    $this->assertSame('acme', $this->verify($elsewhere)->impostorOf);

    // But when the agent's own directory cannot be had, its signature is
    // unverified, and unverified is never treated as forged.
    \Drupal::getContainer()->get('web_bot_auth.directories')->clear();
    $this->serve(self::DIRECTORY, '', [], 503);
    $verification = $this->verify($headers);
    $this->assertSame(Outcome::Unverified, $verification->outcome());
    $this->assertNull($verification->impostorOf);
  }

  /**
   * The benefit of the doubt cannot be had at will.
   *
   * It is for an agent whose own directory cannot be had. The same URL with a
   * query added is the same identifier (draft section 5.5) but another URL to
   * fetch, and a request can carry a signature whose only job is to use up
   * its one fetch: whoever sends the request controls both.
   */
  public function testImpostorCannotForceTheDoubt(): void {
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => self::AGENT,
      'user_agent_patterns' => ['AcmeBot/'],
    ])->save();
    $container = \Drupal::getContainer()->get('kernel')->rebuildContainer();
    assert($container instanceof ContainerBuilder);
    $this->container = $container;
    $agent = ['User-Agent' => 'Mozilla/5.0 (compatible; AcmeBot/1.0)'];
    $stranger = $this->generateAgentKey();

    // A query the agent's server answers 404 to, while its directory is up.
    $verification = $this->verify($this->signedHeaders($stranger, self::DIRECTORY . '?no-such', ['headers' => $agent]));
    $this->assertSame(Reason::HttpStatus, $verification->reason());
    $this->assertSame('acme', $verification->impostorOf);

    // A signature of the sender's own, placed first to take the request's
    // one fetch, and a second naming the agent's directory, not cached yet.
    $this->serve('https://elsewhere.example/keys.json', $this->jwks([$stranger['jwk']]), ['Content-Type' => 'application/jwk-set+json']);
    $first = $this->signedHeaders($stranger, 'https://elsewhere.example/keys.json', [
      'label' => 'a',
      'headers' => $agent,
    ]);
    $second = $this->signedHeaders($stranger, self::AGENT, ['label' => 'b', 'headers' => $agent]);
    $verification = $this->verify([
      'Signature-Agent' => $first['Signature-Agent'] . ', ' . $second['Signature-Agent'],
      'Signature-Input' => $first['Signature-Input'] . ', ' . $second['Signature-Input'],
      'Signature' => $first['Signature'] . ', ' . $second['Signature'],
    ] + $agent);
    // The fetch went to the directory the User-Agent stands for, which does
    // not have that key; results stay in header order.
    $this->assertSame(['a', 'b'], array_map(static fn ($result): string => $result->label, $verification->signatures));
    $this->assertSame(Reason::FetchDeferred, $verification->signatures[0]->reason);
    $this->assertSame(Reason::UnknownKey, $verification->signatures[1]->reason);
    $this->assertSame('acme', $verification->impostorOf);

    // The agent itself may add a query: it still verifies as itself.
    $this->serve(self::DIRECTORY . '?v=2', $this->jwks([$this->key['jwk']]));
    $genuine = $this->verify($this->signedHeaders($this->key, self::DIRECTORY . '?v=2', ['headers' => $agent]));
    $this->assertSame([self::DIRECTORY], $genuine->verifiedAgents());
    $this->assertSame(['acme'], $genuine->verifiedKnownAgents());
    $this->assertNull($genuine->impostorOf);
  }

  /**
   * A User-Agent holding the strings of two known agents claims either.
   */
  public function testOverlappingUserAgents(): void {
    $images = $this->generateAgentKey();
    $this->serve('https://images.example/.well-known/http-message-signatures-directory', $this->jwks([$images['jwk']]));
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => self::AGENT,
      'user_agent_patterns' => ['AcmeBot'],
    ])->save();
    KnownAgent::create([
      'id' => 'acme_images',
      'label' => 'Acme Images',
      'identifier' => 'https://images.example',
      'user_agent_patterns' => ['AcmeBot-Images'],
    ])->save();
    $container = \Drupal::getContainer()->get('kernel')->rebuildContainer();
    assert($container instanceof ContainerBuilder);
    $this->container = $container;

    // "AcmeBot-Images" contains "AcmeBot": signed by the image crawler, it
    // is the image crawler, not somebody posing as the other agent.
    $ua = ['User-Agent' => 'AcmeBot-Images/1.0'];
    $verification = $this->verify($this->signedHeaders($images, 'https://images.example', ['headers' => $ua]));
    $this->assertSame(['acme_images'], $verification->verifiedKnownAgents());
    $this->assertNull($verification->impostorOf);
    $this->assertNull($this->verify($this->signedHeaders($this->key, self::AGENT, ['headers' => ['User-Agent' => 'AcmeBot/2.0']]))->impostorOf);
    // Signed by neither, it is an impostor still.
    $this->assertSame('acme', $this->verify($ua)->impostorOf);
    $stranger = $this->generateAgentKey();
    $this->assertSame('acme', $this->verify($this->signedHeaders($stranger, 'https://images.example', ['headers' => $ua]))->impostorOf);
  }

  /**
   * A signer doing exactly what a refusal asks for is accepted.
   *
   * The refusal's Accept-Signature field (draft section 5.3) is the one
   * thing an agent has to go on, so it names everything this site requires.
   */
  public function testRefusalAsksForWhatIsAccepted(): void {
    $this->configure([
      'required_components' => ['@method', '@path', 'signature-agent'],
      'replay_protection' => 'nonce_required',
      'policy' => ['invalid' => 'block', 'denied' => 'block', 'unsigned_claims' => 'off'],
    ]);
    $request = $this->request($this->signedHeaders($this->key, self::AGENT));
    \Drupal::getContainer()->get('web_bot_auth.agent_registry')->reset();
    $verification = \Drupal::getContainer()->get(RequestVerifierInterface::class)->verify($request);
    $this->assertSame(Outcome::Invalid, $verification->outcome());
    $refusal = \Drupal::getContainer()->get(RequestPolicy::class)->apply($request, $verification);
    $this->assertNotNull($refusal);
    $this->assertSame(403, $refusal->getStatusCode());

    $asked = Parser::parseDictionary((string) $refusal->headers->get('Accept-Signature'));
    $this->assertSame(['sig1'], array_keys($asked));
    $member = $asked['sig1'];
    $this->assertInstanceOf(InnerList::class, $member);
    $this->assertSame(RequestVerifier::TAG, $member->parameter('tag'));
    $this->assertTrue($member->parameter('created'));
    $this->assertTrue($member->parameter('expires'));
    $nonce = $member->parameter('nonce');
    $this->assertIsString($nonce, 'RFC 9421 section 5.1: the verifier names the nonce to use.');
    $this->assertNotSame('', $nonce);
    $components = array_map(Serializer::serializeItem(...), $member->items);
    $this->assertSame(['"@authority"', '"@method"', '"@path"', '"signature-agent";key="sig1"'], $components);

    // Signed as asked, the request verifies.
    $again = $this->verify($this->signedHeaders($this->key, self::AGENT, [
      'components' => $components,
      'nonce' => $nonce,
    ]));
    $this->assertTrue($again->isVerified(), $again->reason()->value);

    // Each refusal names a nonce of its own.
    $second = \Drupal::getContainer()->get(RequestPolicy::class)->apply($request, $verification);
    $this->assertNotNull($second);
    $this->assertNotSame($refusal->headers->get('Accept-Signature'), $second->headers->get('Accept-Signature'));
  }

  /**
   * Other signature protocols are left alone.
   */
  public function testOtherProtocols(): void {
    // A draft-cavage signature, as ActivityPub servers send.
    $verification = $this->verify(['Signature' => 'keyId="https://social.example/actor#main-key",algorithm="rsa-sha256",headers="(request-target) host date",signature="Y2FiYWdl"']);
    $this->assertSame(Outcome::None, $verification->outcome());
    // An RFC 9421 signature for another application.
    $headers = $this->signedHeaders($this->key, self::AGENT, ['tag' => 'payments']);
    $this->assertSame(Outcome::None, $this->verify($headers)->outcome());
    $this->assertSame([], $this->fetches());
  }

  /**
   * Verification can be switched off.
   */
  public function testDisabled(): void {
    $this->configure(['enabled' => FALSE]);
    $this->assertSame(Outcome::None, $this->verify($this->signedHeaders($this->key, self::AGENT))->outcome());
    $this->assertSame([], $this->fetches());
  }

  /**
   * Switching verification off switches the User-Agent check off with it.
   *
   * With nothing verified, nobody can be told from an impostor: left on, the
   * check would refuse every request of the very agents it protects.
   */
  public function testDisabledSwitchesOffTheUserAgentCheck(): void {
    KnownAgent::create([
      'id' => 'acme',
      'label' => 'Acme',
      'identifier' => self::AGENT,
      'user_agent_patterns' => ['AcmeBot/'],
    ])->save();
    $this->configure(['policy' => ['invalid' => 'tag', 'denied' => 'block', 'unsigned_claims' => 'block']]);
    $rebuild = function (): void {
      $container = \Drupal::getContainer()->get('kernel')->rebuildContainer();
      assert($container instanceof ContainerBuilder);
      $this->container = $container;
    };
    $rebuild();
    $agent = ['User-Agent' => 'Mozilla/5.0 (compatible; AcmeBot/1.0)'];
    $this->assertSame('acme', $this->verify($agent)->impostorOf);

    $this->configure(['enabled' => FALSE]);
    $rebuild();
    // The agent's own, correctly signed request.
    $request = $this->request($this->signedHeaders($this->key, self::AGENT, ['headers' => $agent]));
    $verification = \Drupal::getContainer()->get(RequestVerifierInterface::class)->verify($request);
    $this->assertSame(Outcome::None, $verification->outcome());
    $this->assertNull(\Drupal::getContainer()->get(RequestPolicy::class)->apply($request, $verification), 'The agent is not refused.');
    $this->assertNull($verification->impostorOf);
    $this->assertNull($this->verify($agent)->impostorOf);
    $this->assertFalse(\Drupal::getContainer()->get(ClaimMatcher::class)->isActive());

    // Switched back on, the check is back.
    $this->configure(['enabled' => TRUE]);
    $rebuild();
    $this->assertSame('acme', $this->verify($agent)->impostorOf);
    $this->assertNull($this->verify($this->signedHeaders($this->key, self::AGENT, ['headers' => $agent]))->impostorOf);
  }

}
