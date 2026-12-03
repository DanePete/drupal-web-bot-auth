<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\Crypto\AlgorithmResolver;
use Drupal\web_bot_auth\Crypto\SignatureVerifier;
use Drupal\web_bot_auth\Crypto\TestKeys;
use Drupal\web_bot_auth\Directory\DirectoryException;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\FetchBudget;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drupal\web_bot_auth\Entity\KnownAgentInterface;
use Drupal\web_bot_auth\HttpSignature\ComponentException;
use Drupal\web_bot_auth\HttpSignature\ComponentIdentifier;
use Drupal\web_bot_auth\HttpSignature\ContentDigest;
use Drupal\web_bot_auth\HttpSignature\HttpRequestMessage;
use Drupal\web_bot_auth\HttpSignature\MalformedSignatureException;
use Drupal\web_bot_auth\HttpSignature\ParseCache;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\HttpSignature\SignatureInput;
use Drupal\web_bot_auth\StructuredField\ByteSequence;
use Drupal\web_bot_auth\StructuredField\InnerList;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\ParseException;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\VerifierSettings;
use Symfony\Component\HttpFoundation\Request;

/**
 * Verifies the Web Bot Auth signatures on a request.
 *
 * Implements RFC 9421 section 3.2 with the profile of
 * draft-ietf-webbotauth-httpsig-protocol-01 sections 5.2 and 5.4. Every
 * check that needs no network runs before the key directory is fetched, so
 * a malformed or replayed signature never causes an outbound request.
 */
class RequestVerifier implements RequestVerifierInterface {

  /**
   * The tag Web Bot Auth signatures carry (draft section 5.2).
   */
  public const TAG = 'web-bot-auth';

  /**
   * Largest Signature-Input or Signature value accepted, in bytes.
   */
  public const MAX_SIGNATURE_HEADER_BYTES = 8192;

  /**
   * Largest Signature-Agent value accepted, in bytes.
   */
  public const MAX_AGENT_HEADER_BYTES = 4096;

  /**
   * Most Web Bot Auth signatures examined on one request.
   */
  public const MAX_SIGNATURES = 8;

  /**
   * Most covered components accepted in one signature.
   */
  public const MAX_COMPONENTS = 32;

  /**
   * Most covered components accepted across all signatures of a request.
   */
  public const MAX_TOTAL_COMPONENTS = 64;

  /**
   * Longest a nonce is remembered when signature lifetimes are unlimited.
   */
  public const MAX_NONCE_TTL = 86400;

  public function __construct(
    protected readonly ConfigFactoryInterface $configFactory,
    protected readonly KeyDirectoryRepository $directories,
    protected readonly SignatureBaseBuilder $baseBuilder,
    protected readonly SignatureVerifier $signatureVerifier,
    protected readonly AgentRegistry $agents,
    protected readonly ReplayGuard $replayGuard,
    protected readonly ClaimMatcher $claims,
    protected readonly TimeInterface $time,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function verify(Request $request): RequestVerification {
    // Once per request: verifying records nonces, so a second look at the
    // same request would see its own nonce as a replay.
    $verified = $request->attributes->get(AgentContextInterface::ATTRIBUTE);
    if ($verified instanceof RequestVerification) {
      return $verified;
    }
    $verification = $this->checkClaims($request, $this->verifySignatures($request));
    $request->attributes->set(AgentContextInterface::ATTRIBUTE, $verification);
    return $verification;
  }

  /**
   * Adds the User-Agent impostor check to the signatures' result.
   */
  protected function checkClaims(Request $request, RequestVerification $verification): RequestVerification {
    // A User-Agent may hold the strings of more than one known agent
    // ("AcmeBot" inside "AcmeBot-Images"): it is genuine when the request
    // is signed by any of them.
    $claims = $this->claims->matchAll($request->headers->get('User-Agent'));
    foreach ($claims as [, $identifier]) {
      // A signature from the claimed agent that could not be checked (its
      // directory is down, or not fetched yet) gives the request the benefit
      // of the doubt: unverified is never treated as forged. Any other
      // signature, unverifiable or not, does not.
      if ($verification->isVerifiedAs($identifier) || $verification->awaitsDiscoveryOf($identifier)) {
        return $verification;
      }
    }
    return $claims === [] ? $verification : $verification->withImpostor($claims[0][0]);
  }

  /**
   * Verifies every Web Bot Auth signature on the request.
   */
  protected function verifySignatures(Request $request): RequestVerification {
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    // Without Signature-Input there is no RFC 9421 signature; a lone
    // Signature field is another protocol's (draft-cavage, ActivityPub).
    $inputHeader = self::combined($request, 'signature-input');
    if (!$settings->enabled || $inputHeader === NULL) {
      return RequestVerification::unsigned();
    }
    // Other applications use RFC 9421 too. A field this strict parser cannot
    // read is only this module's business when it looks like Web Bot Auth.
    $ours = static fn (): bool => str_contains($inputHeader, 'tag="' . self::TAG . '"') || $request->headers->has('signature-agent');
    if (strlen($inputHeader) > self::MAX_SIGNATURE_HEADER_BYTES) {
      return $ours() ? new RequestVerification([], Reason::OversizedHeaders) : RequestVerification::unsigned();
    }
    try {
      $inputs = Parser::parseDictionary($inputHeader);
    }
    catch (ParseException) {
      return $ours() ? new RequestVerification([], Reason::MalformedHeaders) : RequestVerification::unsigned();
    }

    // Draft section 5.4 step 4: signatures for other applications are not
    // this module's business.
    $candidates = array_filter($inputs, static fn (Item|InnerList $member): bool => $member instanceof InnerList && $member->parameter('tag') === self::TAG);
    if ($candidates === []) {
      return RequestVerification::unsigned();
    }
    $signatureHeader = self::combined($request, 'signature') ?? '';
    $components = array_sum(array_map(static fn (InnerList $member): int => count($member->items), $candidates));
    if (count($candidates) > self::MAX_SIGNATURES || $components > self::MAX_TOTAL_COMPONENTS || strlen($signatureHeader) > self::MAX_SIGNATURE_HEADER_BYTES || strlen(self::combined($request, 'signature-agent') ?? '') > self::MAX_AGENT_HEADER_BYTES) {
      return new RequestVerification([], Reason::OversizedHeaders);
    }
    try {
      $signatures = Parser::parseDictionary($signatureHeader);
    }
    catch (ParseException) {
      return new RequestVerification([], Reason::MalformedHeaders);
    }
    // Section 6.1: a signature sent in the clear may have been observed and
    // replayed, so it is refused unless the site explicitly allows it.
    if (!$settings->allowInsecureTransport && !$request->isSecure()) {
      return new RequestVerification([], Reason::InsecureTransport);
    }

    $message = HttpRequestMessage::fromSymfony($request);
    $agentHeader = self::parseSignatureAgent(self::combined($request, 'signature-agent'));
    // Shared by every signature on the request: one directory fetch in all,
    // and one parse of each field however many signatures cover it.
    $budget = new FetchBudget((string) $request->getClientIp());
    $parses = $this->parseCache();
    // RFC 9421 section 7.2.8: a covered Content-Digest protects the body only
    // once it is checked against it. Read at most once, and only if covered.
    $digestMatches = NULL;
    $bodyDigest = static function () use ($request, &$digestMatches): bool {
      if ($digestMatches === NULL) {
        try {
          $content = $request->getContent();
          // PHP reads a multipart/form-data POST into $_POST and $_FILES and
          // leaves the raw content empty: the body was not "", it is just not
          // there to check, and a signed digest of "" must not vouch for it.
          $unreadable = $content === '' && ($request->request->count() > 0 || $request->files->count() > 0 || (int) $request->headers->get('Content-Length', '0') > 0);
          $digestMatches = !$unreadable && ContentDigest::matches(self::combined($request, 'content-digest') ?? '', $content);
        }
        catch (\LogicException) {
          // The body was already taken as a stream, so it cannot be checked.
          $digestMatches = FALSE;
        }
      }
      return $digestMatches;
    };
    $results = [];
    foreach ($this->verificationOrder($request, array_keys($candidates), $agentHeader) as $label) {
      $results[$label] = $this->verifySignature($label, $candidates[$label], $inputs, $signatures, $agentHeader, $message, $settings, $budget, $parses, $bodyDigest);
    }
    // Reported in header order, whatever order they were verified in.
    return new RequestVerification(array_map(static fn (int|string $label): SignatureResult => $results[(string) $label], array_keys($candidates)));
  }

  /**
   * Returns the labels in the order their signatures are verified.
   *
   * The request's one directory fetch goes first to a signature that names
   * the directory of an agent its User-Agent claims to be. Left in header
   * order, a signature placed ahead of it could use the fetch up, and the
   * claim would stay "not checked yet" (and so given the benefit of the
   * doubt) for as long as its sender liked.
   *
   * @param \Symfony\Component\HttpFoundation\Request $request
   *   The request.
   * @param list<int|string> $labels
   *   The labels of the Web Bot Auth signatures, in header order.
   * @param array{form: string, members: array<string, string|null>} $agentHeader
   *   The parsed Signature-Agent header.
   *
   * @return list<string>
   *   The labels, those naming a claimed agent's own directory first.
   */
  protected function verificationOrder(Request $request, array $labels, array $agentHeader): array {
    $labels = array_map('strval', $labels);
    if (count($labels) < 2) {
      return $labels;
    }
    $claimed = array_column($this->claims->matchAll($request->headers->get('User-Agent')), 1);
    if ($claimed === []) {
      return $labels;
    }
    $first = [];
    $rest = [];
    foreach ($labels as $label) {
      $named = self::claimedTarget($label, $agentHeader);
      if ($named !== NULL && $named->fetchUrl === $named->identifier && in_array($named->identifier, $claimed, TRUE)) {
        $first[] = $label;
      }
      else {
        $rest[] = $label;
      }
    }
    return [...$first, ...$rest];
  }

  /**
   * Verifies one signature.
   *
   * @param string $label
   *   The signature label.
   * @param \Drupal\web_bot_auth\StructuredField\InnerList $member
   *   Its Signature-Input member.
   * @param array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $inputs
   *   Every Signature-Input member, for chained coverage checks.
   * @param array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $signatures
   *   Every Signature member.
   * @param array{form: string, members: array<string, string|null>} $agentHeader
   *   The parsed Signature-Agent header.
   * @param \Drupal\web_bot_auth\HttpSignature\HttpRequestMessage $message
   *   The request.
   * @param \Drupal\web_bot_auth\VerifierSettings $settings
   *   The settings.
   * @param \Drupal\web_bot_auth\Directory\FetchBudget $budget
   *   The directory fetches the request may still make.
   * @param \Drupal\web_bot_auth\HttpSignature\ParseCache $parses
   *   Field parses shared by the request's signatures.
   * @param \Closure|null $bodyDigest
   *   Returns whether the request's Content-Digest matches its body. Without
   *   it, a signature covering Content-Digest cannot verify.
   */
  protected function verifySignature(string $label, InnerList $member, array $inputs, array $signatures, array $agentHeader, HttpRequestMessage $message, VerifierSettings $settings, FetchBudget $budget, ParseCache $parses, ?\Closure $bodyDigest = NULL): SignatureResult {
    $keyId = NULL;
    $created = NULL;
    $expires = NULL;
    // Known before any check, so failures can be reported against the
    // agent they claim to come from (as a claim, never as attribution).
    $named = self::claimedTarget($label, $agentHeader);
    try {
      try {
        $input = SignatureInput::fromMember($label, $member);
        $keyId = $input->stringParameter('keyid');
        $created = $input->integerParameter('created');
        $expires = $input->integerParameter('expires');
        $nonce = $input->stringParameter('nonce');
        $alg = $input->stringParameter('alg');
      }
      catch (MalformedSignatureException $e) {
        throw new VerificationFailure(Reason::MalformedHeaders, $e->getMessage());
      }
      $signature = $signatures[$label] ?? NULL;
      if (!$signature instanceof Item || !$signature->value instanceof ByteSequence) {
        throw new VerificationFailure(Reason::MissingSignatureValue);
      }

      $this->checkParameters($input, $keyId, $created, $expires, $nonce, $settings);
      if ($alg !== NULL) {
        AlgorithmResolver::named($alg);
      }
      $this->checkCoverage($input, $inputs, $settings);
      $agentUrl = $this->agentUrl($input, $agentHeader);

      try {
        $target = DiscoveryTarget::fromMemberValue($agentUrl);
      }
      catch (InvalidAgentUrlException $e) {
        throw new VerificationFailure(Reason::InvalidSignatureAgent, $e->getMessage());
      }
      // The deny list is applied once the signature has verified: until
      // then the Signature-Agent value is only a claim, and draft section
      // 4.1 forbids attaching policy to it.
      $known = $this->agents->findByIdentifier($target->identifier);
      if ($settings->discoveryMode === 'known' && $known === NULL) {
        throw new VerificationFailure(Reason::UnknownAgent);
      }
      if (!$settings->allowTestKeys && TestKeys::isTestKey((string) $keyId)) {
        throw new VerificationFailure(Reason::TestKey);
      }

      // The base needs no key, so build it first: a signature over a
      // component this request lacks never triggers a fetch.
      try {
        $base = $this->baseBuilder->build($input, $message, $parses);
      }
      catch (ComponentException $e) {
        throw new VerificationFailure(Reason::ComponentUnresolvable, $e->getMessage());
      }
      if ($input->coversName('content-digest') && ($bodyDigest === NULL || !$bodyDigest())) {
        throw new VerificationFailure(Reason::ContentDigestMismatch);
      }

      try {
        $directory = $this->directories->get($target, $budget, FALSE, $known !== NULL);
        $key = $directory->key((string) $keyId);
        if ($key === NULL) {
          // Draft section 5.4: an unknown key may mean the agent rotated.
          $directory = $this->directories->get($target, $budget, TRUE, $known !== NULL);
          $key = $directory->key((string) $keyId);
        }
      }
      catch (DirectoryException $e) {
        throw new VerificationFailure($e->reason, $e->getMessage());
      }
      if ($key === NULL) {
        throw new VerificationFailure(Reason::UnknownKey);
      }

      $now = $this->time->getCurrentTime();
      if (!$key->isActiveAt($now, $settings->clockSkew)) {
        throw new VerificationFailure(Reason::KeyNotActive);
      }
      $domainBound = $directory->wellKnown && $directory->hasValidProof($key->thumbprint, $now);
      if ($settings->requireDirectoryProof && !$directory->hasValidProof($key->thumbprint, $now)) {
        throw new VerificationFailure(Reason::MissingDirectoryProof);
      }

      $algorithm = AlgorithmResolver::resolve($alg, $key);
      if (!$this->signatureVerifier->verify($algorithm, $key, $base, $signature->value->bytes)) {
        throw new VerificationFailure(Reason::BadSignature);
      }
      if ($known?->getTrust() === KnownAgentInterface::TRUST_DENY) {
        throw new VerificationFailure(Reason::DeniedAgent);
      }
      // Nonces are recorded only for signatures that verify, so a forger
      // cannot burn a genuine agent's nonces, and only for known agents, so
      // anyone who can publish keys cannot fill the table (appendix C.6).
      // Rows last until the signature expires, never longer than the
      // longest lifetime accepted.
      if ($nonce !== NULL && $known !== NULL && $settings->replayProtection !== 'none') {
        $keep = min((int) $expires, $now + ($settings->maxValidity > 0 ? $settings->maxValidity : self::MAX_NONCE_TTL));
        if (!$this->replayGuard->record($target->identifier, $key->thumbprint, $nonce, $keep + $settings->clockSkew)) {
          throw new VerificationFailure(Reason::ReplayedNonce);
        }
      }

      return new SignatureResult($label, Reason::Verified, $target->identifier, $target->identifier, $keyId, $algorithm, $created, $expires, $domainBound, $known === NULL ? NULL : (string) $known->id(), '', $target->fetchUrl);
    }
    catch (VerificationFailure $failure) {
      return new SignatureResult($label, $failure->reason, NULL, $named?->identifier, $keyId, NULL, $created, $expires, FALSE, NULL, $failure->getMessage(), $named?->fetchUrl);
    }
  }

  /**
   * Checks the required signature parameters (draft section 5.2).
   */
  protected function checkParameters(SignatureInput $input, ?string $keyId, ?int $created, ?int $expires, ?string $nonce, VerifierSettings $settings): void {
    if ($created === NULL) {
      throw new VerificationFailure(Reason::MissingCreated);
    }
    if ($expires === NULL) {
      throw new VerificationFailure(Reason::MissingExpires);
    }
    // A SHA-256 JWK thumbprint is 32 bytes: 43 unpadded base64url chars.
    if ($keyId === NULL || preg_match('/^[A-Za-z0-9_-]{43}$/D', $keyId) !== 1) {
      throw new VerificationFailure(Reason::InvalidKeyId);
    }
    $now = $this->time->getCurrentTime();
    if ($created > $now + $settings->clockSkew) {
      throw new VerificationFailure(Reason::CreatedInFuture);
    }
    if ($expires < $now - $settings->clockSkew || $expires <= $created) {
      throw new VerificationFailure(Reason::Expired);
    }
    if ($settings->maxValidity > 0 && $expires - $created > $settings->maxValidity) {
      throw new VerificationFailure(Reason::ValidityTooLong);
    }
    if ($nonce === NULL && $settings->replayProtection === 'nonce_required') {
      throw new VerificationFailure(Reason::NonceRequired);
    }
  }

  /**
   * Checks what the signature covers.
   *
   * @param \Drupal\web_bot_auth\HttpSignature\SignatureInput $input
   *   The signature.
   * @param array<string, \Drupal\web_bot_auth\StructuredField\Item|\Drupal\web_bot_auth\StructuredField\InnerList> $inputs
   *   Every Signature-Input member.
   * @param \Drupal\web_bot_auth\VerifierSettings $settings
   *   The settings.
   */
  protected function checkCoverage(SignatureInput $input, array $inputs, VerifierSettings $settings): void {
    if (count($input->components) > self::MAX_COMPONENTS) {
      throw new VerificationFailure(Reason::OversizedHeaders);
    }
    // Draft section 5.2: at least one of @authority and @target-uri.
    if (!$input->covers(new ComponentIdentifier('@authority')) && !$input->covers(new ComponentIdentifier('@target-uri'))) {
      throw new VerificationFailure(Reason::InsufficientCoverage);
    }
    foreach ($settings->requiredComponents as $required) {
      if (!$input->coversName($required)) {
        throw new VerificationFailure(Reason::RequiredComponentMissing, $required);
      }
    }
    // Draft section 5.2.2: covering another signature's value means
    // covering its inputs and every component it covers too.
    foreach ($input->components as $component) {
      if ($component->name !== 'signature' || !is_string($component->parameters['key'] ?? NULL)) {
        continue;
      }
      $other = $component->parameters['key'];
      if (!$input->covers(new ComponentIdentifier('signature-input', ['key' => $other]))) {
        throw new VerificationFailure(Reason::IncompleteChainedCoverage);
      }
      $inner = $inputs[$other] ?? NULL;
      if ($inner instanceof InnerList) {
        try {
          $innerComponents = SignatureInput::fromMember($other, $inner)->components;
        }
        catch (MalformedSignatureException $e) {
          throw new VerificationFailure(Reason::MalformedHeaders, $e->getMessage());
        }
        foreach ($innerComponents as $innerComponent) {
          if (!$input->covers($innerComponent)) {
            throw new VerificationFailure(Reason::IncompleteChainedCoverage);
          }
        }
      }
    }
  }

  /**
   * Returns the agent URL this signature covers (draft section 5.2.1).
   *
   * @param \Drupal\web_bot_auth\HttpSignature\SignatureInput $input
   *   The signature.
   * @param array{form: string, members: array<string, string|null>} $agentHeader
   *   The parsed Signature-Agent header.
   */
  protected function agentUrl(SignatureInput $input, array $agentHeader): string {
    $wholeField = $input->covers(new ComponentIdentifier('signature-agent'))
      || $input->covers(new ComponentIdentifier('signature-agent', ['sf' => TRUE]));
    switch ($agentHeader['form']) {
      case 'dictionary':
        if (!array_key_exists($input->label, $agentHeader['members'])) {
          throw new VerificationFailure(Reason::MissingSignatureAgent);
        }
        // A member with parameters is ignored (draft -01), leaving no URL.
        $url = $agentHeader['members'][$input->label];
        if ($url === NULL) {
          throw new VerificationFailure(Reason::InvalidSignatureAgent);
        }
        if (!$wholeField && !$input->covers(new ComponentIdentifier('signature-agent', ['key' => $input->label]))) {
          throw new VerificationFailure(Reason::SignatureAgentNotCovered);
        }
        return $url;

      case 'legacy':
        // The earlier sf-string form: one member for the covering signature.
        if (!$input->covers(new ComponentIdentifier('signature-agent'))) {
          throw new VerificationFailure(Reason::SignatureAgentNotCovered);
        }
        return (string) $agentHeader['members'][''];

      case 'invalid':
        throw new VerificationFailure(Reason::InvalidSignatureAgent);

      default:
        throw new VerificationFailure(Reason::MissingSignatureAgent);
    }
  }

  /**
   * Returns the normalized identifier a signature claims, if it names one.
   *
   * @param string $label
   *   The signature label.
   * @param array{form: string, members: array<string, string|null>} $agentHeader
   *   The parsed Signature-Agent header.
   */
  protected static function claimedIdentifier(string $label, array $agentHeader): ?string {
    return self::claimedTarget($label, $agentHeader)?->identifier;
  }

  /**
   * Returns the directory a signature names, if it names a usable one.
   *
   * @param string $label
   *   The signature label.
   * @param array{form: string, members: array<string, string|null>} $agentHeader
   *   The parsed Signature-Agent header.
   */
  protected static function claimedTarget(string $label, array $agentHeader): ?DiscoveryTarget {
    $url = match ($agentHeader['form']) {
      'dictionary' => $agentHeader['members'][$label] ?? NULL,
      'legacy' => $agentHeader['members'][''] ?? NULL,
      default => NULL,
    };
    if ($url === NULL) {
      return NULL;
    }
    try {
      return DiscoveryTarget::fromMemberValue($url);
    }
    catch (InvalidAgentUrlException) {
      return NULL;
    }
  }

  /**
   * Parses Signature-Agent in its dictionary or legacy string form.
   *
   * @return array{form: string, members: array<string, string|null>}
   *   The form ("none", "legacy", "dictionary" or "invalid") and the URL per
   *   label; the legacy form uses the empty label.
   */
  protected static function parseSignatureAgent(?string $header): array {
    if ($header === NULL || trim($header) === '') {
      return ['form' => 'none', 'members' => []];
    }
    try {
      // The forms differ on the wire: a String Item begins with a double
      // quote, a Dictionary member key never does.
      if (str_starts_with(ltrim($header, ' '), '"')) {
        $item = Parser::parseItem($header);
        if (!is_string($item->value)) {
          return ['form' => 'invalid', 'members' => []];
        }
        return ['form' => 'legacy', 'members' => ['' => $item->value]];
      }
      $members = [];
      foreach (Parser::parseDictionary($header) as $key => $member) {
        $members[(string) $key] = $member instanceof Item && is_string($member->value) && $member->parameters === [] ? $member->value : NULL;
      }
      return ['form' => 'dictionary', 'members' => $members];
    }
    catch (ParseException) {
      return ['form' => 'invalid', 'members' => []];
    }
  }

  /**
   * Returns a new parse cache for one request's signatures.
   */
  protected function parseCache(): ParseCache {
    return new ParseCache();
  }

  /**
   * Returns a header's field lines combined, or NULL when absent.
   */
  protected static function combined(Request $request, string $name): ?string {
    $values = array_filter($request->headers->all($name), static fn (?string $value): bool => $value !== NULL);
    return $values === [] ? NULL : implode(', ', array_map('trim', $values));
  }

}
