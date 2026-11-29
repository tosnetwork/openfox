package earning

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"time"

	commerce "github.com/tosnetwork/ai/protocol/pkg/agentcommerce"
	guarantor "github.com/tosnetwork/ai/protocol/pkg/agentguarantor"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
)

type GuarantorObjectSigner interface {
	SignObject(kind, bodyDigest, signatureDomain string, validationTime time.Time) (guarantor.ProfileQualifiedObjectAuthorizationV1, error)
}

// GuarantorActionAuthoritySigner also signs portable stage admissions, which
// carry Action Authority evidence rather than native Agent evidence.
type GuarantorActionAuthoritySigner interface {
	GuarantorObjectSigner
	SignStageActionAdmission(
		bodyDigest string,
		validationTime time.Time,
	) (guarantor.StageActionAdmissionAuthorizationV1, error)
}

// LocalGuarantorObjectSigner signs Guarantor objects with one ML-DSA-44
// controller held in custody. Native Agent authorizations use the
// TOS-AGENT-GUARANTOR-V1 context; stage admissions use the Action Authority
// context, so the controller must be the Action Authority controller when
// this signer is the coordinator's ActionAuthoritySigner.
type LocalGuarantorObjectSigner struct {
	subject         string
	profile         commerce.ProfileRefV1
	signer          mldsa44.Signer
	controller      string
	historicalProof []byte
}

func NewLocalGuarantorObjectSigner(
	subject string,
	profile commerce.ProfileRefV1,
	signer mldsa44.Signer,
	controller string,
	historicalProof []byte,
) (*LocalGuarantorObjectSigner, error) {
	if subject == "" || commerce.ValidateProfileRefV1(profile) != nil || signer == nil || controller == "" ||
		len(historicalProof) == 0 || len(historicalProof) > 64<<10 {
		return nil, errors.New("local Guarantor object signer is invalid")
	}
	return &LocalGuarantorObjectSigner{
		subject: subject, profile: profile, signer: signer, controller: controller,
		historicalProof: append([]byte(nil), historicalProof...),
	}, nil
}

func (signer *LocalGuarantorObjectSigner) statement(
	kind, bodyDigest string,
	validationTime time.Time,
) guarantor.AuthorizationStatementV1 {
	return guarantor.AuthorizationStatementV1{
		SchemaVersion:        1,
		AuthoritySubject:     signer.subject,
		ProfileURI:           signer.profile.ProfileURI,
		ProfileVersion:       signer.profile.ProfileVersion,
		ProfileDigest:        signer.profile.ProfileDigest,
		AuthorizedObjectKind: kind,
		AuthorizedBodyDigest: bodyDigest,
		ValidationTimeUnix:   uint64(validationTime.UTC().Unix()),
	}
}

func (signer *LocalGuarantorObjectSigner) SignObject(kind, bodyDigest, signatureDomain string,
	validationTime time.Time) (guarantor.ProfileQualifiedObjectAuthorizationV1, error) {
	if signer == nil || kind == "" || !canonicalSHA256(bodyDigest) || signatureDomain == "" ||
		validationTime.IsZero() ||
		validationTime.Unix() < 0 {
		return guarantor.ProfileQualifiedObjectAuthorizationV1{}, errors.New("Guarantor signing request is invalid")
	}
	return guarantor.SignObjectAuthorization(context.Background(), signer.statement(kind, bodyDigest, validationTime),
		signatureDomain, signer.signer, signer.controller, signer.historicalProof)
}

// SignStageActionAdmission signs a portable stage admission with the Action
// Authority controller under the stage admission domain.
func (signer *LocalGuarantorObjectSigner) SignStageActionAdmission(bodyDigest string,
	validationTime time.Time,
) (guarantor.StageActionAdmissionAuthorizationV1, error) {
	if signer == nil || !canonicalSHA256(bodyDigest) || validationTime.IsZero() || validationTime.Unix() < 0 {
		return guarantor.StageActionAdmissionAuthorizationV1{}, errors.New(
			"Guarantor stage admission signing request is invalid",
		)
	}
	statement := signer.statement(guarantor.StageActionAdmissionObjectKind, bodyDigest, validationTime)
	message, err := guarantor.NativeAuthorizationMessage(guarantor.StageActionAdmissionSignatureDomain, statement)
	if err != nil {
		return guarantor.StageActionAdmissionAuthorizationV1{}, err
	}
	keyID, signature, err := commerce.SignActionAuthorityMessage(
		context.Background(),
		signer.signer,
		signer.controller,
		message,
	)
	if err != nil {
		return guarantor.StageActionAdmissionAuthorizationV1{}, err
	}
	return guarantor.StageActionAdmissionAuthorizationV1{
		AuthoritySubject:     statement.AuthoritySubject,
		ProfileURI:           statement.ProfileURI,
		ProfileVersion:       statement.ProfileVersion,
		ProfileDigest:        statement.ProfileDigest,
		AuthorizedObjectKind: statement.AuthorizedObjectKind,
		AuthorizedBodyDigest: statement.AuthorizedBodyDigest,
		ValidationTimeUnix:   statement.ValidationTimeUnix,
		EvidenceContentType:  guarantor.ActionAuthorityEvidenceContentType,
		Evidence: guarantor.ActionAuthorityMLDSA44EvidenceV1{
			KeyID: keyID, Signature: signature,
			HistoricalAuthorityProof: append([]byte(nil), signer.historicalProof...),
		},
	}, nil
}

type GuarantorIssueOfferInput struct {
	Request                  guarantor.AuthorizedCoverageQuoteRequestV1
	ProfileArtifact          guarantor.GuarantorServiceProfileArtifactV1
	Agreement                commerce.AgentAgreementBody
	Terms                    guarantor.CoverageTermsV1
	CoverageObligationID     string
	AcceptByUnix             uint64
	ReservationExpiresAtUnix uint64
	ExpiresAtUnix            uint64
	IssuedAtUnix             uint64
}

func validGuarantorUnix(value uint64) bool { return value > 0 && value <= math.MaxInt64 }

type GuarantorProviderCoordinator struct {
	OwnerID                         string
	AgentID                         string
	MandateDigest                   string
	PolicyRevision                  uint64
	Policy                          GuarantorRiskPolicy
	Authority                       EconomicAuthority
	Journal                         *GuarantorJournal
	Signer                          GuarantorObjectSigner
	ActionAuthoritySigner           GuarantorActionAuthoritySigner
	FallbackSigner                  GuarantorObjectSigner
	Resolver                        guarantor.AuthorityKeyResolver
	PublicationResolver             commerce.AgentOperationAuthorityResolver
	AgreementVerifier               commerce.AgreementEvidenceVerifier
	UnderlyingAgreementResolver     guarantor.UnderlyingAgreementResolver
	EvidenceVerifier                GuarantorEvidenceVerifier
	PaymentVerifier                 commerce.PaymentEvidenceVerifier
	Underwriter                     GuarantorUnderwriter
	Eligibility                     GuarantorEligibilityAuthority
	RiskBuckets                     GuarantorRiskBucketAuthority
	CollateralAdapterEnabled        bool
	IndependentCollateralEnabled    bool
	CollateralAdapterProfileDigests []string
	CollateralFinalityVerifier      guarantor.CollateralAdapterFinalityVerifier
	ClosureFailureInjector          GuarantorClosureFailureInjector
}

// GuarantorClosureFailureInjector is used by deterministic crash campaigns.
// Production coordinators leave it nil; it cannot alter protocol data.
type GuarantorClosureFailureInjector interface {
	GuarantorClosureCheckpoint(string) error
}

type GuarantorEvidenceVerifier interface {
	VerifyGuarantorEvidence(context.Context, string, string, string, string) error
}

type GuarantorUnderwriter interface {
	EstimateGuarantorRisk(context.Context, guarantor.AuthorizedCoverageQuoteRequestV1, guarantor.ServiceProfileV1,
		commerce.AgentAgreementBody, time.Time) (GuarantorRiskEstimate, error)
}

type GuarantorEligibilityAuthority interface {
	// FreshEligibilityProofSet must return byte-identical historical finality
	// evidence when called again with the same purpose, subjects and instant.
	// Recovery refuses a reconstructed signed result if those bytes differ.
	FreshEligibilityProofSet(context.Context, string, []string, time.Time) ([]byte, error)
}

type GuarantorRiskBucketAuthority interface {
	RiskBucketDigests(context.Context, guarantor.AuthorizedCoverageQuoteRequestV1,
		commerce.AgentAgreementBody) (string, string, error)
}

type GuarantorClaimAdmissionResult struct {
	ClaimDigest         string
	IngressReceipt      guarantor.AuthorizedClaimSubmissionIngressReceiptV1
	AdmissionReceipt    guarantor.AuthorizedClaimAdmissionReceiptV1
	IngressResolution   commerce.ActionResolution
	AdmissionResolution commerce.ActionResolution
}

type GuarantorActivateCoverageInput struct {
	Offer                           guarantor.AuthorizedFirmCoverageOfferV1
	AcceptanceReceipt               guarantor.AuthorizedCoverageAcceptanceReceiptV1
	UnderlyingAgreement             commerce.AgentAgreementBody
	UnderlyingAuthorizationEvidence guarantor.GuarantorAgreementAuthorizationEvidenceSetV1
	PrerequisiteEvidenceSet         *guarantor.CanonicalGuarantorEvidenceSetV1
	CollateralLockEvidence          *guarantor.AuthorizedCollateralEvidenceV1
	// CollateralControlEvidence and OperationalIndependenceEvidence are the
	// other collateral prerequisites the prerequisite set names by descriptor.
	// The journal stores every named prerequisite with the activation and
	// serves it to each later verification of this coverage.
	CollateralControlEvidence       *guarantor.AuthorizedCollateralControlEvidenceV1
	OperationalIndependenceEvidence *guarantor.AuthorizedGuarantorOperationalIndependenceEvidenceV1
	ActivatedAtUnix                 uint64
}

// ActivateCoverage performs the accepted->active and not_open->open changes in
// one durable journal CAS. The returned envelope is portable: a beneficiary
// can verify the exact request, action, writer generation and terminal result
// without trusting the provider's private journal.
func (coordinator *GuarantorProviderCoordinator) ActivateCoverage(ctx context.Context, input GuarantorActivateCoverageInput,
	fence commerce.WriterFence) (guarantor.AuthorizedCoverageActivationEvidenceV1, commerce.ActionResolution, error) {
	if err := ctx.Err(); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Signer == nil ||
		coordinator.Resolver == nil || coordinator.PublicationResolver == nil || coordinator.AgreementVerifier == nil ||
		coordinator.UnderlyingAgreementResolver == nil || coordinator.Eligibility == nil ||
		input.ActivatedAtUnix == 0 {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor activation coordinator is incomplete")
	}
	if !validGuarantorUnix(input.ActivatedAtUnix) || !validGuarantorUnix(input.AcceptanceReceipt.Body.AcceptedAtUnix) {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor activation time is outside the supported Unix range")
	}
	activatedAt := time.Unix(int64(input.ActivatedAtUnix), 0).UTC()
	if err := coordinator.Authority.ConfirmCurrentWriterFence(fence, activatedAt); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	// A call that stopped after preparing this activation resumes from its
	// plan: the coverage is activated at the plan's time, under the plan's
	// fence, whatever time and fence the repeated call arrives with.
	planned, err := coordinator.plannedAction(guarantorPlanCoverageActivation,
		input.AcceptanceReceipt.Body.CoverageAgreementBodyDigest, "", fence)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	input.ActivatedAtUnix = planned.atUnix(input.ActivatedAtUnix)
	fence, activatedAt = planned.fence(fence), planned.at(activatedAt)
	if err := guarantor.VerifyFirmOffer(input.Offer, input.Offer.AuthorizedQuoteRequest,
		input.AcceptanceReceipt.AuthorizedAcceptanceRequest.CoverageAgreementBody, coordinator.Resolver,
		coordinator.PublicationResolver, coordinator.UnderlyingAgreementResolver, coordinator.AgreementVerifier,
		time.Unix(int64(input.AcceptanceReceipt.Body.AcceptedAtUnix), 0).UTC()); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	if err := guarantor.VerifyCoverageAcceptanceReceiptV1(input.AcceptanceReceipt, input.Offer,
		coordinator.AgreementVerifier, coordinator.Resolver, coordinator.Authority, activatedAt); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	terms := input.Offer.CoverageTerms
	if input.PrerequisiteEvidenceSet != nil &&
		guarantor.ValidateCanonicalGuarantorEvidenceSetV1(*input.PrerequisiteEvidenceSet) != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New(
			"Guarantor activation schedule or prerequisite evidence is invalid",
		)
	}
	underlyingDigest, err := commerce.AgreementBodyDigest(input.UnderlyingAgreement)
	if err != nil || underlyingDigest != terms.UnderlyingAgreementBodyDigest {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("underlying Agreement differs from the accepted coverage")
	}
	if err := commerce.ValidateAgreementAuthorization(commerce.AgentAgreement{Body: input.UnderlyingAgreement,
		AuthorizationEvidence: input.UnderlyingAuthorizationEvidence.Evidence}, coordinator.AgreementVerifier, activatedAt); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("underlying Agreement authorization is incomplete")
	}
	if err := guarantor.VerifyCoveredUnderlyingAgreementV1(commerce.AgentAgreement{Body: input.UnderlyingAgreement,
		AuthorizationEvidence: input.UnderlyingAuthorizationEvidence.Evidence}, terms.UnderlyingAgreementBodyDigest,
		terms.CoveredPartyAgentID, terms.GuarantorAgentID, terms.CoveredObligationIDs,
		coordinator.AgreementVerifier, activatedAt); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	agreementDigest := input.AcceptanceReceipt.Body.CoverageAgreementBodyDigest
	collateralEvidenceDigest := ""
	switch terms.SelectedAssuranceLevel {
	case guarantor.AssuranceUnsecuredSigned:
		if input.CollateralLockEvidence != nil {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("unsecured Guarantor activation carries collateral evidence")
		}
	case guarantor.AssuranceCollateralAttested, guarantor.AssuranceIndependentlyEnforced:
		if !coordinator.CollateralAdapterEnabled || input.CollateralLockEvidence == nil || terms.CollateralTerms == nil ||
			coordinator.CollateralFinalityVerifier == nil ||
			(terms.SelectedAssuranceLevel == guarantor.AssuranceIndependentlyEnforced && !coordinator.IndependentCollateralEnabled) ||
			!containsString(coordinator.CollateralAdapterProfileDigests, terms.CollateralTerms.CustodyAdapterProfile.ProfileDigest) {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("selected Guarantor collateral Adapter is not owner-enabled")
		}
		if err := guarantor.VerifyCollateralEvidenceV1(*input.CollateralLockEvidence, terms,
			coordinator.Resolver, coordinator.Authority, activatedAt, coordinator.CollateralFinalityVerifier, false); err != nil {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
		}
		collateral := input.CollateralLockEvidence
		if collateral.Body.CoverageAgreementBodyDigest != agreementDigest ||
			collateral.Body.CollateralObligationID != terms.CollateralObligationID || collateral.Body.TransitionKind != "lock" ||
			collateral.ResultingPositionState.Status != guarantor.CollateralLocked ||
			collateral.ResultingPositionState.AllocatedAmount != terms.CollateralTerms.Amount {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor activation collateral lock differs from accepted terms")
		}
		collateralEvidenceDigest, err = guarantor.CollateralEvidenceDigestV1(*collateral)
		if err != nil || input.PrerequisiteEvidenceSet == nil ||
			!guarantorEvidenceSetContains(*input.PrerequisiteEvidenceSet, collateralEvidenceDigest) {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor collateral lock is absent from activation prerequisites")
		}
	default:
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("unsupported Guarantor assurance level")
	}
	prerequisiteObjects, err := guarantorActivationPrerequisites(input.PrerequisiteEvidenceSet, input.CollateralLockEvidence,
		input.CollateralControlEvidence, input.OperationalIndependenceEvidence)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	var coverage GuarantorCoveragePosition
	_, _, coverages, snapshotErr := coordinator.Journal.Snapshot()
	if snapshotErr != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, snapshotErr
	}
	for _, candidate := range coverages {
		if candidate.Record.CoverageAgreementBodyDigest == agreementDigest {
			coverage = candidate
		}
	}
	// An activation repeated after it was committed gets the committed
	// evidence: the coverage is no longer pending.
	if committed, committedResolution, replayed, replayErr := coordinator.committedCoverageActivation(coverage,
		input); replayErr != nil || replayed {
		return committed, committedResolution, replayErr
	}
	if input.ActivatedAtUnix < input.AcceptanceReceipt.Body.AcceptedAtUnix ||
		input.ActivatedAtUnix > terms.CoverageStartsAtUnix {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New(
			"Guarantor activation schedule is invalid",
		)
	}
	if coverage.Record.CoverageStatus != guarantor.CoveragePendingAuthorization ||
		coverage.Record.ClaimFilingStatus != guarantor.FilingNotOpen {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor coverage is not pending activation")
	}
	if len(terms.PremiumObligationIDs) > 0 && input.PrerequisiteEvidenceSet == nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor activation fee prerequisite evidence is absent")
	}
	prerequisiteDigest := ""
	if input.PrerequisiteEvidenceSet != nil {
		prerequisiteDigest, _ = guarantor.CanonicalGuarantorEvidenceSetDigestV1(*input.PrerequisiteEvidenceSet)
		if coordinator.EvidenceVerifier == nil || coordinator.EvidenceVerifier.VerifyGuarantorEvidence(ctx,
			"coverage-activation-prerequisites", prerequisiteDigest, agreementDigest, coverage.Record.CoverageObligationID) != nil {
			return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New("Guarantor activation prerequisites did not verify")
		}
	}
	acceptanceDigest, _ := guarantor.CoverageAcceptanceReceiptDigestV1(input.AcceptanceReceipt)
	offerDigest, _ := guarantor.FirmOfferDigest(input.Offer)
	exposureDigest, _ := guarantor.ExposureAdmissionReceiptDigestV1(input.Offer.ExposureAdmissionReceipt)
	underlyingEvidenceDigest, _ := guarantor.AgreementAuthorizationEvidenceSetDigestV1(input.UnderlyingAuthorizationEvidence)
	commitment := guarantor.CoverageEndCommitmentV1{SchemaVersion: 1, CoverageAgreementBodyDigest: agreementDigest,
		CoverageObligationID: coverage.Record.CoverageObligationID, CoverageStateDomainDigest: terms.CoverageStateDomainDigest,
		EndBranch: "scheduled", IncidentEligibilityEndsAtUnix: terms.CoverageEndsAtUnix}
	endDigest, _ := guarantor.CoverageEndCommitmentDigestV1(commitment)
	refs := []guarantor.TransitionEvidenceDigestRefV1{
		{EvidenceRole: "acceptance_receipt", DigestKind: "authorized_envelope", ObjectDigest: acceptanceDigest},
		{EvidenceRole: "exposure_receipt", DigestKind: "authorized_envelope", ObjectDigest: exposureDigest},
		{EvidenceRole: "firm_offer", DigestKind: "authorized_envelope", ObjectDigest: offerDigest},
		{EvidenceRole: "underlying_agreement_authorization", DigestKind: "canonical_set", ObjectDigest: underlyingEvidenceDigest},
		{EvidenceRole: "coverage_end_commitment", DigestKind: "canonical_object", ObjectDigest: endDigest},
	}
	if prerequisiteDigest != "" {
		refs = append(refs, guarantor.TransitionEvidenceDigestRefV1{EvidenceRole: "activation_prerequisites",
			DigestKind: "canonical_set", ObjectDigest: prerequisiteDigest})
	}
	if collateralEvidenceDigest != "" {
		refs = append(refs, guarantor.TransitionEvidenceDigestRefV1{EvidenceRole: "collateral_lock",
			DigestKind: "authorized_envelope", ObjectDigest: collateralEvidenceDigest})
	}
	sort.Slice(refs, func(i, j int) bool {
		left, _ := guarantor.Canonical(refs[i])
		right, _ := guarantor.Canonical(refs[j])
		return string(left) < string(right)
	})
	projection := guarantor.TransitionEvidenceProjectionV1{SchemaVersion: 1, Purpose: "coverage-activation",
		CoverageAgreementBodyDigest: agreementDigest, ObligationID: coverage.Record.CoverageObligationID,
		TargetState: "active", EvidenceDigests: refs}
	projectionDigest, err := guarantor.TransitionEvidenceProjectionDigestV1(projection)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	actionBody := guarantor.CoverageActivationActionBodyV1{SchemaVersion: 1, UnderlyingAgreementBody: input.UnderlyingAgreement,
		UnderlyingAuthorizationEvidenceSet: input.UnderlyingAuthorizationEvidence,
		AuthorizedAcceptanceReceipt:        input.AcceptanceReceipt, PrerequisiteEvidenceSet: input.PrerequisiteEvidenceSet,
		TargetCoverageEndCommitment: commitment, TransitionEvidenceProjection: projection,
		ExpectedCoverageRevision: coverage.Record.CoverageRevision, TargetCoverageRevision: coverage.Record.CoverageRevision + 1,
		ExpectedClaimFilingState: "not_open", TargetClaimFilingState: "open",
		ExpectedClaimFilingStateRevision: coverage.Record.FilingStateRevision,
		TargetClaimFilingStateRevision:   coverage.Record.FilingStateRevision + 1}
	canonicalRequest, err := guarantor.Canonical(actionBody)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	fields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
		"agreement_body_digest": commerce.Digest32(agreementDigest), "obligation_id": commerce.ID(coverage.Record.CoverageObligationID),
		"expected_state_revision": commerce.U64(coverage.Record.CoverageRevision), "target_state": commerce.State("active"),
		"evidence_set_digest": commerce.Digest32(projectionDigest)}
	action, err := coordinator.authorizePlannedAction(planned, coordinator.OwnerID, coordinator.AgentID,
		"conditional.obligation.transition", fields, canonicalRequest, fence, coverage.Record.LastEvidenceDigest,
		minUint64(terms.CoverageEndsAtUnix, fence.Body.ExpiresAtUnix))
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	activationDomainID, err := guarantor.ActivationAdmissionDomainIDV1(agreementDigest)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	activationAdmission, err := coordinator.Journal.BeginAdmission(activationDomainID, action.StableActionID,
		action.ExactRequestDigest, activatedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	// A durable admission may predate this call even when its action plan
	// was not stored. Receipt, eligibility, plan and stage use that one time.
	if !guarantorPlanTimeInLease(activationAdmission.ReceivedAtUnix, action, fence) {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New(
			"Guarantor activation admission time is outside its writer lease",
		)
	}
	input.ActivatedAtUnix = activationAdmission.ReceivedAtUnix
	activatedAt = time.Unix(int64(activationAdmission.ReceivedAtUnix), 0).UTC()
	rawEligibilityProof, err := coordinator.Eligibility.FreshEligibilityProofSet(ctx, "coverage-activation",
		[]string{terms.GuarantorAgentID, terms.CoveredPartyAgentID, terms.BeneficiaryAgentID}, activatedAt)
	if err != nil || len(rawEligibilityProof) == 0 || len(rawEligibilityProof) > 64<<10 {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, errors.New(
			"fresh Guarantor activation eligibility proof is unavailable",
		)
	}
	eligibilityProofSet, err := buildGuarantorEligibilityProofSet(rawEligibilityProof, action, acceptanceDigest,
		[]string{terms.GuarantorAgentID, terms.CoveredPartyAgentID, terms.BeneficiaryAgentID}, "coverage-activation",
		action.ExactRequestDigest, terms.CoverageStateDomainDigest, terms.LifecycleAuthorizationProfile,
		activationDomainID, activationAdmission.Sequence, input.ActivatedAtUnix)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, commerce.ActionResolution{}, err
	}
	resolution, err := coordinator.admitPlannedAction(planned, action, fields, canonicalRequest, fence, activatedAt)
	if err != nil {
		if commerce.ValidateActionResolution(resolution) == nil && resolution.State != commerce.ActionTerminal &&
			isGuarantorAdmissionTerminal(resolution.State) {
			// Recording the terminal result is best effort here, but a commit
			// left without a confirmed sync is reported with the failure.
			_, resolveErr := coordinator.Journal.ResolveAdmission(activationDomainID, resolution)
			err = errors.Join(err, guarantorJournalDurabilityError(resolveErr))
		}
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	actionDigest, err := commerce.AuthorizedActionDigest(action)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	resolution, err = coordinator.settlePlannedAction(resolution, action, actionDigest, []string{actionDigest})
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	if _, err = coordinator.Journal.ResolveAdmission(activationDomainID, resolution); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	stage, err := coordinator.buildGuarantorStage(terms, "coverage_activation",
		"application/vnd.tos.service.agent-guarantor-coverage-activation-action.v1+cbor", canonicalRequest,
		action, resolution, fence, activatedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	coverageAuthorizationDigest, _ := guarantor.AgreementAuthorizationEvidenceSetDigestV1(
		input.AcceptanceReceipt.AuthorizedAcceptanceRequest.AuthorizationEvidenceSet)
	eligibilityDigest, _ := guarantor.AuthorityAdmissionEligibilityProofSetDigestV1(eligibilityProofSet)
	body := guarantor.CoverageActivationEvidenceBodyV1{SchemaVersion: 1, AuthorityID: action.AuthorityID,
		CoverageAgreementBodyDigest: agreementDigest, CoverageObligationID: coverage.Record.CoverageObligationID,
		CoverageStateDomainDigest: terms.CoverageStateDomainDigest, AuthorizationEvidenceSetDigest: coverageAuthorizationDigest,
		UnderlyingAgreementBodyDigest: underlyingDigest, UnderlyingAuthorizationEvidenceSetDigest: underlyingEvidenceDigest,
		AuthorizedFirmOfferEnvelopeDigest: offerDigest, AcceptanceReceiptDigest: acceptanceDigest, ExposureReceiptDigest: exposureDigest,
		PrerequisiteEvidenceSetDigest: prerequisiteDigest, SelectedAssuranceLevel: terms.SelectedAssuranceLevel,
		SelectedClaimProfileDigest: terms.SelectedClaimProfileDigest, TransitionEvidenceProjectionDigest: projectionDigest,
		AuthorizedActionDigest: actionDigest, StableActionID: action.StableActionID, ExactRequestDigest: action.ExactRequestDigest,
		WriterGeneration: action.WriterGeneration, WriterFenceDigest: action.WriterFenceDigest,
		PriorCoverageRevision: coverage.Record.CoverageRevision, ActivatedCoverageRevision: coverage.Record.CoverageRevision + 1,
		PriorClaimFilingState: "not_open", ActivatedClaimFilingState: "open",
		PriorClaimFilingStateRevision:        coverage.Record.FilingStateRevision,
		ActivatedClaimFilingStateRevision:    coverage.Record.FilingStateRevision + 1,
		ResultingCoverageEndCommitmentDigest: endDigest, ActivatedAtUnix: input.ActivatedAtUnix,
		CoverageEndsAtUnix: terms.CoverageEndsAtUnix, AuthorityAdmissionEligibilityProofSetDigest: eligibilityDigest}
	bodyDigest, _ := guarantor.Digest("tos.service.agent-guarantor-activation-evidence-body.v1", body)
	authorization, err := coordinator.Signer.SignObject("activation-evidence", bodyDigest,
		"tos.service.agent-guarantor-activation-evidence-signature.v1", activatedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	evidence := guarantor.AuthorizedCoverageActivationEvidenceV1{Body: body, StageActionAdmissionEvidence: stage,
		UnderlyingAgreementBody: input.UnderlyingAgreement, AuthorizedAcceptanceReceipt: input.AcceptanceReceipt,
		CoverageEndCommitment: commitment, UnderlyingAuthorizationEvidenceSet: input.UnderlyingAuthorizationEvidence,
		PrerequisiteEvidenceSet: input.PrerequisiteEvidenceSet, TransitionEvidenceProjection: projection,
		AuthorityAdmissionEligibilityProofSet: eligibilityProofSet,
		Authorizations:                        []guarantor.ProfileQualifiedObjectAuthorizationV1{authorization}}
	// The prerequisites are verified from the bytes this commit stores, so a
	// later verification from the journal sees exactly what was verified here.
	activationResolver := coordinator.pendingResolverFor(agreementDigest, prerequisiteObjects)
	if err := guarantor.VerifyCoverageActivationEvidenceV1(evidence, input.Offer, coordinator.AgreementVerifier,
		activationResolver, coordinator.Authority, coordinator.CollateralFinalityVerifier, activatedAt); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	if _, err := coordinator.Journal.CommitActivationEvidence(agreementDigest, coverage.Record.CoverageRevision,
		coverage.Record.FilingStateRevision, evidence, prerequisiteObjects); err != nil {
		return guarantor.AuthorizedCoverageActivationEvidenceV1{}, resolution, err
	}
	return evidence, resolution, nil
}

func (coordinator *GuarantorProviderCoordinator) AdmitClaim(ctx context.Context, agreementDigest string,
	claim guarantor.AuthorizedCoverageClaimV1, fence commerce.WriterFence) (GuarantorClaimAdmissionResult, error) {
	if err := ctx.Err(); err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Resolver == nil ||
		coordinator.Signer == nil || coordinator.Eligibility == nil ||
		!canonicalSHA256(agreementDigest) {
		return GuarantorClaimAdmissionResult{}, errors.New("Guarantor claim coordinator is incomplete")
	}
	now := coordinator.Authority.AuthorityNow()
	if now.IsZero() || coordinator.Authority.ConfirmCurrentWriterFence(fence, now) != nil {
		return GuarantorClaimAdmissionResult{}, errors.New("Guarantor claim writer is stale")
	}
	var coverage GuarantorCoveragePosition
	_, _, positions, snapshotErr := coordinator.Journal.Snapshot()
	if snapshotErr != nil {
		return GuarantorClaimAdmissionResult{}, snapshotErr
	}
	for _, candidate := range positions {
		if candidate.Record.CoverageAgreementBodyDigest == agreementDigest {
			coverage = candidate
		}
	}
	// A claim repeated after its admission was committed gets the committed
	// receipts: its ingress and admission actions are terminal and the logs it
	// was sequenced into have advanced.
	if committed, replayed, replayErr := coordinator.committedClaimAdmission(coverage,
		claim); replayErr != nil || replayed {
		return committed, replayErr
	}
	// A claim admission makes two actions terminal, the ingress and the
	// admission, and each has its own plan. A call that stopped after
	// preparing either resumes from it, with that plan's action, fence and
	// time; an action without a plan is authorized by this call.
	revisionKey := guarantorClaimRevisionKey(claim.Body.ClaimID, claim.Body.ClaimRevision)
	ingressPlan, err := coordinator.plannedAction(guarantorPlanClaimIngress, agreementDigest, revisionKey, fence)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	admissionPlan, err := coordinator.plannedAction(guarantorPlanClaimAdmission, agreementDigest, revisionKey, fence)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	callFence, callNow := fence, now
	fence, now = ingressPlan.fence(callFence), ingressPlan.at(callNow)
	if coverage.Record.CoverageAgreementBodyDigest == "" ||
		guarantor.VerifyClaim(claim, coverage.Terms, agreementDigest, coverage.Record.CoverageObligationID,
			coordinator.Resolver, now) != nil {
		return GuarantorClaimAdmissionResult{}, errors.New("Guarantor claim is not valid for the active coverage")
	}
	claimDigest, err := guarantor.ClaimEnvelopeDigest(claim)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	canonicalClaimEnvelope, err := guarantor.Canonical(claim)
	if err != nil || uint64(len(canonicalClaimEnvelope)) > coverage.Terms.ClaimClosureCapacity.MaximumAdmittedClaimEnvelopeBytes {
		if err == nil {
			err = errors.New("Guarantor claim exceeds the accepted envelope bound")
		}
		return GuarantorClaimAdmissionResult{}, err
	}
	ingressRequest := guarantor.ClaimSubmissionIngressActionBodyV1{SchemaVersion: 1,
		AuthorizedClaim: claim, TargetIngressState: "received"}
	canonicalClaim, err := guarantor.Canonical(ingressRequest)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	ingressFields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
		"agreement_body_digest": commerce.Digest32(agreementDigest), "obligation_id": commerce.ID(coverage.Record.CoverageObligationID),
		"claim_id": commerce.ID(claim.Body.ClaimID), "claim_revision": commerce.U64(claim.Body.ClaimRevision)}
	ingressAction, err := coordinator.authorizePlannedAction(ingressPlan, coordinator.OwnerID, coordinator.AgentID,
		"conditional.claim.ingress", ingressFields, canonicalClaim, fence, coverage.Record.LastEvidenceDigest,
		claim.Body.ExpiresAtUnix)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	ingressLogID, err := guarantor.ClaimIngressLogIDV1(agreementDigest, coverage.Record.CoverageObligationID,
		func() string {
			if claim.Body.ClaimRevision == 1 {
				return ""
			}
			return claim.Body.ClaimID
		}())
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	// The ingress log is the one record of when the claim was received: its
	// root, which the receipt binds, covers the time of the entry. A call
	// repeated after the entry was written, even one that starts again
	// because its plan never reached the authority, gets the entry it
	// wrote, and the receipt takes its time from that entry, not from the
	// call. The plan and stage admission use that same time inside the fence.
	ingressEntry, err := coordinator.Journal.BeginClaimIngressAdmission(ingressLogID, ingressAction.StableActionID,
		ingressAction.ExactRequestDigest, now)
	if err != nil {
		return GuarantorClaimAdmissionResult{}, err
	}
	if !validGuarantorUnix(ingressEntry.ReceivedAtUnix) {
		return GuarantorClaimAdmissionResult{}, errors.New("Guarantor claim ingress log entry has an invalid time")
	}
	if !guarantorPlanTimeInLease(ingressEntry.ReceivedAtUnix, ingressAction, fence) {
		return GuarantorClaimAdmissionResult{}, errors.New("Guarantor claim ingress time is outside its writer lease")
	}
	ingressReceivedAt := time.Unix(int64(ingressEntry.ReceivedAtUnix), 0).UTC()
	ingressResolution, err := coordinator.admitPlannedAction(ingressPlan, ingressAction, ingressFields, canonicalClaim,
		fence, ingressReceivedAt)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressResolution, err = coordinator.settlePlannedAction(ingressResolution, ingressAction, claimDigest,
		[]string{claimDigest})
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	if _, err = coordinator.Journal.ResolveAdmission(ingressLogID, ingressResolution); err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	priorIngressRoot, admittedIngressRoot, ingressSequence, err := coordinator.Journal.AdmissionEntryRoots(
		ingressLogID, ingressAction.StableActionID)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressActionDigest, err := commerce.AuthorizedActionDigest(ingressAction)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	rawIngressEligibility, err := coordinator.Eligibility.FreshEligibilityProofSet(ctx, "claim-submission-ingress",
		coverage.Terms.ClaimIngressAuthoritySubjects, ingressReceivedAt)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressEligibility, err := buildGuarantorEligibilityProofSet(rawIngressEligibility, ingressAction, claimDigest,
		coverage.Terms.ClaimIngressAuthoritySubjects, "claim-ingress-receipt", claimDigest,
		coverage.Terms.ClaimIngressProfile.ProfileDigest, coverage.Terms.ClaimIngressProfile,
		ingressLogID, ingressSequence, ingressEntry.ReceivedAtUnix)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressEligibilityDigest, err := guarantor.AuthorityAdmissionEligibilityProofSetDigestV1(ingressEligibility)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressStateDomain, err := guarantor.ClaimIngressStateDomainDigestV1(agreementDigest, coverage.Record.CoverageObligationID)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressStage, err := coordinator.buildGuarantorStage(coverage.Terms, "claim_submission_ingress",
		"application/vnd.tos.service.agent-guarantor-claim-ingress-action.v1+cbor", canonicalClaim,
		ingressAction, ingressResolution, fence, ingressReceivedAt)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	claimBodyDigest, err := guarantor.ClaimBodyDigest(claim.Body)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressKind := "revision"
	if claim.Body.ClaimRevision == 1 {
		ingressKind = "initial"
	}
	ingressBody := guarantor.ClaimSubmissionIngressReceiptBodyV1{SchemaVersion: 1,
		AuthorityID: ingressAction.AuthorityID, CoverageAgreementBodyDigest: agreementDigest,
		CoverageObligationID: coverage.Record.CoverageObligationID, ClaimID: claim.Body.ClaimID,
		ClaimRevision: claim.Body.ClaimRevision, IngressKind: ingressKind, ClaimBodyDigest: claimBodyDigest,
		AuthorizedClaimEnvelopeDigest: claimDigest, IngressStateDomainDigest: ingressStateDomain,
		ClaimIngressLogID: ingressLogID, ClaimIngressSequence: ingressSequence,
		PriorClaimIngressLogRoot: priorIngressRoot, AdmittedClaimIngressLogRoot: admittedIngressRoot,
		IngressSlotRevision: 1, State: "received", AuthorizedActionDigest: ingressActionDigest,
		StableActionID: ingressAction.StableActionID, ExactRequestDigest: ingressAction.ExactRequestDigest,
		WriterGeneration: ingressAction.WriterGeneration, WriterFenceDigest: ingressAction.WriterFenceDigest,
		ReceivedAtUnix: uint64(now.Unix()), AuthorityAdmissionEligibilityProofSetDigest: ingressEligibilityDigest}
	// Received when its log entry says, as the log roots above bind.
	ingressBody.ReceivedAtUnix = ingressEntry.ReceivedAtUnix
	ingressBodyDigest, err := guarantor.Digest("tos.service.agent-guarantor-claim-ingress-receipt-body.v1", ingressBody)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressAuthorization, err := coordinator.Signer.SignObject("claim-ingress-receipt", ingressBodyDigest,
		"tos.service.agent-guarantor-claim-ingress-receipt-signature.v1", now)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	ingressReceipt := guarantor.AuthorizedClaimSubmissionIngressReceiptV1{Body: ingressBody,
		StageActionAdmissionEvidence: ingressStage, AuthorizedClaim: claim,
		AuthorityAdmissionEligibilityProofSet: ingressEligibility,
		Authorizations:                        []guarantor.ProfileQualifiedObjectAuthorizationV1{ingressAuthorization}}
	// The admission action carries the complete ingress receipt, so its
	// identity depends on that receipt's exact bytes. A call that resumes a
	// planned admission therefore takes the ingress receipt and the authority
	// instance from the plan's request, not the ones rebuilt above, and only
	// if the rebuilt receipt has the same body.
	var plannedAdmission guarantor.ClaimSubmissionActionBodyV1
	if admissionPlan.resuming() {
		if err = guarantor.Unmarshal(admissionPlan.resume.CanonicalRequest, &plannedAdmission); err != nil {
			return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution},
				fmt.Errorf("decode the planned Guarantor claim admission request: %w", err)
		}
		plannedIngress := plannedAdmission.AuthorityInstanceEffect.AuthorizedClaimIngressReceipt
		if !sameJSON(plannedIngress.Body, ingressReceipt.Body) {
			return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution},
				errors.New("planned Guarantor claim admission carries another ingress receipt than the one rebuilt")
		}
		ingressReceipt = plannedIngress
	}
	fence, now = admissionPlan.fence(callFence), admissionPlan.at(callNow)
	ingressReceiptDigest, err := guarantor.ClaimIngressReceiptDigestV1(ingressReceipt)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	preview, err := coordinator.Journal.PreviewClaimAdmission(agreementDigest, claim, claimDigest)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution}, err
	}
	if coverage.ActivationEvidence == nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution},
			errors.New("Guarantor claim has no portable activation predecessor")
	}
	effect := guarantor.ClaimSubmissionAuthorityInstanceEffectV1{SchemaVersion: 1,
		AuthorizedClaimIngressReceipt: ingressReceipt, AuthorizedCoverageActivationEvidence: *coverage.ActivationEvidence,
		ExpectedCoverageEndCommitment: coverage.ActivationEvidence.CoverageEndCommitment,
		ExpectedCoverageRevision:      preview.PriorCoverageRevision}
	canonicalEffect, err := guarantor.Canonical(effect)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution}, err
	}
	effectDigest, err := commerce.DownstreamEffectDescriptorDigest(canonicalEffect)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution}, err
	}
	// The instance of a planned admission is the one its request names: the
	// authority allocates only under the current writer fence, and the plan's
	// request digest covers the instance.
	instance := plannedAdmission.AuthorityInstanceRecord
	if !admissionPlan.resuming() {
		instance, err = coordinator.Authority.AllocateInstance(commerce.AuthorityInstanceAllocationRequest{
			OwnerID: coordinator.OwnerID, AgentID: coordinator.AgentID, PurposeKind: "conditional.claim.submit",
			MandateDigest: coordinator.MandateDigest, ApprovalDigestOrZero: zeroSHA256Digest(),
			DownstreamEffectDescriptorDigest: effectDigest, PredecessorAuthorityInstanceID: zeroSHA256Digest(),
		}, fence)
		if err != nil {
			return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
		}
	}
	admissionRequestBody := guarantor.ClaimSubmissionActionBodyV1{SchemaVersion: 1,
		AuthorityInstanceID: instance.AuthorityInstanceID, AuthorityInstanceRecord: instance,
		AuthorityInstanceEffect: effect}
	admissionRequest, err := guarantor.Canonical(admissionRequestBody)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution}, err
	}
	admissionFields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
		"agreement_body_digest": commerce.Digest32(agreementDigest), "obligation_id": commerce.ID(coverage.Record.CoverageObligationID),
		"authority_instance_id": commerce.Digest32(instance.AuthorityInstanceID), "claim_body_digest": commerce.Digest32(claimBodyDigest)}
	admissionAction, err := coordinator.authorizePlannedAction(admissionPlan, coordinator.OwnerID, coordinator.AgentID,
		"conditional.claim.submit", admissionFields, admissionRequest, fence, ingressReceiptDigest,
		claim.Body.ExpiresAtUnix)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressResolution: ingressResolution}, err
	}
	admissionResolution, err := coordinator.admitPlannedAction(admissionPlan, admissionAction, admissionFields,
		admissionRequest, fence, now)
	if err != nil {
		return GuarantorClaimAdmissionResult{
			IngressResolution: ingressResolution, AdmissionResolution: admissionResolution,
		}, err
	}
	admissionResolution, err = coordinator.settlePlannedAction(admissionResolution, admissionAction, claimDigest,
		[]string{claimDigest})
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionActionDigest, err := commerce.AuthorizedActionDigest(admissionAction)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	rawAdmissionEligibility, err := coordinator.Eligibility.FreshEligibilityProofSet(ctx, "claim-admission",
		coverage.Terms.ClaimAdmissionAuthoritySubjects, now)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionEligibility, err := buildGuarantorEligibilityProofSet(rawAdmissionEligibility, admissionAction,
		ingressReceiptDigest, coverage.Terms.ClaimAdmissionAuthoritySubjects, "claim-admission-receipt", claimDigest,
		coverage.Terms.ClaimAdmissionProfile.ProfileDigest, coverage.Terms.ClaimAdmissionProfile,
		coverage.Terms.CoverageStateDomainDigest, preview.ClaimRevisionAdmissionSequence, uint64(now.Unix()))
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionEligibilityDigest, err := guarantor.AuthorityAdmissionEligibilityProofSetDigestV1(admissionEligibility)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionStageName := "claim_revision_admission"
	if preview.Initial {
		admissionStageName = "initial_claim_admission"
	}
	admissionStage, err := coordinator.buildGuarantorStage(coverage.Terms, admissionStageName,
		"application/vnd.tos.service.agent-guarantor-claim-admission-action.v1+cbor", admissionRequest,
		admissionAction, admissionResolution, fence, now)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	endDigest, err := guarantor.CoverageEndCommitmentDigestV1(effect.ExpectedCoverageEndCommitment)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionKind := "revision"
	if preview.Initial {
		admissionKind = "initial"
	}
	admissionBody := guarantor.ClaimAdmissionReceiptBodyV1{SchemaVersion: 1,
		AuthorityID: admissionAction.AuthorityID, CoverageAgreementBodyDigest: agreementDigest,
		CoverageObligationID: coverage.Record.CoverageObligationID, ClaimID: claim.Body.ClaimID,
		AuthorizedClaimEnvelopeDigest: claimDigest, ClaimSubmissionIngressReceiptDigest: ingressReceiptDigest,
		AuthorityInstanceID: instance.AuthorityInstanceID, AuthorityInstanceAllocationRequestDigest: instance.RequestDigest,
		AuthorizedActionDigest: admissionActionDigest, StableActionID: admissionAction.StableActionID,
		ExactRequestDigest: admissionAction.ExactRequestDigest, PriorCoverageRevision: preview.PriorCoverageRevision,
		AdmittedCoverageRevision: preview.AdmittedCoverageRevision, PriorCoverageEndCommitmentDigest: endDigest,
		ResultingCoverageEndCommitmentDigest: endDigest, PriorClaimRevision: preview.PriorClaimRevision,
		AdmittedClaimRevision: preview.AdmittedClaimRevision, AdmissionKind: admissionKind,
		ClaimAdmissionLogID: preview.ClaimAdmissionLogID, ClaimAdmissionSequence: preview.ClaimAdmissionSequence,
		InitialClaimAdmissionReceiptDigest:        preview.InitialAdmissionReceiptDigest,
		ClaimRevisionLogID:                        preview.ClaimRevisionLogID,
		ClaimRevisionAdmissionSequence:            preview.ClaimRevisionAdmissionSequence,
		PredecessorRevisionAdmissionReceiptDigest: preview.PredecessorAdmissionReceiptDigest,
		PriorClaimAdmissionLogRoot:                preview.PriorClaimAdmissionLogRoot,
		AdmittedClaimAdmissionLogRoot:             preview.AdmittedClaimAdmissionLogRoot,
		PriorClaimRevisionLogRoot:                 preview.PriorClaimRevisionLogRoot,
		AdmittedClaimRevisionLogRoot:              preview.AdmittedClaimRevisionLogRoot,
		WriterGeneration:                          admissionAction.WriterGeneration, WriterFenceDigest: admissionAction.WriterFenceDigest,
		AdmittedAtUnix: uint64(now.Unix()), AuthorityAdmissionEligibilityProofSetDigest: admissionEligibilityDigest}
	admissionBodyDigest, err := guarantor.Digest(
		"tos.service.agent-guarantor-claim-admission-receipt-body.v1",
		admissionBody,
	)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	admissionAuthorization, err := coordinator.Signer.SignObject("claim-admission-receipt", admissionBodyDigest,
		"tos.service.agent-guarantor-claim-admission-receipt-signature.v1", now)
	if err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
			AdmissionResolution: admissionResolution}, err
	}
	// A revision admission carries the compact proof of the claim's initial
	// admission, so every later verifier can bind the revision to it.
	var initialAdmissionProof *guarantor.ClaimAdmissionReceiptProofV1
	if !preview.Initial {
		initial, found := coverage.ClaimAdmissionReceipts[guarantorClaimRevisionKey(claim.Body.ClaimID, 1)]
		if !found {
			return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
				AdmissionResolution: admissionResolution}, errors.New("Guarantor claim revision has no stored initial claim admission")
		}
		proof, proofErr := coordinator.sealClaimAdmissionProof(initial, coverage.Terms, now)
		if proofErr != nil {
			return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, IngressResolution: ingressResolution,
				AdmissionResolution: admissionResolution}, proofErr
		}
		initialAdmissionProof = &proof
	}
	admissionReceipt := guarantor.AuthorizedClaimAdmissionReceiptV1{Body: admissionBody,
		StageActionAdmissionEvidence: admissionStage, AuthorizedClaimIngressReceipt: ingressReceipt,
		CoverageEndCommitment: effect.ExpectedCoverageEndCommitment, AuthorityInstanceRecord: instance,
		InitialClaimAdmissionProof:            initialAdmissionProof,
		AuthorityAdmissionEligibilityProofSet: admissionEligibility,
		Authorizations:                        []guarantor.ProfileQualifiedObjectAuthorizationV1{admissionAuthorization}}
	if err = guarantor.VerifyClaimAdmissionReceiptV1(admissionReceipt, coverage.Terms, coordinator.AgreementVerifier,
		coordinator.resolverFor(agreementDigest), coordinator.Authority, now); err != nil {
		return GuarantorClaimAdmissionResult{IngressReceipt: ingressReceipt, AdmissionReceipt: admissionReceipt,
			IngressResolution: ingressResolution, AdmissionResolution: admissionResolution}, err
	}
	// A commit that lost its sync is committed, so the result returned with
	// the commit's error is the complete one a repeated call returns.
	_, err = coordinator.Journal.CommitClaimAdmission(agreementDigest, ingressReceipt, admissionReceipt, preview)
	return GuarantorClaimAdmissionResult{
		ClaimDigest: claimDigest, IngressReceipt: ingressReceipt,
		AdmissionReceipt: admissionReceipt, IngressResolution: ingressResolution,
		AdmissionResolution: admissionResolution,
	}, err
}

type GuarantorApplyDecisionInput struct {
	AgreementDigest           string
	DecisionAdmissionReceipt  guarantor.AuthorizedClaimDecisionAdmissionReceiptV1
	TerminalTransitionReceipt guarantor.AuthorizedClaimStateTransitionReceiptV1
}

type GuarantorDecisionApplicationResult struct {
	Payouts    guarantor.MaterializedPayoutObligationSetV1
	Receipt    guarantor.AuthorizedClaimDecisionApplicationReceiptV1
	Resolution commerce.ActionResolution
}

func (coordinator *GuarantorProviderCoordinator) ApplyClaimDecision(ctx context.Context,
	input GuarantorApplyDecisionInput, fence commerce.WriterFence) (GuarantorDecisionApplicationResult, error) {
	if err := ctx.Err(); err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Signer == nil ||
		coordinator.Resolver == nil || coordinator.AgreementVerifier == nil || !canonicalSHA256(input.AgreementDigest) {
		return GuarantorDecisionApplicationResult{}, errors.New("Guarantor decision application coordinator is incomplete")
	}
	now := coordinator.Authority.AuthorityNow().UTC()
	if now.IsZero() || coordinator.Authority.ConfirmCurrentWriterFence(fence, now) != nil {
		return GuarantorDecisionApplicationResult{}, errors.New("Guarantor decision application writer is stale")
	}
	coverage, err := coordinator.coveragePosition(input.AgreementDigest)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	admission := input.DecisionAdmissionReceipt
	transition := input.TerminalTransitionReceipt
	decision := admission.AuthorizedClaimDecision
	claimID := decision.Body.ClaimID
	admissionEnvelopeDigest, err := guarantor.ClaimDecisionAdmissionReceiptDigestV1(admission)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	transitionDigest, err := guarantor.ClaimStateTransitionReceiptDigestV1(transition)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	// An application repeated after it was committed gets the committed
	// receipt: its token is consumed and cannot be applied again. It is found
	// by the envelope digests of the receipts it names, which were verified
	// before it was committed, so it is returned whatever time the call has:
	// later, those receipts may no longer verify.
	if committed, replayed, replayErr := coordinator.committedDecisionApplication(coverage, claimID,
		admissionEnvelopeDigest, transitionDigest); replayErr != nil || replayed {
		return committed, replayErr
	}
	// A call that stopped after preparing this application resumes from its
	// plan: with the plan's action, fence and time it checks the receipts it
	// starts from and rebuilds the receipt the first call would have
	// committed.
	planned, err := coordinator.plannedAction(guarantorPlanDecisionApplication, input.AgreementDigest, claimID, fence)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	fence, now = planned.fence(fence), planned.at(now)
	resolver := coordinator.resolverFor(input.AgreementDigest)
	if err = guarantor.VerifyClaimDecisionAdmissionReceiptV1(admission, coverage.Terms, coordinator.AgreementVerifier,
		resolver, coordinator.Authority, now); err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	transitionErr := guarantor.VerifyClaimStateTransitionReceiptV1(transition, coverage.Terms,
		coordinator.AgreementVerifier, resolver, coordinator.Authority, now)
	if transitionErr != nil || transition.Body.TransitionKind != "challenge_close" ||
		transition.DecisionAdmissionProof.ReceiptEnvelopeDigest != admissionEnvelopeDigest {
		return GuarantorDecisionApplicationResult{}, errors.New(
			"Guarantor decision application lacks the exact terminal challenge close")
	}
	claim, claimFound := coverage.ClaimEnvelopes[claimID]
	record, recordFound := coverage.Claims[claimID]
	token, tokenFound := coverage.DecisionApplicationTokens[claimID]
	if !claimFound || !recordFound || !tokenFound || !sameJSON(coverage.DecisionAdmissionReceipts[claimID], admission) ||
		!sameJSON(coverage.ClaimStateTransitionReceipts[claimID], transition) || token.State != "pending" ||
		record.ClaimStateRevision != transition.Body.ResultingClaimStateRevision {
		return GuarantorDecisionApplicationResult{}, errors.New("Guarantor decision application has no current pending token")
	}
	payouts, err := guarantor.MaterializeClaimPayout(coordinator.OwnerID, coordinator.AgentID, coordinator.MandateDigest,
		coverage.Terms.PayoutTemplate.AgreementObligationID, coverage.Terms, decision,
		transitionDigest, transition.Body.TransitionedAtUnix, coverage.NextPayoutSequence,
		guarantor.OnLateRecoveryPathV1(admission.Body))
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	pendingAfter, err := atomicSub(coverage.AggregatePendingDecisionReserveAtomic, token.ReservedApprovedAmount.AmountAtomic)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	targetPending := commerce.AtomicAmountV1{Asset: coverage.Terms.CoverageAsset, AmountAtomic: pendingAfter}
	decisionDigest, err := guarantor.ClaimDecisionDigestV1(decision)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	claimAdmissionDigest, err := guarantor.ClaimAdmissionReceiptDigestV1(admission.AuthorizedClaimAdmissionReceipt)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	admissionDigest, err := guarantor.ClaimDecisionAdmissionReceiptDigestV1(admission)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	endDigest, err := guarantor.CoverageEndCommitmentDigestV1(admission.CoverageEndCommitment)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	templateDigest, err := commerce.ConditionalSettlementTemplateDigestV1(coverage.Terms.PayoutTemplate)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	requestBody := guarantor.ClaimDecisionApplicationActionBodyV1{SchemaVersion: 1,
		AuthorizedClaimDecisionDigest: decisionDigest, AuthorizedClaimAdmissionReceiptDigest: claimAdmissionDigest,
		AuthorizedClaimDecisionAdmissionReceiptDigest:       admissionDigest,
		AuthorizedTerminalClaimStateTransitionReceiptDigest: transitionDigest,
		DecisionApplicationToken:                            token, ExpectedCoverageEndCommitmentDigest: endDigest,
		PayoutTemplateDigest: templateDigest, ExpectedCurrentCoverageRevision: coverage.Record.CoverageRevision,
		TargetCoverageRevision: coverage.Record.CoverageRevision + 1,
		ExpectedAggregatePendingDecisionReserve: commerce.AtomicAmountV1{Asset: coverage.Terms.CoverageAsset,
			AmountAtomic: coverage.AggregatePendingDecisionReserveAtomic}, TargetAggregatePendingDecisionReserve: targetPending,
		ExpectedApplicationTokenRevision: token.TokenRevision, ExpectedClaimStateRevision: record.ClaimStateRevision,
		TargetClaimState: transition.Body.ResultingClaimState, ExpectedNextPayoutSequence: coverage.NextPayoutSequence,
		ExpectedMaterializedPayoutLineDigest: coverage.MaterializedPayoutLineDigest}
	canonicalRequest, err := guarantor.Canonical(requestBody)
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	bound, err := guarantor.FindStageActionAuthorityV1(coverage.Terms.StageActionAuthorityBinding, "decision_application")
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	claimDigest, _ := guarantor.ClaimEnvelopeDigest(claim)
	fields := guarantor.ClaimDecisionApplicationSemanticFieldsV1(bound, requestBody, decision, claimDigest)
	action, err := coordinator.authorizePlannedAction(planned, coordinator.OwnerID, coordinator.AgentID,
		"conditional.claim.decide", fields, canonicalRequest, fence, record.LastEvidenceDigest,
		guarantorClosureActionDeadline(coverage))
	if err != nil {
		return GuarantorDecisionApplicationResult{}, err
	}
	resolution, err := coordinator.admitPlannedAction(planned, action, fields, canonicalRequest, fence, now)
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	tokenDigest, _ := guarantor.DecisionApplicationTokenDigestV1(token)
	payoutDigest, _ := guarantor.Digest(guarantor.PayoutSetDomain, payouts)
	actionDigest, _ := commerce.AuthorizedActionDigest(action)
	resultingLineDigest := coverage.MaterializedPayoutLineDigest
	if len(payouts.MaterializedLines) > 0 {
		resultingLineDigest, _ = guarantor.Digest("tos.service.agent-guarantor-materialized-payout-line.v1",
			payouts.MaterializedLines[len(payouts.MaterializedLines)-1])
	}
	cumulativeAfter, err := atomicAdd(coverage.CumulativeAppliedApprovedAtomic, token.ReservedApprovedAmount.AmountAtomic)
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	resultingNext := coverage.NextPayoutSequence + uint64(len(payouts.MaterializedLines))
	body := guarantor.ClaimDecisionApplicationReceiptBodyV1{SchemaVersion: 1, AuthorityID: action.AuthorityID,
		CoverageAgreementBodyDigest: input.AgreementDigest, CoverageObligationID: coverage.Record.CoverageObligationID,
		ClaimID: claimID, AuthorizedClaimDecisionDigest: decisionDigest, ClaimDecisionAdmissionReceiptDigest: admissionDigest,
		TerminalClaimStateTransitionReceiptDigest: transitionDigest, DecisionApplicationTokenID: token.TokenID,
		DecisionApplicationTokenDigest: tokenDigest, PriorApplicationTokenRevision: token.TokenRevision,
		ResultingApplicationTokenRevision: token.TokenRevision + 1, ResultingApplicationTokenState: "consumed",
		MaterializedPayoutObligationSetDigest: payoutDigest, AuthorizedActionDigest: actionDigest,
		StableActionID: action.StableActionID, ExactRequestDigest: action.ExactRequestDigest,
		WriterGeneration: action.WriterGeneration, WriterFenceDigest: action.WriterFenceDigest,
		PriorCoverageRevision: coverage.Record.CoverageRevision, AppliedCoverageRevision: coverage.Record.CoverageRevision + 1,
		PriorCoverageEndCommitmentDigest: endDigest, ResultingCoverageEndCommitmentDigest: endDigest,
		PriorClaimStateRevision: record.ClaimStateRevision, AppliedClaimStateRevision: record.ClaimStateRevision,
		PriorNextPayoutSequence: coverage.NextPayoutSequence, ResultingNextPayoutSequence: resultingNext,
		PriorMaterializedPayoutLineDigest:     coverage.MaterializedPayoutLineDigest,
		ResultingMaterializedPayoutLineDigest: resultingLineDigest,
		CumulativeApprovedBefore: commerce.AtomicAmountV1{Asset: coverage.Terms.CoverageAsset,
			AmountAtomic: coverage.CumulativeAppliedApprovedAtomic},
		CumulativeApprovedAfter:               commerce.AtomicAmountV1{Asset: coverage.Terms.CoverageAsset, AmountAtomic: cumulativeAfter},
		AggregatePendingDecisionReserveBefore: requestBody.ExpectedAggregatePendingDecisionReserve,
		AggregatePendingDecisionReserveAfter:  targetPending, AppliedAtUnix: uint64(now.Unix())}
	bodyDigest, err := guarantor.Digest("tos.service.agent-guarantor-claim-decision-application-receipt-body.v1", body)
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	authorization, err := coordinator.Signer.SignObject("claim-decision-application-receipt", bodyDigest,
		"tos.service.agent-guarantor-claim-decision-application-signature.v1", now)
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	resolution, err = coordinator.settlePlannedAction(resolution, action, payoutDigest,
		sortedGuarantorEvidence(decisionDigest, admissionDigest, transitionDigest, payoutDigest, bodyDigest))
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	stage, err := coordinator.buildGuarantorStage(coverage.Terms, "decision_application",
		"application/vnd.tos.service.agent-guarantor-decision-application.v1+cbor", canonicalRequest, action, resolution, fence, now)
	if err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Resolution: resolution}, err
	}
	receipt := guarantor.AuthorizedClaimDecisionApplicationReceiptV1{Body: body, StageActionAdmissionEvidence: stage,
		CoverageEndCommitment: admission.CoverageEndCommitment, AuthorizedTerminalClaimStateTransitionReceipt: transition,
		DecisionApplicationToken: token, MaterializedPayoutObligationSet: payouts,
		Authorizations: []guarantor.ProfileQualifiedObjectAuthorizationV1{authorization}}
	if err := guarantor.VerifyClaimDecisionApplicationReceiptV1(receipt, coverage.Terms, coordinator.AgreementVerifier,
		coordinator.resolverFor(input.AgreementDigest), coordinator.Authority, now); err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Receipt: receipt, Resolution: resolution}, err
	}
	if _, err := coordinator.Journal.CommitDecisionApplication(input.AgreementDigest, receipt); err != nil {
		return GuarantorDecisionApplicationResult{Payouts: payouts, Receipt: receipt, Resolution: resolution}, err
	}
	return GuarantorDecisionApplicationResult{Payouts: payouts, Receipt: receipt, Resolution: resolution}, nil
}

type GuarantorAcceptCoverageInput struct {
	Offer                guarantor.AuthorizedFirmCoverageOfferV1
	Request              guarantor.AuthorizedCoverageAcceptanceRequestV1
	CoverageObligationID string
	ReceivedAtUnix       uint64
}

type GuarantorCloseExpiredOfferInput struct {
	Offer guarantor.AuthorizedFirmCoverageOfferV1
}

type GuarantorCloseExpiredOfferResult struct {
	NonAcceptanceEvidence guarantor.AuthorizedOfferNonAcceptanceEvidenceV1
	ReleaseReceipt        guarantor.AuthorizedPreAcceptanceExposureReleaseReceiptV1
	ExpiryResolution      commerce.ActionResolution
	ReleaseResolution     commerce.ActionResolution
}

func (coordinator *GuarantorProviderCoordinator) CloseExpiredOffer(ctx context.Context,
	input GuarantorCloseExpiredOfferInput, fence commerce.WriterFence) (GuarantorCloseExpiredOfferResult, error) {
	if err := ctx.Err(); err != nil {
		return GuarantorCloseExpiredOfferResult{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Signer == nil ||
		coordinator.Resolver == nil {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer close coordinator is incomplete")
	}
	now := coordinator.Authority.AuthorityNow().UTC()
	if now.IsZero() || coordinator.Authority.ConfirmCurrentWriterFence(fence, now) != nil {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer close writer is stale")
	}
	profile, err := guarantor.ResolveServiceProfileArtifactV1(input.Offer.ServiceProfileArtifact,
		coordinator.PublicationResolver, now)
	if err != nil {
		return GuarantorCloseExpiredOfferResult{}, err
	}
	profileDigest, err := guarantor.ServiceProfileDigest(profile)
	if err != nil || profileDigest != input.Offer.Body.ServiceProfileDigest {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer close service profile differs")
	}
	cutoff, overflow := addUint64(input.Offer.Body.AcceptByUnix, profile.AdmissionLimits.MaximumAcceptanceProcessingGraceSeconds)
	if overflow || uint64(now.Unix()) <= cutoff {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer acceptance drain has not ended")
	}
	offerDigest, err := guarantor.FirmOfferDigest(input.Offer)
	if err != nil {
		return GuarantorCloseExpiredOfferResult{}, err
	}
	var offerPosition GuarantorOfferPosition
	_, offers, _, snapshotErr := coordinator.Journal.Snapshot()
	if snapshotErr != nil {
		return GuarantorCloseExpiredOfferResult{}, snapshotErr
	}
	for _, candidate := range offers {
		if candidate.Record.OfferID == input.Offer.Body.OfferID {
			offerPosition = candidate
		}
	}
	if offerPosition.Record.Status == guarantor.OfferReleased && offerPosition.NonAcceptanceEvidence != nil &&
		offerPosition.PreAcceptanceReleaseReceipt != nil {
		expiry := coordinator.Authority.Resolve(offerPosition.NonAcceptanceEvidence.Body.StableActionID,
			offerPosition.NonAcceptanceEvidence.Body.ExactRequestDigest)
		release := coordinator.Authority.Resolve(offerPosition.PreAcceptanceReleaseReceipt.Body.StableActionID,
			offerPosition.PreAcceptanceReleaseReceipt.Body.ExactRequestDigest)
		return GuarantorCloseExpiredOfferResult{NonAcceptanceEvidence: *offerPosition.NonAcceptanceEvidence,
			ReleaseReceipt: *offerPosition.PreAcceptanceReleaseReceipt, ExpiryResolution: expiry, ReleaseResolution: release}, nil
	}
	if (offerPosition.Record.Status != guarantor.OfferIssued && offerPosition.Record.Status != guarantor.OfferExpired) ||
		offerPosition.OfferEnvelopeDigest != offerDigest {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer is not an exact live issued offer")
	}
	acceptanceDomainID, _ := guarantor.Digest("tos.service.agent-guarantor-acceptance-admission-domain.v1", struct {
		OfferID string `json:"offer_id"`
	}{input.Offer.Body.OfferID})
	cut, err := coordinator.Journal.FreezeAdmissionCut(acceptanceDomainID, input.Offer.Body.AcceptByUnix)
	if err != nil {
		return GuarantorCloseExpiredOfferResult{}, err
	}
	for _, entry := range cut.Entries {
		if entry.Resolution.State != commerce.ActionRejected && entry.Resolution.State != commerce.ActionConflict {
			return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer has an accepted or unresolved acceptance action")
		}
	}
	issuance := coordinator.Authority.Resolve(input.Offer.ExposureAdmissionReceipt.Body.StableActionID,
		input.Offer.ExposureAdmissionReceipt.Body.ExactRequestDigest)
	if issuance.State != commerce.ActionTerminal {
		return GuarantorCloseExpiredOfferResult{}, errors.New("Guarantor offer issuance is not terminal")
	}
	result := GuarantorCloseExpiredOfferResult{}
	if offerPosition.Record.Status == guarantor.OfferExpired && offerPosition.NonAcceptanceEvidence != nil {
		result.NonAcceptanceEvidence = *offerPosition.NonAcceptanceEvidence
		result.ExpiryResolution = coordinator.Authority.Resolve(result.NonAcceptanceEvidence.Body.StableActionID,
			result.NonAcceptanceEvidence.Body.ExactRequestDigest)
		if result.ExpiryResolution.State == commerce.ActionPrepared {
			nonAcceptanceDigest, digestErr := guarantor.OfferNonAcceptanceDigestV1(result.NonAcceptanceEvidence)
			if digestErr != nil {
				return result, digestErr
			}
			result.ExpiryResolution, err = coordinator.Authority.Transition(
				result.NonAcceptanceEvidence.Body.StableActionID,
				result.NonAcceptanceEvidence.Body.ExactRequestDigest,
				commerce.ActionTerminal, nonAcceptanceDigest, []string{nonAcceptanceDigest})
			if err != nil {
				return result, err
			}
		}
		if result.ExpiryResolution.State != commerce.ActionTerminal {
			return result, errors.New("Guarantor offer expiry action is not terminal")
		}
	} else {
		expiryBody := guarantor.OfferNonAcceptanceResolutionActionBodyV1{SchemaVersion: 1,
			AuthorityInstanceID: input.Offer.Body.OfferID, AuthorizedFirmOffer: input.Offer,
			IssuanceActionResolution: issuance, ReleaseReason: "acceptance_window_closed",
			AcceptanceCutoffUnix: input.Offer.Body.AcceptByUnix, ExpectedReservationRevision: offerPosition.Record.StateRevision,
			ExpectedOfferStateRevision: offerPosition.Record.StateRevision, TargetOfferStateRevision: offerPosition.Record.StateRevision + 1}
		expiryRequest, marshalErr := guarantor.Canonical(expiryBody)
		if marshalErr != nil {
			return result, marshalErr
		}
		expiryFields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
			"agreement_body_digest": commerce.Digest32(input.Offer.Body.CoverageAgreementBodyDigest),
			"authority_instance_id": commerce.Digest32(input.Offer.Body.OfferID), "reservation_id": commerce.Digest32(input.Offer.Body.ReservationID),
			"expected_offer_state_revision": commerce.U64(offerPosition.Record.StateRevision), "target_state": commerce.State("expired")}
		expiryAction, buildErr := commerce.BuildAuthorizedAction(coordinator.OwnerID, coordinator.AgentID, "commercial.quote.close",
			expiryFields, expiryRequest, fence, coordinator.PolicyRevision, coordinator.MandateDigest, "", offerDigest, fence.Body.ExpiresAtUnix)
		if buildErr == nil {
			expiryAction, buildErr = coordinator.Authority.SignAction(expiryAction, fence)
		}
		if buildErr != nil {
			return result, buildErr
		}
		expiryResolution, admitErr := coordinator.Authority.Admit(expiryAction, expiryFields, expiryRequest, fence, nil)
		if admitErr != nil || expiryResolution.State != commerce.ActionPrepared {
			return result, firstError(admitErr, errors.New("Guarantor offer expiry was not prepared"))
		}
		actionDigest, _ := commerce.AuthorizedActionDigest(expiryAction)
		nonAcceptanceBody := guarantor.OfferNonAcceptanceEvidenceBodyV1{SchemaVersion: 1, AuthorityID: expiryAction.AuthorityID,
			AuthorityInstanceID: input.Offer.Body.OfferID, ReservationID: input.Offer.Body.ReservationID,
			AuthorizedFirmOfferEnvelopeDigest: offerDigest, AcceptanceAdmissionLogID: cut.DomainID,
			AcceptanceAdmissionHighWater: cut.HighWater, AcceptanceAdmissionLogRoot: cut.LogRoot,
			AcceptanceCutoffUnix: input.Offer.Body.AcceptByUnix, SequencedByCutoffCount: uint64(len(cut.Entries)),
			TerminalRejectedCount: uint64(len(cut.Entries)), ExpectedReservationRevision: offerPosition.Record.StateRevision,
			PriorOfferStateRevision: offerPosition.Record.StateRevision, ResolvedOfferStateRevision: offerPosition.Record.StateRevision + 1,
			AuthorizedActionDigest: actionDigest, StableActionID: expiryAction.StableActionID,
			ExactRequestDigest: expiryAction.ExactRequestDigest, WriterGeneration: expiryAction.WriterGeneration,
			WriterFenceDigest: expiryAction.WriterFenceDigest, ResolvedAtUnix: uint64(now.Unix())}
		bodyDigest, _ := guarantor.Digest("tos.service.agent-guarantor-offer-non-acceptance-body.v1", nonAcceptanceBody)
		authorization, signErr := coordinator.Signer.SignObject("offer-non-acceptance", bodyDigest,
			"tos.service.agent-guarantor-offer-non-acceptance-signature.v1", now)
		if signErr != nil {
			return result, signErr
		}
		nonAcceptance := guarantor.AuthorizedOfferNonAcceptanceEvidenceV1{Body: nonAcceptanceBody,
			AuthorizedFirmOffer: input.Offer, IssuanceActionResolution: issuance,
			Authorizations: []guarantor.ProfileQualifiedObjectAuthorizationV1{authorization}}
		if verifyErr := guarantor.VerifyOfferNonAcceptanceV1(nonAcceptance, coordinator.Resolver, now); verifyErr != nil {
			return result, verifyErr
		}
		nonAcceptanceDigest, _ := guarantor.OfferNonAcceptanceDigestV1(nonAcceptance)
		if _, transitionErr := coordinator.Journal.ExpireOffer(input.Offer.Body.OfferID,
			offerPosition.Record.StateRevision, nonAcceptance, now); transitionErr != nil {
			return result, transitionErr
		}
		expiryResolution, transitionErr := coordinator.Authority.Transition(expiryAction.StableActionID,
			expiryAction.ExactRequestDigest, commerce.ActionTerminal, nonAcceptanceDigest, []string{nonAcceptanceDigest})
		if transitionErr != nil {
			return result, transitionErr
		}
		result.NonAcceptanceEvidence, result.ExpiryResolution = nonAcceptance, expiryResolution
		offerPosition.Record.StateRevision++
	}
	nonAcceptanceDigest, _ := guarantor.OfferNonAcceptanceDigestV1(result.NonAcceptanceEvidence)
	exposureReceiptDigest, _ := guarantor.ExposureAdmissionReceiptDigestV1(input.Offer.ExposureAdmissionReceipt)
	projection := guarantor.PreAcceptanceExposureReleaseEvidenceProjectionV1{SchemaVersion: 1,
		AuthorityInstanceID: input.Offer.Body.OfferID, ReservationID: input.Offer.Body.ReservationID,
		ExposureReceiptDigest: exposureReceiptDigest, AuthorizedFirmOfferEnvelopeDigest: offerDigest,
		ReleaseReason: "acceptance_window_closed", NonAcceptanceEvidenceDigest: nonAcceptanceDigest}
	projectionDigest, _ := guarantor.Digest(
		"tos.service.agent-guarantor-pre-acceptance-release-evidence-projection.v1",
		projection,
	)
	// Releasing an expired reservation is a fresh, fenced action. The
	// reservation expiry limits admission, not the later capacity release.
	var plan GuarantorPreAcceptanceReleasePlan
	if offerPosition.PreAcceptanceReleasePlan != nil {
		plan = *offerPosition.PreAcceptanceReleasePlan
	} else {
		portfolioRevision, _, _ := coordinator.Authority.Snapshot()
		releaseBody := guarantor.PreAcceptanceExposureReleaseActionBodyV1{SchemaVersion: 1, ReleaseVariant: "pre_acceptance",
			AuthorizedNonAcceptanceEvidence: result.NonAcceptanceEvidence, ReleaseEvidenceProjection: projection,
			ExpectedPortfolioRevision: portfolioRevision, TargetPortfolioRevision: portfolioRevision + 1,
			ExpectedReservedExposure: input.Offer.ExposureAdmissionReceipt.Body.ReservedExposure}
		releaseBytes, marshalErr := guarantor.Canonical(releaseBody)
		if marshalErr != nil {
			return result, marshalErr
		}
		releaseFields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
			"reservation_id": commerce.Digest32(input.Offer.Body.ReservationID), "target_revision": commerce.U64(portfolioRevision + 1),
			"terminal_evidence_set_digest": commerce.Digest32(nonAcceptanceDigest)}
		releaseAction, buildErr := commerce.BuildAuthorizedAction(coordinator.OwnerID, coordinator.AgentID, "portfolio.release", releaseFields,
			releaseBytes, fence, coordinator.PolicyRevision, coordinator.MandateDigest, "", nonAcceptanceDigest,
			fence.Body.ExpiresAtUnix)
		if buildErr == nil {
			releaseAction, buildErr = coordinator.Authority.SignAction(releaseAction, fence)
		}
		if buildErr != nil {
			return result, buildErr
		}
		plan = GuarantorPreAcceptanceReleasePlan{Action: releaseAction, Fields: releaseFields, CanonicalRequest: releaseBytes,
			RequestBody: releaseBody, BasePortfolioRevision: portfolioRevision, TargetPortfolioRevision: portfolioRevision + 1,
			ReleasedAtUnix: uint64(now.Unix())}
		if _, storeErr := coordinator.Journal.StoreOfferReleasePlan(input.Offer.Body.OfferID, plan); storeErr != nil {
			return result, storeErr
		}
	}
	effectiveReleaseAction := plan.Action
	releaseResolution := coordinator.Authority.Resolve(plan.Action.StableActionID, plan.Action.ExactRequestDigest)
	if releaseResolution.State != commerce.ActionTerminal {
		effectiveReleaseAction, err = commerce.BuildAuthorizedAction(plan.Action.OwnerID, plan.Action.AgentID,
			plan.Action.ActionKind, plan.Fields, plan.CanonicalRequest, fence, plan.Action.PolicyRevision,
			plan.Action.MandateDigest, plan.Action.ApprovalDigest, plan.Action.ExpectedPriorState,
			fence.Body.ExpiresAtUnix)
		if err == nil {
			effectiveReleaseAction, err = coordinator.Authority.SignAction(effectiveReleaseAction, fence)
		}
		if err != nil {
			return result, err
		}
		if !sameJSON(effectiveReleaseAction, plan.Action) {
			if _, err := coordinator.Journal.RefreshOfferReleasePlanAction(input.Offer.Body.OfferID,
				effectiveReleaseAction); err != nil {
				return result, err
			}
			plan.Action = effectiveReleaseAction
		}
		releaseResolution, err = coordinator.Authority.ReleaseReservation(effectiveReleaseAction, plan.Fields,
			plan.CanonicalRequest, fence)
		if err != nil {
			return result, err
		}
	}
	releaseBody := guarantor.PreAcceptanceExposureReleaseReceiptBodyV1{SchemaVersion: 1, AuthorityID: effectiveReleaseAction.AuthorityID,
		GuarantorAgentID: coordinator.AgentID, AuthorityInstanceID: input.Offer.Body.OfferID,
		ReservationID: input.Offer.Body.ReservationID, ExposureReceiptDigest: exposureReceiptDigest,
		AuthorizedFirmOfferEnvelopeDigest: offerDigest, ReleaseReason: "acceptance_window_closed",
		NonAcceptanceEvidenceDigest: nonAcceptanceDigest, ReleaseEvidenceProjectionDigest: projectionDigest,
		StableActionID: effectiveReleaseAction.StableActionID, ExactRequestDigest: effectiveReleaseAction.ExactRequestDigest,
		WriterGeneration: effectiveReleaseAction.WriterGeneration, WriterFenceDigest: effectiveReleaseAction.WriterFenceDigest,
		BasePortfolioRevision: plan.BasePortfolioRevision, ReleasedPortfolioRevision: plan.TargetPortfolioRevision,
		ReleasedExposure:          input.Offer.ExposureAdmissionReceipt.Body.ReservedExposure,
		RemainingReservedExposure: commerce.AtomicAmountV1{Asset: input.Offer.ExposureAdmissionReceipt.Body.ReservedExposure.Asset, AmountAtomic: "0"},
		State:                     "released_unaccepted", ReleasedAtUnix: plan.ReleasedAtUnix}
	releaseBody.AuthorizedActionDigest, _ = commerce.AuthorizedActionDigest(effectiveReleaseAction)
	releaseBodyDigest, _ := guarantor.Digest(
		"tos.service.agent-guarantor-pre-acceptance-release-receipt-body.v1",
		releaseBody,
	)
	releaseAuthorization, err := coordinator.Signer.SignObject("pre-acceptance-exposure-release", releaseBodyDigest,
		"tos.service.agent-guarantor-pre-acceptance-release-receipt-signature.v1", time.Unix(int64(plan.ReleasedAtUnix), 0).UTC())
	if err != nil {
		return result, err
	}
	releaseReceipt := guarantor.AuthorizedPreAcceptanceExposureReleaseReceiptV1{Body: releaseBody,
		AuthorizedNonAcceptanceEvidence: result.NonAcceptanceEvidence, ReleaseEvidenceProjection: projection,
		Authorizations: []guarantor.ProfileQualifiedObjectAuthorizationV1{releaseAuthorization}}
	if _, err := guarantor.PreAcceptanceExposureReleaseReceiptDigestV1(releaseReceipt); err != nil {
		return result, err
	}
	if _, err := coordinator.Journal.ReleaseExpiredOffer(input.Offer.Body.OfferID,
		offerPosition.Record.StateRevision, releaseReceipt); err != nil {
		return result, err
	}
	result.ReleaseReceipt, result.ReleaseResolution = releaseReceipt, releaseResolution
	return result, nil
}

func addUint64(left, right uint64) (uint64, bool) {
	if ^uint64(0)-left < right {
		return 0, true
	}
	return left + right, false
}

// committedOfferAcceptance finds the offer an acceptance names in a journal
// snapshot: the offer's state revision before the acceptance, and the
// committed acceptance receipt when the offer is already accepted. A revision
// of zero means the journal holds no exact live or accepted offer.
func committedOfferAcceptance(positions []GuarantorOfferPosition, coverages []GuarantorCoveragePosition,
	offerID, offerDigest, agreementDigest string,
) (uint64, *guarantor.AuthorizedCoverageAcceptanceReceiptV1) {
	var priorOfferRevision uint64
	var storedReceipt *guarantor.AuthorizedCoverageAcceptanceReceiptV1
	for _, position := range positions {
		if position.Record.OfferID != offerID || position.OfferEnvelopeDigest != offerDigest {
			continue
		}
		if position.Record.Status == guarantor.OfferIssued {
			priorOfferRevision = position.Record.StateRevision
		} else if position.Record.Status == guarantor.OfferAccepted {
			for _, coverage := range coverages {
				if coverage.Record.CoverageAgreementBodyDigest == agreementDigest && coverage.AcceptanceReceipt != nil {
					priorOfferRevision = coverage.AcceptanceReceipt.Body.PriorOfferStateRevision
					receipt := *coverage.AcceptanceReceipt
					storedReceipt = &receipt
				}
			}
		}
	}
	return priorOfferRevision, storedReceipt
}

func (coordinator *GuarantorProviderCoordinator) AcceptCoverage(ctx context.Context, input GuarantorAcceptCoverageInput,
	fence commerce.WriterFence) (guarantor.AuthorizedCoverageAcceptanceReceiptV1, commerce.ActionResolution, error) {
	if err := ctx.Err(); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Signer == nil ||
		coordinator.Resolver == nil || coordinator.PublicationResolver == nil || coordinator.AgreementVerifier == nil ||
		coordinator.UnderlyingAgreementResolver == nil || coordinator.Eligibility == nil ||
		input.CoverageObligationID == "" || input.ReceivedAtUnix == 0 {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, errors.New("Guarantor acceptance coordinator is incomplete")
	}
	if !validGuarantorUnix(input.ReceivedAtUnix) {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, errors.New("Guarantor acceptance time is outside the supported Unix range")
	}
	receivedAt := time.Unix(int64(input.ReceivedAtUnix), 0).UTC()
	if err := coordinator.Authority.ConfirmCurrentWriterFence(fence, receivedAt); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	// A call that stopped after preparing this acceptance resumes from its
	// plan: the acceptance is received at the plan's time, under the plan's
	// fence, whatever time and fence the repeated call arrives with.
	planned, err := coordinator.plannedAction(guarantorPlanCoverageAcceptance, input.Offer.Body.OfferID, "", fence)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	input.ReceivedAtUnix = planned.atUnix(input.ReceivedAtUnix)
	fence, receivedAt = planned.fence(fence), planned.at(receivedAt)
	offerDigest, _ := guarantor.FirmOfferDigest(input.Offer)
	requestDigest, _ := guarantor.CoverageAcceptanceRequestDigestV1(input.Request)
	agreementDigest := input.Request.Body.CoverageAgreementBodyDigest
	// A journal that cannot be read is not a journal without the offer: the
	// acceptance fails with the journal's error, not as an unknown offer.
	_, positions, coverages, snapshotErr := coordinator.Journal.Snapshot()
	if snapshotErr != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, snapshotErr
	}
	priorOfferRevision, storedReceipt := committedOfferAcceptance(positions, coverages, input.Offer.Body.OfferID,
		offerDigest, agreementDigest)
	// The same request repeated after its acceptance was committed is checked
	// at the time it was received, as the committed receipt was: later, the
	// offer and the request may no longer be valid.
	if storedReceipt != nil && storedReceipt.Body.AuthorizedAcceptanceRequestEnvelopeDigest == requestDigest &&
		validGuarantorUnix(storedReceipt.Body.ReceivedAtUnix) {
		input.ReceivedAtUnix = storedReceipt.Body.ReceivedAtUnix
		receivedAt = time.Unix(int64(input.ReceivedAtUnix), 0).UTC()
	}
	if err := guarantor.VerifyFirmOffer(input.Offer, input.Offer.AuthorizedQuoteRequest,
		input.Request.CoverageAgreementBody, coordinator.Resolver, coordinator.PublicationResolver,
		coordinator.UnderlyingAgreementResolver, coordinator.AgreementVerifier, receivedAt); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, fmt.Errorf("verify firm offer before acceptance: %w", err)
	}
	if err := guarantor.VerifyCoverageAcceptanceRequestV1(input.Request, input.Offer, coordinator.AgreementVerifier,
		coordinator.Resolver, receivedAt); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, fmt.Errorf("verify coverage-acceptance request: %w", err)
	}
	rawEligibilityProof, err := coordinator.Eligibility.FreshEligibilityProofSet(ctx, "coverage-acceptance",
		[]string{input.Request.Body.AcceptingSubject, coordinator.AgentID}, receivedAt)
	if err != nil || len(rawEligibilityProof) == 0 || len(rawEligibilityProof) > 64<<10 {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, errors.New("fresh Guarantor acceptance eligibility proof is unavailable")
	}
	if priorOfferRevision == 0 {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, errors.New("Guarantor acceptance has no exact live offer")
	}
	bound, err := guarantor.AuxiliaryStageActionAuthorityV1(input.Offer.CoverageTerms.StageActionAuthorityBinding,
		"coverage_acceptance")
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	admissionDomainID, err := guarantor.CoverageAcceptanceAdmissionDomainIDV1(bound.AdmissionStateDomainDigest,
		input.Offer.Body.OfferID)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	if storedReceipt != nil {
		// The acceptance is committed: the same request gets its receipt, and
		// another request for the accepted offer is refused. The terminal
		// result is recorded in the admission log here if the call that
		// committed the acceptance stopped before recording it; a commit left
		// without a confirmed sync is returned with the receipt.
		if storedReceipt.Body.AuthorizedAcceptanceRequestEnvelopeDigest != requestDigest {
			return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{},
				errors.New("Guarantor acceptance conflicts with the acceptance committed for its offer")
		}
		committed, resolveErr := coordinator.committedActionResolution(storedReceipt.Body.StableActionID,
			storedReceipt.Body.ExactRequestDigest)
		if resolveErr != nil {
			return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, committed, resolveErr
		}
		_, recordErr := coordinator.Journal.ResolveAdmission(admissionDomainID, committed)
		return *storedReceipt, committed, guarantorJournalDurabilityError(recordErr)
	}
	projection := guarantor.TransitionEvidenceProjectionV1{SchemaVersion: 1, Purpose: "coverage-acceptance",
		CoverageAgreementBodyDigest: agreementDigest, ObligationID: input.CoverageObligationID, TargetState: "accepted",
		EvidenceDigests: []guarantor.TransitionEvidenceDigestRefV1{{EvidenceRole: "acceptance-request",
			DigestKind: "authorized_envelope", ObjectDigest: requestDigest}}}
	projectionDigest, err := guarantor.TransitionEvidenceProjectionDigestV1(projection)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	actionRequest := guarantor.CoverageAcceptanceAdmissionActionBodyV1{SchemaVersion: 1,
		AuthorizedAcceptanceRequest: input.Request, TransitionEvidenceProjection: projection,
		ExpectedReservationRevision: input.Offer.ExposureAdmissionReceipt.Body.AdmittedPortfolioRevision,
		ExpectedOfferStateRevision:  priorOfferRevision, TargetOfferStateRevision: priorOfferRevision + 1,
		ExpectedCoverageRevision: 0, TargetCoverageRevision: 1, ExpectedClaimFilingState: "uninitialized",
		TargetClaimFilingState: "not_open", ExpectedClaimFilingStateRevision: 0, TargetClaimFilingStateRevision: 1}
	canonicalRequest, err := guarantor.Canonical(actionRequest)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	fields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
		"agreement_body_digest": commerce.Digest32(agreementDigest), "obligation_id": commerce.ID(input.CoverageObligationID),
		"expected_state_revision": commerce.U64(priorOfferRevision), "target_state": commerce.State("accepted"),
		"evidence_set_digest": commerce.Digest32(projectionDigest)}
	action, err := coordinator.authorizePlannedAction(planned, bound.ActionOwnerID, bound.ActionAgentID,
		"conditional.obligation.transition", fields, canonicalRequest, fence, offerDigest,
		input.Request.Body.ExpiresAtUnix)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	acceptanceAdmission, err := coordinator.Journal.BeginAdmission(admissionDomainID, action.StableActionID,
		action.ExactRequestDigest, receivedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	eligibilityProofSet, err := buildGuarantorEligibilityProofSet(rawEligibilityProof, action, requestDigest,
		[]string{input.Request.Body.AcceptingSubject, coordinator.AgentID}, "coverage-acceptance",
		action.ExactRequestDigest, input.Offer.CoverageTerms.CoverageStateDomainDigest,
		input.Offer.CoverageTerms.LifecycleAuthorizationProfile, admissionDomainID, acceptanceAdmission.Sequence,
		input.ReceivedAtUnix)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, commerce.ActionResolution{}, err
	}
	resolution, err := coordinator.admitPlannedAction(planned, action, fields, canonicalRequest, fence, receivedAt)
	if err != nil {
		if resolution.State == commerce.ActionRejected {
			// An earlier run rejected this acceptance and stopped before
			// recording it; the admission log must not keep it as unresolved.
			_, recordErr := coordinator.Journal.ResolveAdmission(admissionDomainID, resolution)
			err = errors.Join(err, guarantorJournalDurabilityError(recordErr))
		}
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, err
	}
	// An acceptance the journal would refuse is rejected here, while its
	// action is only prepared and the authority can still reject it. Once the
	// action is terminal the acceptance is never rejected: a commit that then
	// fails is repeated from the plan.
	if resolution.State == commerce.ActionPrepared {
		if refusal := coordinator.Journal.CheckOfferAcceptance(input.Offer.Body.OfferID, agreementDigest,
			receivedAt); refusal != nil {
			return coordinator.rejectPlannedAcceptance(planned, action, admissionDomainID, requestDigest, resolution,
				refusal)
		}
	}
	acceptanceEvidenceRefs := []string{requestDigest, projectionDigest}
	sort.Strings(acceptanceEvidenceRefs)
	resolution, err = coordinator.settlePlannedAction(resolution, action, projectionDigest, acceptanceEvidenceRefs)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, err
	}
	stage, err := coordinator.buildGuarantorStage(input.Offer.CoverageTerms, "coverage_acceptance",
		"application/vnd.tos.service.agent-guarantor-acceptance-admission.v1+cbor", canonicalRequest,
		action, resolution, fence, receivedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, fmt.Errorf("build coverage-acceptance stage: %w", err)
	}
	proofDigest, _ := guarantor.AuthorityAdmissionEligibilityProofSetDigestV1(eligibilityProofSet)
	receiptBody := guarantor.CoverageAcceptanceReceiptBodyV1{SchemaVersion: 1, AuthorityID: action.AuthorityID,
		CoverageAgreementBodyDigest: agreementDigest, AuthorizedFirmOfferEnvelopeDigest: offerDigest,
		AuthorizedAcceptanceRequestEnvelopeDigest: requestDigest,
		ExposureAdmissionReceiptDigest:            input.Offer.Body.ExposureAdmissionReceiptDigest, ReservationID: input.Offer.Body.ReservationID,
		TransitionEvidenceProjectionDigest: projectionDigest, AuthorizedActionDigest: mustActionDigest(action),
		StableActionID: action.StableActionID, ExactRequestDigest: action.ExactRequestDigest,
		WriterGeneration: action.WriterGeneration, WriterFenceDigest: action.WriterFenceDigest,
		PriorOfferStateRevision: priorOfferRevision, AcceptedOfferStateRevision: priorOfferRevision + 1,
		PriorCoverageRevision: 0, AcceptedCoverageRevision: 1,
		PriorClaimFilingState: "uninitialized", AcceptedClaimFilingState: "not_open",
		PriorClaimFilingStateRevision: 0, AcceptedClaimFilingStateRevision: 1,
		ReceivedAtUnix: input.ReceivedAtUnix, AcceptedAtUnix: input.ReceivedAtUnix,
		AuthorityAdmissionEligibilityProofSetDigest: proofDigest}
	bodyDigest, _ := guarantor.Digest("tos.service.agent-guarantor-acceptance-receipt-body.v1", receiptBody)
	authorization, err := coordinator.Signer.SignObject("coverage-acceptance-receipt", bodyDigest,
		"tos.service.agent-guarantor-acceptance-receipt-signature.v1", receivedAt)
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, err
	}
	receipt := guarantor.AuthorizedCoverageAcceptanceReceiptV1{Body: receiptBody, StageActionAdmissionEvidence: stage,
		AuthorizedAcceptanceRequest: input.Request, TransitionEvidenceProjection: projection,
		AuthorityAdmissionEligibilityProofSet: eligibilityProofSet,
		Authorizations:                        []guarantor.ProfileQualifiedObjectAuthorizationV1{authorization}}
	if err := guarantor.VerifyCoverageAcceptanceReceiptV1(receipt, input.Offer, coordinator.AgreementVerifier,
		coordinator.Resolver, coordinator.Authority, receivedAt); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, fmt.Errorf("verify coverage-acceptance receipt: %w", err)
	}
	coverage, err := coordinator.Journal.AcceptOffer(input.Offer.Body.OfferID, agreementDigest, input.Offer.CoverageTerms,
		input.CoverageObligationID, requestDigest, receipt, receivedAt)
	if errors.Is(err, ErrGuarantorJournalCommittedNotSynced) {
		// The acceptance is in the journal: the coverage exists and the offer
		// is accepted. It is not rejected and not repeated. The receipt is
		// returned with the error; repeating the call returns the stored
		// receipt once the journal has confirmed the commit.
		return receipt, resolution, err
	}
	if err != nil {
		// The action is terminal and the acceptance is not in the journal. The
		// plan is: the repeated call rebuilds this receipt and commits it.
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, err
	}
	if coverage.Record.CoverageRevision != receipt.Body.AcceptedCoverageRevision ||
		coverage.Record.FilingStateRevision != receipt.Body.AcceptedClaimFilingStateRevision {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, errors.New("Guarantor acceptance journal produced an unexpected revision")
	}
	_, err = coordinator.Journal.ResolveAdmission(admissionDomainID, resolution)
	return receipt, resolution, err
}

// rejectPlannedAcceptance ends an acceptance the journal refuses: it makes the
// prepared action rejected at the authority, records that in the admission
// log and removes the plan. It returns the journal's refusal, joined with
// whatever kept the rejection from being recorded.
func (coordinator *GuarantorProviderCoordinator) rejectPlannedAcceptance(planned guarantorPlannedAction,
	action commerce.AuthorizedAction, admissionDomainID, requestDigest string, resolution commerce.ActionResolution,
	refusal error,
) (guarantor.AuthorizedCoverageAcceptanceReceiptV1, commerce.ActionResolution, error) {
	rejected, err := coordinator.Authority.Transition(action.StableActionID, action.ExactRequestDigest,
		commerce.ActionRejected, requestDigest, []string{requestDigest})
	if err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, resolution, errors.Join(refusal, err)
	}
	if _, err = coordinator.Journal.ResolveAdmission(admissionDomainID, rejected); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, rejected, errors.Join(refusal, err)
	}
	if err = coordinator.Journal.DiscardRejectedActionPlan(planned.kind, planned.scopeID, planned.subjectID,
		rejected); err != nil {
		return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, rejected, errors.Join(refusal, err)
	}
	return guarantor.AuthorizedCoverageAcceptanceReceiptV1{}, rejected, refusal
}

func guarantorEvidenceSetContains(set guarantor.CanonicalGuarantorEvidenceSetV1, digest string) bool {
	for _, item := range set.Items {
		if item.EvidenceEnvelopeDigest == digest {
			return true
		}
	}
	return false
}

func (coordinator *GuarantorProviderCoordinator) IssueFirmOffer(ctx context.Context, input GuarantorIssueOfferInput,
	fence commerce.WriterFence) (guarantor.AuthorizedFirmCoverageOfferV1, commerce.ActionResolution, error) {
	if err := ctx.Err(); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	if coordinator == nil || coordinator.Authority == nil || coordinator.Journal == nil || coordinator.Signer == nil ||
		coordinator.Resolver == nil || coordinator.PublicationResolver == nil || coordinator.UnderlyingAgreementResolver == nil ||
		coordinator.AgreementVerifier == nil || coordinator.Underwriter == nil || coordinator.Eligibility == nil || coordinator.RiskBuckets == nil ||
		coordinator.OwnerID == "" || coordinator.AgentID == "" || coordinator.PolicyRevision == 0 ||
		!canonicalSHA256(coordinator.MandateDigest) || input.CoverageObligationID == "" {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor provider coordinator is incomplete")
	}
	if !validGuarantorUnix(input.IssuedAtUnix) || !validGuarantorUnix(input.AcceptByUnix) ||
		!validGuarantorUnix(input.ReservationExpiresAtUnix) || !validGuarantorUnix(input.ExpiresAtUnix) {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor offer time is outside the supported Unix range")
	}
	issuedAt := time.Unix(int64(input.IssuedAtUnix), 0).UTC()
	if input.AcceptByUnix <= input.IssuedAtUnix ||
		input.ReservationExpiresAtUnix <= input.AcceptByUnix || input.ExpiresAtUnix < input.ReservationExpiresAtUnix {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor offer schedule is invalid")
	}
	if err := coordinator.Authority.ConfirmCurrentWriterFence(fence, issuedAt); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	profile, err := guarantor.ResolveServiceProfileArtifactV1(input.ProfileArtifact,
		coordinator.PublicationResolver, issuedAt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	if err := guarantor.VerifyQuoteRequest(input.Request, profile, coordinator.Resolver,
		coordinator.UnderlyingAgreementResolver, coordinator.AgreementVerifier, issuedAt); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	if err := guarantor.ValidateCoverageTermsAgainstServiceProfile(input.Terms, profile); err != nil || commerce.ValidateAgreementBody(input.Agreement) != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor coverage Agreement or terms are invalid")
	}
	if err := coordinator.validateAssuranceDeployment(input.Terms); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	agreementDigest, _ := commerce.AgreementBodyDigest(input.Agreement)
	requestDigest, _ := guarantor.QuoteRequestDigest(input.Request)
	termsDigest, _ := guarantor.CoverageTermsDigest(input.Terms)
	profileDigest, _ := guarantor.ServiceProfileDigest(profile)
	if input.Terms.QuoteRequestDigest != requestDigest || input.Terms.ServiceProfileDigest != profileDigest ||
		input.Terms.GuarantorAgentID != coordinator.AgentID || input.Terms.CoveredPartyAgentID != input.Request.Body.CoveredPartyAgentID ||
		input.Terms.BeneficiaryAgentID != input.Request.Body.BeneficiaryAgentID || input.Terms.CoverageEndsAtUnix > input.Terms.ClaimFilingEndsAtUnix {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor terms differ from the quote request")
	}
	estimate, err := coordinator.Underwriter.EstimateGuarantorRisk(ctx, input.Request, profile, input.Agreement, issuedAt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	policyBucketDigest, correlationBucketDigest, err := coordinator.RiskBuckets.RiskBucketDigests(ctx, input.Request, input.Agreement)
	if err != nil || !canonicalSHA256(policyBucketDigest) || !canonicalSHA256(correlationBucketDigest) {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("owner Guarantor risk buckets are unavailable")
	}
	rawEligibilityProof, err := coordinator.Eligibility.FreshEligibilityProofSet(ctx, "firm-offer-issuance",
		[]string{input.Request.Body.RequesterAgentID, input.Request.Body.CoveredPartyAgentID, input.Request.Body.BeneficiaryAgentID}, issuedAt)
	if err != nil || len(rawEligibilityProof) == 0 || len(rawEligibilityProof) > 64<<10 {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("fresh Guarantor quote eligibility proof is unavailable")
	}
	portfolio, err := coordinator.portfolioFor(input.Request.Body.CoveredPartyAgentID, input.Terms.CoverageAsset)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	decision, err := EvaluateGuarantorQuote(input.Request, coordinator.Policy, estimate, portfolio, issuedAt)
	if err != nil || !decision.Admitted {
		if err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
		}
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor quote rejected: " + decision.Reason)
	}
	baseRevision, _, _ := coordinator.Authority.Snapshot()
	if baseRevision == 0 {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor economic authority is unavailable")
	}
	scope := guarantor.ProviderExposureReservationScopeV1{SchemaVersion: 1, OwnerID: coordinator.OwnerID,
		GuarantorAgentID: coordinator.AgentID, CoverageAgreementBodyDigest: agreementDigest,
		CoverageObligationID: input.CoverageObligationID, CoverageAsset: input.Terms.CoverageAsset,
		MaximumAggregatePayout: input.Terms.MaximumAggregatePayout, SelectedAssuranceLevel: input.Terms.SelectedAssuranceLevel,
		PolicyBucketDigest: policyBucketDigest, CorrelationBucketDigest: correlationBucketDigest,
		DefaultLiabilityDisposition: "retain", ReservationExpiresAtUnix: input.ReservationExpiresAtUnix}
	scopeDigest, err := guarantor.ExposureReservationScopeDigestV1(scope)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	descriptor := guarantor.ProviderExposureAdmissionDescriptorV1{SchemaVersion: 1, GuarantorAgentID: coordinator.AgentID,
		ServiceProfileDigest: profileDigest, QuoteRequestDigest: requestDigest, CoverageID: input.Terms.CoverageID,
		CoverageVersion: input.Terms.CoverageVersion, CoverageAgreementBodyDigest: agreementDigest, CoverageTermsDigest: termsDigest,
		ReservationScope: scope, ReservationScopeDigest: scopeDigest, ReservedExposure: input.Terms.MaximumAggregatePayout,
		CollateralCredit:   commerce.AtomicAmountV1{Asset: input.Terms.CoverageAsset, AmountAtomic: decision.CollateralCreditAtomic},
		PolicyBucketDigest: policyBucketDigest, CorrelationBucketDigest: correlationBucketDigest,
		BasePortfolioRevision: baseRevision, ReservationExpiresAtUnix: input.ReservationExpiresAtUnix}
	claimants := append([]string(nil), input.Terms.PermittedClaimantSubjects...)
	sort.Strings(claimants)
	acceptanceSet := map[string]struct{}{}
	for _, predicate := range input.Agreement.AuthorizationPredicates {
		acceptanceSet[predicate.AuthoritySubject.SubjectIdentifier] = struct{}{}
	}
	acceptanceSubjects := make([]string, 0, len(acceptanceSet))
	for subject := range acceptanceSet {
		acceptanceSubjects = append(acceptanceSubjects, subject)
	}
	sort.Strings(acceptanceSubjects)
	recipientSet := guarantor.FirmOfferRecipientSetV1{SchemaVersion: 1,
		RequesterAgentID: input.Request.Body.RequesterAgentID, GuarantorAgentID: coordinator.AgentID,
		CoveredPartyAgentID: input.Terms.CoveredPartyAgentID, BeneficiaryAgentID: input.Terms.BeneficiaryAgentID,
		ClaimantSubjects: claimants, AcceptanceSubjects: acceptanceSubjects}
	recipientDigest, err := guarantor.FirmOfferRecipientSetDigestV1(recipientSet)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	zeroDigest := zeroSHA256Digest()
	var guarantorEvidenceProfile commerce.ProfileRefV1
	guarantorTargets := make([]guarantor.GuarantorSatisfiedPredicateTargetV1, 0, 1)
	for _, predicate := range input.Agreement.AuthorizationPredicates {
		if predicate.AuthoritySubject.SubjectIdentifier != coordinator.AgentID {
			continue
		}
		candidate := commerce.ProfileRefV1{ProfileURI: predicate.EvidenceProfileURI,
			ProfileVersion: uint64(predicate.EvidenceProfileVersion), ProfileDigest: predicate.EvidenceProfileDigest}
		if guarantorEvidenceProfile.ProfileURI != "" && guarantorEvidenceProfile != candidate {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor Agreement predicates use conflicting evidence profiles")
		}
		guarantorEvidenceProfile = candidate
		guarantorTargets = append(guarantorTargets, guarantor.GuarantorSatisfiedPredicateTargetV1{
			PredicateID: predicate.PredicateID, TargetProjectionDigest: predicate.EvidenceTargetProjectionDigest})
	}
	sort.Slice(guarantorTargets, func(i, j int) bool {
		left, _ := guarantor.Canonical(guarantorTargets[i])
		right, _ := guarantor.Canonical(guarantorTargets[j])
		return string(left) < string(right)
	})
	if len(guarantorTargets) == 0 || commerce.ValidateProfileRefV1(guarantorEvidenceProfile) != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("coverage Agreement lacks the Guarantor authorization predicate")
	}
	preallocationTemplate := guarantor.FirmCoverageOfferBodyV1{SchemaVersion: 1, OfferID: zeroDigest,
		OfferVersion: 1, QuoteRequestDigest: requestDigest,
		ServiceIntentDigest: input.ProfileArtifact.SelectedServiceIntentOperationDigest, ServiceProfileDigest: profileDigest,
		CoverageID: input.Terms.CoverageID, CoverageVersion: input.Terms.CoverageVersion,
		CoverageAgreementBodyDigest: agreementDigest, CoverageTermsDigest: termsDigest, GuarantorAgentID: coordinator.AgentID,
		CoveredPartyAgentID: input.Terms.CoveredPartyAgentID, BeneficiaryAgentID: input.Terms.BeneficiaryAgentID,
		UnderlyingAgreementBodyDigest: input.Terms.UnderlyingAgreementBodyDigest,
		CoveredObligationIDs:          append([]string(nil), input.Terms.CoveredObligationIDs...),
		CoverageObligationID:          input.CoverageObligationID, PremiumObligationIDs: append([]string(nil), input.Terms.PremiumObligationIDs...),
		CollateralObligationID:     input.Terms.CollateralObligationID,
		PayoutTemplateObligationID: input.Terms.PayoutTemplate.AgreementObligationID,
		GuarantorPredicateTargets:  append([]guarantor.GuarantorSatisfiedPredicateTargetV1(nil), guarantorTargets...),
		GuarantorEvidenceProfile:   guarantorEvidenceProfile, ReservationID: zeroDigest,
		ExposureAdmissionReceiptDigest: zeroDigest, MaxAcceptances: 1,
		ValidFromUnix: input.IssuedAtUnix, AcceptByUnix: input.AcceptByUnix,
		AcceptanceProcessingGraceSeconds: profile.AdmissionLimits.MaximumAcceptanceProcessingGraceSeconds,
		WithdrawalPolicy:                 "forbidden", ExpiresAtUnix: input.ExpiresAtUnix,
		RequiredExtensions: append([]commerce.ProfileRefV1(nil), input.Terms.RequiredExtensions...),
		OptionalExtensions: append([]commerce.ProfileRefV1(nil), input.Terms.OptionalExtensions...)}
	effect := guarantor.FirmOfferAuthorityInstanceEffectV1{SchemaVersion: 1, GuarantorAgentID: coordinator.AgentID,
		AuthorizedQuoteRequestEnvelopeDigest: requestDigest, CoverageAgreementBodyDigest: agreementDigest,
		CoverageTermsDigest: termsDigest, RecipientSet: recipientSet, RecipientSetDigest: recipientDigest,
		ReservationScope: scope, ReservationScopeDigest: scopeDigest, ReservedExposure: input.Terms.MaximumAggregatePayout,
		PreallocationOfferTemplate: preallocationTemplate}
	effectBytes, err := guarantor.Canonical(effect)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	effectDigest, err := commerce.DownstreamEffectDescriptorDigest(effectBytes)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	instance, err := coordinator.Authority.AllocateInstance(commerce.AuthorityInstanceAllocationRequest{OwnerID: coordinator.OwnerID,
		AgentID: coordinator.AgentID, PurposeKind: "firm-offer", MandateDigest: coordinator.MandateDigest,
		ApprovalDigestOrZero: zeroSHA256Digest(), DownstreamEffectDescriptorDigest: effectDigest,
		PredecessorAuthorityInstanceID: zeroSHA256Digest()}, fence)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	// A journal that cannot be read may hold a plan: issuing a second action
	// beside it is exactly what the plan exists to prevent.
	priorPlan, found, err := coordinator.Journal.FirmOfferIssuancePlan(instance.AuthorityInstanceID)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	if found {
		priorResolution, resolveErr := resolveGuarantorAction(coordinator.Authority, priorPlan.Action.StableActionID,
			priorPlan.Action.ExactRequestDigest)
		if resolveErr != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, resolveErr
		}
		if priorResolution.State != commerce.ActionUnknown {
			if err := guarantor.VerifyFirmOffer(priorPlan.Offer, input.Request, input.Agreement, coordinator.Resolver,
				coordinator.PublicationResolver, coordinator.UnderlyingAgreementResolver,
				coordinator.AgreementVerifier, issuedAt); err != nil {
				return guarantor.AuthorizedFirmCoverageOfferV1{}, priorResolution, errors.New("persisted Guarantor firm-offer plan no longer verifies")
			}
			return coordinator.resumeFirmOfferIssuancePlan(priorPlan, priorResolution)
		}
		if err := coordinator.Journal.DiscardUnadmittedFirmOfferIssuancePlan(instance.AuthorityInstanceID,
			coordinator.Authority); err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, priorResolution, err
		}
	}
	// A completed issuance leaves no plan. The same request then names an
	// offer the journal already holds: it is returned as issued, never issued
	// a second time under the portfolio revision of this later call.
	if issued, issuedResolution, replayed, replayErr := coordinator.issuedFirmOffer(instance.AuthorityInstanceID,
		input, issuedAt); replayErr != nil || replayed {
		return issued, issuedResolution, replayErr
	}
	descriptorDigest, err := guarantor.ExposureAdmissionDescriptorDigestV1(descriptor)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	reservationID, err := guarantor.ReservationIDV1(coordinator.AgentID, instance.AuthorityInstanceID, descriptorDigest)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	unsignedTemplate := preallocationTemplate
	unsignedTemplate.OfferID = instance.AuthorityInstanceID
	unsignedTemplate.ReservationID = reservationID
	requestBody := guarantor.FirmOfferIssuanceActionBodyV1{SchemaVersion: 1,
		AuthorityInstanceID: instance.AuthorityInstanceID, AuthorityInstanceRecord: instance,
		AuthorityInstanceEffect: effect, AuthorizedQuoteRequest: input.Request,
		ServiceProfileArtifact: input.ProfileArtifact, UnsignedOfferTemplate: unsignedTemplate,
		ExposureAdmissionDescriptor: descriptor, ExpectedPortfolioRevision: baseRevision}
	if err := guarantor.ValidateFirmOfferIssuanceActionBodyV1(requestBody); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	canonicalRequest, err := guarantor.Canonical(requestBody)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	fields := map[string]commerce.SemanticValue{"owner_id": commerce.ID(coordinator.OwnerID), "agent_id": commerce.ID(coordinator.AgentID),
		"agreement_body_digest": commerce.Digest32(agreementDigest), "quote_request_digest": commerce.Digest32(requestDigest),
		"recipient_set_digest": commerce.Digest32(recipientDigest), "authority_instance_id": commerce.Digest32(instance.AuthorityInstanceID),
		"offer_terms_digest": commerce.Digest32(termsDigest)}
	action, err := commerce.BuildAuthorizedAction(coordinator.OwnerID, coordinator.AgentID, "commercial.quote.issue", fields,
		canonicalRequest, fence, coordinator.PolicyRevision, coordinator.MandateDigest, "", agreementDigest, input.ExpiresAtUnix)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	action, err = coordinator.Authority.SignAction(action, fence)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	offerAdmissionDomain, err := firmOfferAdmissionDomainID(instance.AuthorityInstanceID)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	offerAdmission, err := coordinator.Journal.BeginAdmission(offerAdmissionDomain, action.StableActionID,
		action.ExactRequestDigest, issuedAt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	eligibilityProofSet, err := buildGuarantorEligibilityProofSet(rawEligibilityProof, action, requestDigest,
		[]string{input.Request.Body.RequesterAgentID, input.Request.Body.CoveredPartyAgentID, input.Request.Body.BeneficiaryAgentID},
		"firm-offer-issuance", action.ExactRequestDigest, profile.AuthorityDomainDigest,
		profile.ExposureAuthorizationProfile, offerAdmissionDomain, offerAdmission.Sequence, input.IssuedAtUnix)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, err
	}
	grossExposure, ok := new(big.Int).SetString(decision.GrossExposureAtomic, 10)
	if !ok || !grossExposure.IsUint64() || decision.NetExposureAtomic != decision.GrossExposureAtomic {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, errors.New("Guarantor local authority exposure exceeds its uint64 deployment profile")
	}
	coverageAsset := input.Terms.CoverageAsset
	reservation := ExposureReservation{ReservationID: reservationID, AgreementDigest: agreementDigest, Asset: &coverageAsset,
		MaximumLossAtomic: grossExposure.Uint64()}
	var resolution commerce.ActionResolution
	actionDigest, _ := commerce.AuthorizedActionDigest(action)
	proofDigest, _ := guarantor.AuthorityAdmissionEligibilityProofSetDigestV1(eligibilityProofSet)
	receiptBody := guarantor.ProviderExposureAdmissionReceiptBodyV1{SchemaVersion: 1, AuthorityID: action.AuthorityID,
		GuarantorAgentID: coordinator.AgentID, DescriptorDigest: descriptorDigest, AuthorizedActionDigest: actionDigest,
		ReservationID: reservationID, StableActionID: action.StableActionID, ExactRequestDigest: action.ExactRequestDigest,
		WriterGeneration: action.WriterGeneration, WriterFenceDigest: action.WriterFenceDigest, BasePortfolioRevision: baseRevision,
		AdmittedPortfolioRevision: baseRevision + 1, ReservedExposure: input.Terms.MaximumAggregatePayout, State: "reserved",
		AdmittedAtUnix: input.IssuedAtUnix, ExpiresAtUnix: input.ReservationExpiresAtUnix,
		AuthorityAdmissionEligibilityProofSetDigest: proofDigest}
	receiptBodyDigest, _ := guarantor.Digest("tos.service.agent-guarantor-exposure-receipt-body.v1", receiptBody)
	receiptAuthorization, err := coordinator.Signer.SignObject("exposure-admission-receipt", receiptBodyDigest,
		"tos.service.agent-guarantor-exposure-receipt-signature.v1", issuedAt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	receipt := guarantor.AuthorizedProviderExposureAdmissionReceiptV1{Body: receiptBody, Descriptor: descriptor,
		AuthorityAdmissionEligibilityProofSet: eligibilityProofSet,
		Authorizations:                        []guarantor.ProfileQualifiedObjectAuthorizationV1{receiptAuthorization}}
	receiptDigest, err := guarantor.ExposureAdmissionReceiptDigestV1(receipt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	offerBody := unsignedTemplate
	offerBody.ExposureAdmissionReceiptDigest = receiptDigest
	offerBodyDigest, _ := guarantor.Digest("tos.service.agent-guarantor-firm-offer-body.v1", offerBody)
	offerAuthorization, err := coordinator.Signer.SignObject("firm-coverage-offer", offerBodyDigest,
		"tos.service.agent-guarantor-firm-offer-signature.v1", issuedAt)
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	offer := guarantor.AuthorizedFirmCoverageOfferV1{Body: offerBody, CoverageTerms: input.Terms,
		ExposureAdmissionReceipt: receipt, AuthorizedQuoteRequest: input.Request,
		ServiceProfileArtifact: input.ProfileArtifact,
		Authorizations:         []guarantor.ProfileQualifiedObjectAuthorizationV1{offerAuthorization}}
	if err := guarantor.VerifyFirmOffer(offer, input.Request, input.Agreement, coordinator.Resolver,
		coordinator.PublicationResolver, coordinator.UnderlyingAgreementResolver,
		coordinator.AgreementVerifier, issuedAt); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	offerDigest, _ := guarantor.FirmOfferDigest(offer)
	position := GuarantorOfferPosition{QuoteRequestDigest: requestDigest, CoveredPartyAgentID: input.Terms.CoveredPartyAgentID,
		CoverageAsset:       input.Terms.CoverageAsset,
		GrossExposureAtomic: decision.GrossExposureAtomic, NetExposureAtomic: decision.NetExposureAtomic,
		AcceptByUnix: input.AcceptByUnix, ReservationExpiresAt: input.ReservationExpiresAtUnix, AuthorizedFirmOffer: &offer,
		Record: guarantor.OfferRecord{OfferID: instance.AuthorityInstanceID, ReservationID: reservationID,
			AgreementDigest: agreementDigest, Status: guarantor.OfferReservedUnsigned,
			StateRevision:      guarantorReservedUnsignedOfferRevision,
			LastEvidenceDigest: descriptorDigest}}
	plan := GuarantorFirmOfferIssuancePlan{AuthorityInstanceID: instance.AuthorityInstanceID,
		AdmissionDomainID: offerAdmissionDomain, Action: action, Fields: fields,
		CanonicalRequest: canonicalRequest, Reservation: reservation, Offer: offer,
		OfferDigest: offerDigest, ReceiptDigest: receiptDigest, Position: position}
	if err := coordinator.Journal.SaveFirmOfferIssuancePlan(plan); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	resolution, err = coordinator.Authority.Admit(action, fields, canonicalRequest, fence, &reservation)
	if err != nil || (resolution.State != commerce.ActionPrepared && resolution.State != commerce.ActionTerminal) {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution,
			firstError(err, errors.New("Guarantor exposure action was not prepared or recovered terminal"))
	}
	if resolution.State == commerce.ActionTerminal {
		if _, err := coordinator.Journal.ResolveAdmission(offerAdmissionDomain, resolution); err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
		}
		if err := coordinator.Journal.CompleteFirmOfferIssuancePlan(instance.AuthorityInstanceID, offerDigest); err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
		}
		return offer, resolution, nil
	}
	if err := coordinator.Journal.ReserveUnsignedOffer(position); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	if _, err := coordinator.Journal.CommitFirmOffer(instance.AuthorityInstanceID, offerDigest); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	resolution, err = coordinator.Authority.Transition(action.StableActionID, action.ExactRequestDigest, commerce.ActionTerminal,
		offerDigest, sortedGuarantorEvidence(receiptDigest, offerDigest))
	if err == nil {
		_, err = coordinator.Journal.ResolveAdmission(offerAdmissionDomain, resolution)
	}
	if err == nil {
		err = coordinator.Journal.CompleteFirmOfferIssuancePlan(instance.AuthorityInstanceID, offerDigest)
	}
	return offer, resolution, err
}

func (coordinator *GuarantorProviderCoordinator) validateAssuranceDeployment(terms guarantor.CoverageTermsV1) error {
	switch terms.SelectedAssuranceLevel {
	case guarantor.AssuranceUnsecuredSigned:
		return nil
	case guarantor.AssuranceCollateralAttested:
		if !coordinator.CollateralAdapterEnabled || coordinator.CollateralFinalityVerifier == nil ||
			terms.CollateralTerms == nil || !containsString(coordinator.CollateralAdapterProfileDigests,
			terms.CollateralTerms.CustodyAdapterProfile.ProfileDigest) {
			return errors.New("collateral-attested Guarantor offer has no owner-enabled finalized Adapter")
		}
		return nil
	case guarantor.AssuranceIndependentlyEnforced:
		// This coordinator owns the local coverage, claim, and exposure CAS
		// domains. It must never advertise an assurance level whose defining
		// property is that those mutations remain reachable after this
		// Guarantor runtime and its control roots are removed. Such offers are
		// issued only by a separately deployed Independent*OperationAdapter.
		return errors.New("independently-enforceable Guarantor offers require external operation Adapters")
	default:
		return errors.New("unsupported Guarantor assurance deployment")
	}
}

func (coordinator *GuarantorProviderCoordinator) resumeFirmOfferIssuancePlan(plan GuarantorFirmOfferIssuancePlan,
	resolution commerce.ActionResolution) (guarantor.AuthorizedFirmCoverageOfferV1, commerce.ActionResolution, error) {
	if resolution.State == commerce.ActionPrepared {
		// The run that stored the plan may have stopped with the offer not yet
		// reserved, reserved, or already issued in the journal. An issued offer
		// no longer equals the plan's unsigned position, so it is recognized by
		// its exact envelope and neither reserved nor issued a second time.
		issued, err := coordinator.plannedFirmOfferIsIssued(plan)
		if err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
		}
		if !issued {
			if err = coordinator.Journal.ReserveUnsignedOffer(plan.Position); err != nil {
				return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
			}
			if _, err = coordinator.Journal.CommitFirmOffer(plan.AuthorityInstanceID, plan.OfferDigest); err != nil {
				return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
			}
		}
		resolution, err = coordinator.Authority.Transition(plan.Action.StableActionID, plan.Action.ExactRequestDigest,
			commerce.ActionTerminal, plan.OfferDigest, sortedGuarantorEvidence(plan.ReceiptDigest, plan.OfferDigest))
		if err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
		}
	}
	if resolution.State != commerce.ActionTerminal {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, errors.New("persisted Guarantor firm-offer plan has a non-recoverable authority state")
	}
	if _, err := coordinator.Journal.ResolveAdmission(plan.AdmissionDomainID, resolution); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	if err := coordinator.Journal.CompleteFirmOfferIssuancePlan(plan.AuthorityInstanceID, plan.OfferDigest); err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, err
	}
	return plan.Offer, resolution, nil
}

// issuedFirmOffer returns the offer the journal holds as issued under
// authorityInstanceID, with the terminal resolution of its issuance action,
// and whether there is one. The authority derives that identity from the
// request, so the stored offer is the answer to a repeated request; it is
// returned only if it still verifies against the request and Agreement of
// this call and its issuance is terminal at the authority.
func (coordinator *GuarantorProviderCoordinator) issuedFirmOffer(authorityInstanceID string,
	input GuarantorIssueOfferInput, issuedAt time.Time,
) (guarantor.AuthorizedFirmCoverageOfferV1, commerce.ActionResolution, bool, error) {
	_, offers, _, err := coordinator.Journal.Snapshot()
	if err != nil {
		return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, false, err
	}
	for _, position := range offers {
		if position.Record.OfferID != authorityInstanceID || position.OfferEnvelopeDigest == "" ||
			position.AuthorizedFirmOffer == nil {
			continue
		}
		offer := *position.AuthorizedFirmOffer
		digest, digestErr := guarantor.FirmOfferDigest(offer)
		if digestErr != nil || digest != position.OfferEnvelopeDigest {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, false,
				errors.New("stored Guarantor firm offer differs from its recorded envelope")
		}
		resolution := coordinator.Authority.Resolve(offer.ExposureAdmissionReceipt.Body.StableActionID,
			offer.ExposureAdmissionReceipt.Body.ExactRequestDigest)
		if resolution.State != commerce.ActionTerminal {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, false,
				errors.New("stored Guarantor firm offer has no terminal issuance")
		}
		if err := guarantor.VerifyFirmOffer(offer, input.Request, input.Agreement, coordinator.Resolver,
			coordinator.PublicationResolver, coordinator.UnderlyingAgreementResolver,
			coordinator.AgreementVerifier, issuedAt); err != nil {
			return guarantor.AuthorizedFirmCoverageOfferV1{}, resolution, false,
				fmt.Errorf("stored Guarantor firm offer no longer verifies for this request: %w", err)
		}
		return offer, resolution, true, nil
	}
	return guarantor.AuthorizedFirmCoverageOfferV1{}, commerce.ActionResolution{}, false, nil
}

// plannedFirmOfferIsIssued reports whether the journal already holds the
// plan's offer as issued: stored under the plan's identity with the plan's
// exact envelope. An offer stored under that envelope digest that is not the
// plan's offer is a conflict, never a reason to issue again.
func (coordinator *GuarantorProviderCoordinator) plannedFirmOfferIsIssued(
	plan GuarantorFirmOfferIssuancePlan,
) (bool, error) {
	stored, found, err := coordinator.Journal.FirmOfferByDigest(plan.OfferDigest)
	if err != nil || !found {
		return false, err
	}
	if stored.Body.OfferID != plan.AuthorityInstanceID || !sameJSON(stored, plan.Offer) {
		return false, errors.New("Guarantor journal holds another offer under the planned firm offer's digest")
	}
	return true, nil
}

// portfolioFor sums the exposure an underwriting decision is made against. A
// journal that cannot be read holds an unknown exposure, not none, so it is an
// error and no quote is evaluated against it.
func (coordinator *GuarantorProviderCoordinator) portfolioFor(counterparty string,
	asset commerce.AssetIdentityV1,
) (GuarantorPortfolioSnapshot, error) {
	_, offers, coverages, err := coordinator.Journal.Snapshot()
	if err != nil {
		return GuarantorPortfolioSnapshot{}, err
	}
	aggregate, party := new(big.Int), new(big.Int)
	var activeOffers, activeCoverages, activeClaims uint32
	coveredPartyByReservation := make(map[string]string, len(offers))
	assetByReservation := make(map[string]commerce.AssetIdentityV1, len(offers))
	reservationReleased := make(map[string]bool, len(offers))
	for _, offer := range offers {
		coveredPartyByReservation[offer.Record.ReservationID] = offer.CoveredPartyAgentID
		assetByReservation[offer.Record.ReservationID] = offer.CoverageAsset
		if offer.CoverageAsset == asset &&
			(offer.Record.Status == guarantor.OfferIssued || offer.Record.Status == guarantor.OfferAcceptanceResolving) {
			activeOffers++
		}
	}
	if coordinator.Authority != nil {
		_, _, reservations := coordinator.Authority.Snapshot()
		for _, reservation := range reservations {
			reservationReleased[reservation.ReservationID] = reservation.Released
			if reservation.Released || assetByReservation[reservation.ReservationID] != asset {
				continue
			}
			value := new(big.Int).SetUint64(reservation.MaximumLossAtomic)
			aggregate.Add(aggregate, value)
			if coveredPartyByReservation[reservation.ReservationID] == counterparty {
				party.Add(party, value)
			}
		}
	}
	for _, coverage := range coverages {
		terminalCoverage := coverage.Record.CoverageStatus == guarantor.CoverageClosed ||
			coverage.Record.CoverageStatus == guarantor.CoverageCancelled ||
			coverage.Record.CoverageStatus == guarantor.CoverageClosedNotActivated ||
			coverage.Record.CoverageStatus == guarantor.CoverageExhausted ||
			coverage.Record.CoverageStatus == guarantor.CoverageDefaulted
		if !terminalCoverage && coverage.Terms.CoverageAsset == asset {
			activeCoverages++
			activeClaims, err = addGuarantorClaimCount(activeClaims, uint64(len(coverage.Claims)))
			if err != nil {
				return GuarantorPortfolioSnapshot{}, err
			}
		}
		// A released reservation may still have consumed realized loss or a
		// retained default liability. Those buckets remain part of aggregate
		// underwriting exposure even though the unused residual was returned.
		// An amount that does not parse is an unknown exposure, not none: the
		// portfolio fails instead of counting it as zero.
		if reservationReleased[coverage.Record.ReservationID] && coverage.Terms.CoverageAsset == asset {
			paid, paidErr := nonnegativeBig(coverage.PaidAtomic)
			if paidErr != nil {
				return GuarantorPortfolioSnapshot{}, fmt.Errorf("Guarantor coverage %s paid amount: %w",
					coverage.Record.CoverageAgreementBodyDigest, paidErr)
			}
			defaulted, defaultedErr := nonnegativeBig(coverage.DefaultedAtomic)
			if defaultedErr != nil {
				return GuarantorPortfolioSnapshot{}, fmt.Errorf("Guarantor coverage %s defaulted amount: %w",
					coverage.Record.CoverageAgreementBodyDigest, defaultedErr)
			}
			consumed := new(big.Int).Add(paid, defaulted)
			aggregate.Add(aggregate, consumed)
			if coveredPartyByReservation[coverage.Record.ReservationID] == counterparty {
				party.Add(party, consumed)
			}
		}
	}
	return GuarantorPortfolioSnapshot{
		AggregateReservedAtomic: aggregate.String(), CounterpartyReservedAtomic: party.String(),
		ActiveOffers: activeOffers, ActiveCoverages: activeCoverages, ActiveClaims: activeClaims,
	}, nil
}

// addGuarantorClaimCount adds one coverage's claim count to a portfolio's
// total. The total is compared with a policy limit, so a count that does not
// fit is an error, never a wrapped smaller number.
func addGuarantorClaimCount(total uint32, claims uint64) (uint32, error) {
	if claims > math.MaxUint32 || uint64(total) > math.MaxUint32-claims {
		return 0, errors.New("Guarantor portfolio claim count exceeds its range")
	}
	return total + uint32(claims), nil
}

func firstError(primary, fallback error) error {
	if primary != nil {
		return primary
	}
	return fallback
}

func sortGuarantorAuthorizations(values []guarantor.ProfileQualifiedObjectAuthorizationV1) {
	sort.Slice(values, func(i, j int) bool {
		left, _ := guarantor.Canonical(values[i])
		right, _ := guarantor.Canonical(values[j])
		return string(left) < string(right)
	})
}

func sortedGuarantorEvidence(values ...string) []string {
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}
