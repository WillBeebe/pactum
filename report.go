package pactum

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
)

// AgentReportSchema is the Legatus envelope schema identifier.
const AgentReportSchema = "agent-report/v1"

// Allowed Legatus agent-report/v1 status values.
const (
	StatusOK        = "ok"
	StatusAttention = "attention"
	StatusError     = "error"
)

// AgentReport is the structured stdout envelope consumed by Legatus.
type AgentReport struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}

// DemoAgreementSummary captures key verifiable fields of a demo agreement.
type DemoAgreementSummary struct {
	Revision          int      `json:"revision"`
	Parties           []string `json:"parties"`
	PredecessorDigest string   `json:"predecessor_digest"`
	TermsDigest       string   `json:"terms_digest"`
	ProposalDigest    string   `json:"proposal_digest"`
	AgreementDigest   string   `json:"agreement_digest"`
	Terms             Terms    `json:"terms"`
	Verified          bool     `json:"verified"`
}

// DemoResult is the structured payload emitted by `pactum demo`.
type DemoResult struct {
	AutomaticExecution       bool                 `json:"automatic_execution"`
	CommutativityVerified    bool                 `json:"commutativity_verified"`
	InitialAgreement         DemoAgreementSummary `json:"initial_agreement"`
	AmendedAgreement         DemoAgreementSummary `json:"amended_agreement"`
	ChainVerified            bool                 `json:"chain_verified"`
	ConflictFieldsDetected   []string             `json:"conflict_fields_detected"`
	StaleAmendmentRejected   bool                 `json:"stale_amendment_rejected"`
	MissingValueRejected     bool                 `json:"missing_value_rejected"`
	MissingValueFieldsCaught []string             `json:"missing_value_fields_caught"`
}

// RunDemo executes an offline, deterministic demonstration of two-party policy
// negotiation, commutativity, dual-party Ed25519 approval binding, chained
// amendment verification, conflict detection, stale-amendment rejection, and
// missing-value rejection. It never executes negotiated tools or touches disk.
func RunDemo() AgentReport {
	res, err := executeDemo()
	if err != nil {
		return AgentReport{
			Schema:  AgentReportSchema,
			Project: "pactum",
			Status:  StatusError,
			Summary: fmt.Sprintf("Pactum offline demo failed: %v.", err),
			Result:  map[string]any{"error": err.Error(), "automatic_execution": false},
		}
	}
	return AgentReport{
		Schema:  AgentReportSchema,
		Project: "pactum",
		Status:  StatusOK,
		Summary: "Negotiated and verified a two-party policy agreement and revision-2 amendment while rejecting conflicting policies, stale amendments, and missing values.",
		Result:  res,
	}
}

func executeDemo() (DemoResult, error) {
	// Deterministic synthetic demo keypairs (in-memory only, never real credentials).
	acmeKey, err := KeypairFromSeed("acme-requester", demoSeed("pactum-demo-acme-v1"))
	if err != nil {
		return DemoResult{}, err
	}
	novaKey, err := KeypairFromSeed("nova-executor", demoSeed("pactum-demo-nova-v1"))
	if err != nil {
		return DemoResult{}, err
	}
	trustedKeys := map[string]string{
		acmeKey.PartyID: acmeKey.PublicKey,
		novaKey.PartyID: novaKey.PublicKey,
	}

	acmePolicy := Policy{
		Schema:  PolicySchema,
		PartyID: "acme-requester",
		Tools: &ToolPolicy{
			Allowed:  []string{"git-diff", "go-test", "read-file", "static-check"},
			Required: []string{"go-test", "read-file"},
		},
		DataRegions: []string{"eu-central", "us-west"},
		Budget: &BudgetPolicy{
			Currency: strPtr("USD"),
			MinCents: int64Ptr(5000),
			MaxCents: int64Ptr(25000),
		},
		CompletionWindow: &CompletionWindowPolicy{
			Earliest:           strPtr("2026-12-14T09:00:00Z"),
			Latest:             strPtr("2026-12-18T18:00:00Z"),
			MinDurationSeconds: int64Ptr(3600),
			MaxDurationSeconds: int64Ptr(86400),
		},
		Review: &ReviewPolicy{
			MinReviewers:              intPtr(1),
			MaxReviewers:              intPtr(3),
			RequireIndependentWitness: boolPtr(true),
			RequireHumanApproval:      boolPtr(false),
			AllowedModes:              []string{"human_signoff", "repro_check", "witness_attestation"},
			RequiredModes:             []string{"witness_attestation"},
		},
	}

	novaPolicyV1 := Policy{
		Schema:  PolicySchema,
		PartyID: "nova-executor",
		Tools: &ToolPolicy{
			Allowed:  []string{"go-test", "read-file", "static-check", "write-patch"},
			Required: []string{"static-check"},
		},
		DataRegions: []string{"ap-northeast", "us-west"},
		Budget: &BudgetPolicy{
			Currency: strPtr("USD"),
			MinCents: int64Ptr(10000),
			MaxCents: int64Ptr(40000),
		},
		CompletionWindow: &CompletionWindowPolicy{
			Earliest:           strPtr("2026-12-14T12:00:00Z"),
			Latest:             strPtr("2026-12-16T12:00:00Z"),
			MinDurationSeconds: int64Ptr(7200),
			MaxDurationSeconds: int64Ptr(172800),
		},
		Review: &ReviewPolicy{
			MinReviewers:              intPtr(2),
			MaxReviewers:              intPtr(4),
			RequireIndependentWitness: boolPtr(false),
			RequireHumanApproval:      boolPtr(false),
			AllowedModes:              []string{"repro_check", "witness_attestation"},
			RequiredModes:             []string{},
		},
	}

	// 1. Initial negotiation + commutativity verification.
	ab, err := Negotiate(acmePolicy, novaPolicyV1)
	if err != nil || !ab.Feasible || ab.Proposal == nil {
		return DemoResult{}, fmt.Errorf("initial negotiation failed: %v", err)
	}
	ba, err := Negotiate(novaPolicyV1, acmePolicy)
	if err != nil || !ba.Feasible || ba.Proposal == nil {
		return DemoResult{}, fmt.Errorf("reverse initial negotiation failed: %v", err)
	}
	commutativityOK := ab.Proposal.TermsDigest == ba.Proposal.TermsDigest &&
		ab.Proposal.ProposalDigest == ba.Proposal.ProposalDigest
	if !commutativityOK {
		return DemoResult{}, errors.New("commutativity check failed")
	}

	appAcmeV1, err := ApproveProposal(*ab.Proposal, acmeKey, "2026-12-13T18:00:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	appNovaV1, err := ApproveProposal(*ab.Proposal, novaKey, "2026-12-13T18:01:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	v1, err := BindApprovals(*ab.Proposal, []Approval{appAcmeV1, appNovaV1}, trustedKeys, nil)
	if err != nil {
		return DemoResult{}, err
	}
	if err := VerifyAgreement(v1, trustedKeys, VerifyOptions{}); err != nil {
		return DemoResult{}, err
	}

	// 2. Revision-2 amendment bound to v1.AgreementDigest.
	novaPolicyV2 := novaPolicyV1
	novaPolicyV2.Budget = &BudgetPolicy{
		Currency: strPtr("USD"),
		MinCents: int64Ptr(12000),
		MaxCents: int64Ptr(20000),
	}
	novaPolicyV2.Review = &ReviewPolicy{
		MinReviewers:              intPtr(2),
		MaxReviewers:              intPtr(3),
		RequireIndependentWitness: boolPtr(true),
		RequireHumanApproval:      boolPtr(false),
		AllowedModes:              []string{"repro_check", "witness_attestation"},
		RequiredModes:             []string{"repro_check"},
	}

	amendRes, err := NegotiateAmendmentVerified(v1, trustedKeys, acmePolicy, novaPolicyV2)
	if err != nil || !amendRes.Feasible || amendRes.Proposal == nil {
		return DemoResult{}, fmt.Errorf("amendment negotiation failed: %v", err)
	}
	appAcmeV2, err := ApproveProposal(*amendRes.Proposal, acmeKey, "2026-12-13T19:00:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	appNovaV2, err := ApproveProposal(*amendRes.Proposal, novaKey, "2026-12-13T19:01:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	v2, err := BindApprovals(*amendRes.Proposal, []Approval{appAcmeV2, appNovaV2}, trustedKeys, &v1)
	if err != nil {
		return DemoResult{}, err
	}
	if err := VerifyChain([]Agreement{v1, v2}, trustedKeys); err != nil {
		return DemoResult{}, err
	}

	// 3. Negative check: field-specific conflicts on empty intersections.
	conflictPolicy := Policy{
		Schema:  PolicySchema,
		PartyID: "orion-conflict",
		Tools: &ToolPolicy{
			Allowed:  []string{"shell-exec"},
			Required: []string{"shell-exec"},
		},
		DataRegions: []string{"ap-south"},
		Budget: &BudgetPolicy{
			Currency: strPtr("USD"),
			MinCents: int64Ptr(50000),
			MaxCents: int64Ptr(90000),
		},
		CompletionWindow: &CompletionWindowPolicy{
			Earliest:           strPtr("2026-12-25T00:00:00Z"),
			Latest:             strPtr("2026-12-26T00:00:00Z"),
			MinDurationSeconds: int64Ptr(3600),
			MaxDurationSeconds: int64Ptr(7200),
		},
		Review: &ReviewPolicy{
			MinReviewers:              intPtr(4),
			MaxReviewers:              intPtr(5),
			RequireIndependentWitness: boolPtr(true),
			RequireHumanApproval:      boolPtr(true),
			AllowedModes:              []string{"manual_audit"},
			RequiredModes:             []string{"manual_audit"},
		},
	}
	conflictRes, err := Negotiate(acmePolicy, conflictPolicy)
	if err != nil || conflictRes.Feasible || len(conflictRes.Conflicts) == 0 {
		return DemoResult{}, errors.New("expected conflicts were not detected")
	}
	conflictFields := make([]string, 0, len(conflictRes.Conflicts))
	for _, c := range conflictRes.Conflicts {
		conflictFields = append(conflictFields, c.Field)
	}

	// 4. Negative check: stale amendment targeting v1 after v2 is active.
	staleProp, err := NegotiateAmendmentVerified(v1, trustedKeys, acmePolicy, novaPolicyV1)
	if err != nil || !staleProp.Feasible || staleProp.Proposal == nil {
		return DemoResult{}, fmt.Errorf("build stale amendment: %v", err)
	}
	staleAcmeApp, err := ApproveProposal(*staleProp.Proposal, acmeKey, "2026-12-13T19:05:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	staleNovaApp, err := ApproveProposal(*staleProp.Proposal, novaKey, "2026-12-13T19:06:00Z")
	if err != nil {
		return DemoResult{}, err
	}
	staleAgreement, err := BindApprovals(*staleProp.Proposal, []Approval{staleAcmeApp, staleNovaApp}, trustedKeys, &v1)
	if err != nil {
		return DemoResult{}, err
	}
	staleErr := VerifyAmendmentAgainstCurrent(staleAgreement, v2, trustedKeys)
	if !errors.Is(staleErr, ErrStaleAmendment) {
		return DemoResult{}, fmt.Errorf("expected ErrStaleAmendment, got %v", staleErr)
	}

	// 5. Negative check: misleading missing values rejected during parsing.
	missingJSON := []byte(`{
		"schema": "pactum-policy/v1",
		"party_id": "incomplete-party",
		"tools": {"allowed": ["go-test"], "required": []},
		"data_regions": ["us-west"],
		"budget": {"currency": "USD", "max_cents": 10000},
		"completion_window": {
			"earliest": "2026-12-14T09:00:00Z",
			"latest": "2026-12-16T09:00:00Z",
			"min_duration_seconds": 3600,
			"max_duration_seconds": 7200
		},
		"review": {
			"min_reviewers": 1,
			"max_reviewers": 2,
			"require_human_approval": false,
			"allowed_modes": ["witness_attestation"],
			"required_modes": []
		}
	}`)
	_, missingErr := ParsePolicy(missingJSON)
	var valErr *ValidationError
	if !errors.As(missingErr, &valErr) || len(valErr.Issues) == 0 {
		return DemoResult{}, fmt.Errorf("expected ValidationError for missing values, got %v", missingErr)
	}
	missingFields := make([]string, 0, len(valErr.Issues))
	for _, issue := range valErr.Issues {
		missingFields = append(missingFields, issue.Field)
	}

	return DemoResult{
		AutomaticExecution:    false,
		CommutativityVerified: commutativityOK,
		InitialAgreement: DemoAgreementSummary{
			Revision:          v1.Revision,
			Parties:           v1.Terms.Parties,
			PredecessorDigest: v1.PredecessorDigest,
			TermsDigest:       v1.TermsDigest,
			ProposalDigest:    v1.ProposalDigest,
			AgreementDigest:   v1.AgreementDigest,
			Terms:             v1.Terms,
			Verified:          true,
		},
		AmendedAgreement: DemoAgreementSummary{
			Revision:          v2.Revision,
			Parties:           v2.Terms.Parties,
			PredecessorDigest: v2.PredecessorDigest,
			TermsDigest:       v2.TermsDigest,
			ProposalDigest:    v2.ProposalDigest,
			AgreementDigest:   v2.AgreementDigest,
			Terms:             v2.Terms,
			Verified:          true,
		},
		ChainVerified:            true,
		ConflictFieldsDetected:   conflictFields,
		StaleAmendmentRejected:   true,
		MissingValueRejected:     true,
		MissingValueFieldsCaught: missingFields,
	}, nil
}

func demoSeed(label string) [ed25519.SeedSize]byte {
	return sha256.Sum256([]byte(label))
}

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }
func intPtr(v int) *int       { return &v }
func boolPtr(v bool) *bool    { return &v }
