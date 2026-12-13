package pactum

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrSameParty is returned when both input policies belong to the same party_id.
var ErrSameParty = errors.New("two-party negotiation requires distinct party_id values")

// ErrPartyMismatch is returned when an amendment's parties differ from its predecessor.
var ErrPartyMismatch = errors.New("amendment parties do not match predecessor agreement")

// Conflict describes a single field-specific reason why two valid policies have
// no mutually feasible intersection.
type Conflict struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Terms holds the deterministic, mutually feasible terms agreed between two parties.
// Every slice is sorted lexicographically and deduplicated for canonical hashing.
type Terms struct {
	Parties          []string     `json:"parties"`
	Tools            AgreedTools  `json:"tools"`
	DataRegions      []string     `json:"data_regions"`
	Budget           AgreedBudget `json:"budget"`
	CompletionWindow AgreedWindow `json:"completion_window"`
	Review           AgreedReview `json:"review"`
}

// AgreedTools represents the mutually allowed and combined required tools.
type AgreedTools struct {
	Allowed  []string `json:"allowed"`
	Required []string `json:"required"`
}

// AgreedBudget represents the mutually feasible integer minor-unit budget range.
type AgreedBudget struct {
	Currency string `json:"currency"`
	MinCents int64  `json:"min_cents"`
	MaxCents int64  `json:"max_cents"`
}

// AgreedWindow represents the mutually feasible UTC completion window and duration bounds.
type AgreedWindow struct {
	Earliest           string `json:"earliest"`
	Latest             string `json:"latest"`
	MinDurationSeconds int64  `json:"min_duration_seconds"`
	MaxDurationSeconds int64  `json:"max_duration_seconds"`
}

// AgreedReview represents the mutually feasible review requirements.
type AgreedReview struct {
	MinReviewers              int      `json:"min_reviewers"`
	MaxReviewers              int      `json:"max_reviewers"`
	RequireIndependentWitness bool     `json:"require_independent_witness"`
	RequireHumanApproval      bool     `json:"require_human_approval"`
	AllowedModes              []string `json:"allowed_modes"`
	RequiredModes             []string `json:"required_modes"`
}

// Proposal is an unsigned, canonically digested set of mutually feasible terms
// bound to a revision number and optional predecessor agreement digest.
// Neither party's resources or tools are executed by producing a Proposal.
type Proposal struct {
	Schema            string `json:"schema"`
	Revision          int    `json:"revision"`
	PredecessorDigest string `json:"predecessor_digest"`
	Terms             Terms  `json:"terms"`
	TermsDigest       string `json:"terms_digest"`
	ProposalDigest    string `json:"proposal_digest"`
}

// NegotiationResult captures either a feasible Proposal with digests or the
// complete sorted list of field-specific conflicts.
type NegotiationResult struct {
	Feasible  bool       `json:"feasible"`
	Proposal  *Proposal  `json:"proposal,omitempty"`
	Conflicts []Conflict `json:"conflicts,omitempty"`
}

// Negotiate computes deterministic, commutative mutually feasible terms for an
// initial (revision 1) two-party agreement. Both policies are strictly validated
// before intersection. Negotiate(a, b) and Negotiate(b, a) always yield
// identical proposals, digests, and conflicts.
func Negotiate(a, b Policy) (NegotiationResult, error) {
	return negotiateWithContext(a, b, 1, "")
}

// NegotiateAmendment computes deterministic mutually feasible terms for an
// amended agreement bound to a predecessor Agreement's exact AgreementDigest
// and incremented revision number. It checks predecessor integrity and verifies
// that the same two parties are negotiating.
func NegotiateAmendment(predecessor Agreement, a, b Policy) (NegotiationResult, error) {
	if err := validatePredecessorStructure(predecessor); err != nil {
		return NegotiationResult{}, err
	}
	if err := validatePolicyPair(a, b); err != nil {
		return NegotiationResult{}, err
	}
	parties := sortedPair(a.PartyID, b.PartyID)
	if !equalStringSlices(parties, predecessor.Terms.Parties) {
		return NegotiationResult{}, fmt.Errorf("%w: predecessor has %v, policies have %v",
			ErrPartyMismatch, predecessor.Terms.Parties, parties)
	}
	return negotiateWithContext(a, b, predecessor.Revision+1, predecessor.AgreementDigest)
}

// NegotiateAmendmentVerified verifies the predecessor Agreement cryptographically
// against trustedKeys before negotiating the next revision.
func NegotiateAmendmentVerified(predecessor Agreement, trustedKeys map[string]string, a, b Policy) (NegotiationResult, error) {
	if err := VerifyAgreement(predecessor, trustedKeys, VerifyOptions{}); err != nil {
		return NegotiationResult{}, fmt.Errorf("unverified predecessor agreement: %w", err)
	}
	return NegotiateAmendment(predecessor, a, b)
}

func validatePolicyPair(a, b Policy) error {
	errA := a.Validate()
	errB := b.Validate()
	if errA != nil && errB != nil {
		if a.PartyID > b.PartyID {
			return fmt.Errorf("%w; %v", errB, errA)
		}
		return fmt.Errorf("%w; %v", errA, errB)
	}
	if errA != nil {
		return errA
	}
	if errB != nil {
		return errB
	}
	if a.PartyID == b.PartyID {
		return fmt.Errorf("%w: both policies declare party_id %q", ErrSameParty, a.PartyID)
	}
	return nil
}

func negotiateWithContext(a, b Policy, revision int, predecessorDigest string) (NegotiationResult, error) {
	if err := validatePolicyPair(a, b); err != nil {
		return NegotiationResult{}, err
	}
	if revision < 1 {
		return NegotiationResult{}, fmt.Errorf("invalid revision %d: must be >= 1", revision)
	}
	if revision == 1 && predecessorDigest != "" {
		return NegotiationResult{}, errors.New("revision 1 must have empty predecessor_digest")
	}
	if revision > 1 && !IsValidDigest(predecessorDigest) {
		return NegotiationResult{}, fmt.Errorf("revision %d requires a valid sha256 predecessor_digest", revision)
	}

	// Order inputs canonically by PartyID so every comparison and conflict
	// message is structurally commutative.
	if a.PartyID > b.PartyID {
		a, b = b, a
	}

	var conflicts []Conflict
	addConflict := func(field, code, msg string) {
		conflicts = append(conflicts, Conflict{Field: field, Code: code, Message: msg})
	}

	// 1. Tools intersection & requirements satisfaction.
	allowedTools := intersectSorted(a.Tools.Allowed, b.Tools.Allowed)
	requiredTools := unionSorted(a.Tools.Required, b.Tools.Required)
	if len(allowedTools) == 0 {
		addConflict("tools.allowed", "empty_intersection",
			fmt.Sprintf("no mutually allowed tools between %q and %q", a.PartyID, b.PartyID))
	}
	allowedToolSet := toSet(allowedTools)
	for _, req := range requiredTools {
		if _, ok := allowedToolSet[req]; !ok {
			disallowedBy := missingParties(req, a.PartyID, a.Tools.Allowed, b.PartyID, b.Tools.Allowed)
			addConflict("tools.required", "unsatisfied_requirement",
				fmt.Sprintf("required tool %q is not allowed by %s", req, strings.Join(disallowedBy, ", ")))
		}
	}

	// 2. Allowable data regions intersection.
	regions := intersectSorted(a.DataRegions, b.DataRegions)
	if len(regions) == 0 {
		addConflict("data_regions", "empty_intersection",
			fmt.Sprintf("no overlapping allowable data regions between %q and %q", a.PartyID, b.PartyID))
	}

	// 3. Budget range intersection.
	var agreedBudget AgreedBudget
	if *a.Budget.Currency != *b.Budget.Currency {
		addConflict("budget.currency", "currency_mismatch",
			fmt.Sprintf("currency mismatch: %q requires %s while %q requires %s",
				a.PartyID, *a.Budget.Currency, b.PartyID, *b.Budget.Currency))
	} else {
		minCents := maxInt64(*a.Budget.MinCents, *b.Budget.MinCents)
		maxCents := minInt64(*a.Budget.MaxCents, *b.Budget.MaxCents)
		if minCents > maxCents {
			addConflict("budget", "empty_intersection",
				fmt.Sprintf("disjoint %s budget ranges: %q [%d..%d] vs %q [%d..%d]",
					*a.Budget.Currency,
					a.PartyID, *a.Budget.MinCents, *a.Budget.MaxCents,
					b.PartyID, *b.Budget.MinCents, *b.Budget.MaxCents))
		} else {
			agreedBudget = AgreedBudget{
				Currency: *a.Budget.Currency,
				MinCents: minCents,
				MaxCents: maxCents,
			}
		}
	}

	// 4. Completion window intersection.
	earliestA, _ := parseStrictRFC3339(*a.CompletionWindow.Earliest)
	latestA, _ := parseStrictRFC3339(*a.CompletionWindow.Latest)
	earliestB, _ := parseStrictRFC3339(*b.CompletionWindow.Earliest)
	latestB, _ := parseStrictRFC3339(*b.CompletionWindow.Latest)

	earliest := maxTime(earliestA, earliestB)
	latest := minTime(latestA, latestB)
	minDur := maxInt64(*a.CompletionWindow.MinDurationSeconds, *b.CompletionWindow.MinDurationSeconds)
	maxDur := minInt64(*a.CompletionWindow.MaxDurationSeconds, *b.CompletionWindow.MaxDurationSeconds)

	windowFeasible := true
	if !latest.After(earliest) {
		windowFeasible = false
		addConflict("completion_window", "empty_intersection",
			fmt.Sprintf("no overlapping completion window between %q [%s..%s] and %q [%s..%s]",
				a.PartyID, earliestA.Format(time.RFC3339Nano), latestA.Format(time.RFC3339Nano),
				b.PartyID, earliestB.Format(time.RFC3339Nano), latestB.Format(time.RFC3339Nano)))
	}
	if minDur > maxDur {
		windowFeasible = false
		addConflict("completion_window.duration", "empty_intersection",
			fmt.Sprintf("disjoint completion duration bounds: required min %ds exceeds allowed max %ds", minDur, maxDur))
	}
	var agreedWindow AgreedWindow
	if windowFeasible {
		spanSeconds := int64(latest.Sub(earliest) / time.Second)
		if spanSeconds < minDur {
			addConflict("completion_window", "insufficient_window_span",
				fmt.Sprintf("overlapping window span (%ds) is shorter than agreed minimum duration (%ds)", spanSeconds, minDur))
		} else {
			clampedMax := minInt64(maxDur, spanSeconds)
			agreedWindow = AgreedWindow{
				Earliest:           earliest.UTC().Format(time.RFC3339Nano),
				Latest:             latest.UTC().Format(time.RFC3339Nano),
				MinDurationSeconds: minDur,
				MaxDurationSeconds: clampedMax,
			}
		}
	}

	// 5. Review requirements intersection & lattice join.
	reqIndependent := *a.Review.RequireIndependentWitness || *b.Review.RequireIndependentWitness
	reqHuman := *a.Review.RequireHumanApproval || *b.Review.RequireHumanApproval
	minReviewers := maxInt(*a.Review.MinReviewers, *b.Review.MinReviewers)
	if (reqIndependent || reqHuman) && minReviewers < 1 {
		minReviewers = 1
	}
	maxReviewers := minInt(*a.Review.MaxReviewers, *b.Review.MaxReviewers)
	if minReviewers > maxReviewers {
		addConflict("review.reviewers", "empty_intersection",
			fmt.Sprintf("incompatible reviewer count bounds: effective min %d exceeds mutual max %d", minReviewers, maxReviewers))
	}

	allowedModes := intersectSorted(a.Review.AllowedModes, b.Review.AllowedModes)
	requiredModes := unionSorted(a.Review.RequiredModes, b.Review.RequiredModes)
	if len(allowedModes) == 0 {
		addConflict("review.allowed_modes", "empty_intersection",
			fmt.Sprintf("no mutually allowed review modes between %q and %q", a.PartyID, b.PartyID))
	}
	allowedModeSet := toSet(allowedModes)
	for _, mode := range requiredModes {
		if _, ok := allowedModeSet[mode]; !ok {
			disallowedBy := missingParties(mode, a.PartyID, a.Review.AllowedModes, b.PartyID, b.Review.AllowedModes)
			addConflict("review.required_modes", "unsatisfied_requirement",
				fmt.Sprintf("required review mode %q is not allowed by %s", mode, strings.Join(disallowedBy, ", ")))
		}
	}

	if len(conflicts) > 0 {
		sort.Slice(conflicts, func(i, j int) bool {
			if conflicts[i].Field != conflicts[j].Field {
				return conflicts[i].Field < conflicts[j].Field
			}
			if conflicts[i].Code != conflicts[j].Code {
				return conflicts[i].Code < conflicts[j].Code
			}
			return conflicts[i].Message < conflicts[j].Message
		})
		return NegotiationResult{
			Feasible:  false,
			Conflicts: conflicts,
		}, nil
	}

	terms := Terms{
		Parties: []string{a.PartyID, b.PartyID},
		Tools: AgreedTools{
			Allowed:  allowedTools,
			Required: nonNilSlice(requiredTools),
		},
		DataRegions:      regions,
		Budget:           agreedBudget,
		CompletionWindow: agreedWindow,
		Review: AgreedReview{
			MinReviewers:              minReviewers,
			MaxReviewers:              maxReviewers,
			RequireIndependentWitness: reqIndependent,
			RequireHumanApproval:      reqHuman,
			AllowedModes:              allowedModes,
			RequiredModes:             nonNilSlice(requiredModes),
		},
	}

	proposal, err := buildProposal(revision, predecessorDigest, terms)
	if err != nil {
		return NegotiationResult{}, err
	}
	return NegotiationResult{
		Feasible: true,
		Proposal: &proposal,
	}, nil
}

// ValidateTerms verifies that a Terms structure is canonically sorted and
// internally self-consistent.
func ValidateTerms(t Terms) error {
	if len(t.Parties) != 2 {
		return fmt.Errorf("terms must name exactly 2 parties, got %d", len(t.Parties))
	}
	for _, party := range t.Parties {
		if err := validateIdentifier(party); err != nil {
			return fmt.Errorf("invalid party_id in terms: %w", err)
		}
	}
	if t.Parties[0] >= t.Parties[1] {
		return errors.New("terms.parties must contain two distinct party IDs in ascending lexicographical order")
	}
	if len(t.Tools.Allowed) == 0 {
		return errors.New("terms.tools.allowed must not be empty")
	}
	if !isCanonicalSortedUnique(t.Tools.Allowed) {
		return errors.New("terms.tools.allowed must be sorted and unique")
	}
	if t.Tools.Required == nil || !isCanonicalSortedUnique(t.Tools.Required) {
		return errors.New("terms.tools.required must be non-nil, sorted, and unique")
	}
	allowedToolSet := toSet(t.Tools.Allowed)
	for _, r := range t.Tools.Required {
		if _, ok := allowedToolSet[r]; !ok {
			return fmt.Errorf("terms.tools.required contains %q not in terms.tools.allowed", r)
		}
	}
	if len(t.DataRegions) == 0 || !isCanonicalSortedUnique(t.DataRegions) {
		return errors.New("terms.data_regions must be non-empty, sorted, and unique")
	}
	if err := validateCurrency(t.Budget.Currency); err != nil {
		return fmt.Errorf("terms.budget.currency: %w", err)
	}
	if t.Budget.MinCents < 0 || t.Budget.MaxCents < t.Budget.MinCents {
		return errors.New("terms.budget range is invalid")
	}
	earliest, err := parseStrictRFC3339(t.CompletionWindow.Earliest)
	if err != nil {
		return fmt.Errorf("terms.completion_window.earliest: %w", err)
	}
	if t.CompletionWindow.Earliest != earliest.UTC().Format(time.RFC3339Nano) {
		return fmt.Errorf("terms.completion_window.earliest %q must be canonical UTC RFC3339Nano (%q)",
			t.CompletionWindow.Earliest, earliest.UTC().Format(time.RFC3339Nano))
	}
	latest, err := parseStrictRFC3339(t.CompletionWindow.Latest)
	if err != nil {
		return fmt.Errorf("terms.completion_window.latest: %w", err)
	}
	if t.CompletionWindow.Latest != latest.UTC().Format(time.RFC3339Nano) {
		return fmt.Errorf("terms.completion_window.latest %q must be canonical UTC RFC3339Nano (%q)",
			t.CompletionWindow.Latest, latest.UTC().Format(time.RFC3339Nano))
	}
	if !latest.After(earliest) {
		return errors.New("terms.completion_window.latest must be after earliest")
	}
	span := int64(latest.Sub(earliest) / time.Second)
	if t.CompletionWindow.MinDurationSeconds <= 0 ||
		t.CompletionWindow.MaxDurationSeconds < t.CompletionWindow.MinDurationSeconds ||
		t.CompletionWindow.MaxDurationSeconds > span {
		return errors.New("terms.completion_window duration bounds are inconsistent with window span")
	}
	if t.Review.MinReviewers < 0 || t.Review.MaxReviewers < t.Review.MinReviewers {
		return errors.New("terms.review reviewer count bounds are invalid")
	}
	if (t.Review.RequireIndependentWitness || t.Review.RequireHumanApproval) && t.Review.MinReviewers < 1 {
		return errors.New("terms.review requires at least 1 reviewer when independent witness or human approval is required")
	}
	if len(t.Review.AllowedModes) == 0 || !isCanonicalSortedUnique(t.Review.AllowedModes) {
		return errors.New("terms.review.allowed_modes must be non-empty, sorted, and unique")
	}
	if t.Review.RequiredModes == nil || !isCanonicalSortedUnique(t.Review.RequiredModes) {
		return errors.New("terms.review.required_modes must be non-nil, sorted, and unique")
	}
	allowedModeSet := toSet(t.Review.AllowedModes)
	for _, m := range t.Review.RequiredModes {
		if _, ok := allowedModeSet[m]; !ok {
			return fmt.Errorf("terms.review.required_modes contains %q not in allowed_modes", m)
		}
	}
	return nil
}

type proposalDigestPayload struct {
	Schema            string   `json:"schema"`
	Revision          int      `json:"revision"`
	PredecessorDigest string   `json:"predecessor_digest"`
	Parties           []string `json:"parties"`
	TermsDigest       string   `json:"terms_digest"`
}

func computeTermsDigest(t Terms) (string, error) {
	return CanonicalDigest(t)
}

func computeProposalDigest(revision int, predecessorDigest string, parties []string, termsDigest string) (string, error) {
	return CanonicalDigest(proposalDigestPayload{
		Schema:            ProposalSchema,
		Revision:          revision,
		PredecessorDigest: predecessorDigest,
		Parties:           parties,
		TermsDigest:       termsDigest,
	})
}

func buildProposal(revision int, predecessorDigest string, terms Terms) (Proposal, error) {
	termsDigest, err := computeTermsDigest(terms)
	if err != nil {
		return Proposal{}, err
	}
	proposalDigest, err := computeProposalDigest(revision, predecessorDigest, terms.Parties, termsDigest)
	if err != nil {
		return Proposal{}, err
	}
	return Proposal{
		Schema:            ProposalSchema,
		Revision:          revision,
		PredecessorDigest: predecessorDigest,
		Terms:             terms,
		TermsDigest:       termsDigest,
		ProposalDigest:    proposalDigest,
	}, nil
}

func intersectSorted(a, b []string) []string {
	setB := toSet(b)
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, item := range a {
		if _, inB := setB[item]; inB {
			if _, dup := seen[item]; !dup {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	sort.Strings(out)
	return out
}

func unionSorted(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, item := range a {
		if _, dup := seen[item]; !dup {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	for _, item := range b {
		if _, dup := seen[item]; !dup {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out
}

func toSet(items []string) map[string]struct{} {
	s := make(map[string]struct{}, len(items))
	for _, item := range items {
		s[item] = struct{}{}
	}
	return s
}

func missingParties(item, partyA string, allowedA []string, partyB string, allowedB []string) []string {
	setA := toSet(allowedA)
	setB := toSet(allowedB)
	var missing []string
	if _, ok := setA[item]; !ok {
		missing = append(missing, fmt.Sprintf("%q", partyA))
	}
	if _, ok := setB[item]; !ok {
		missing = append(missing, fmt.Sprintf("%q", partyB))
	}
	return missing
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sortedPair(a, b string) []string {
	if a <= b {
		return []string{a, b}
	}
	return []string{b, a}
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isCanonicalSortedUnique(items []string) bool {
	for i, s := range items {
		if err := validateIdentifier(s); err != nil {
			return false
		}
		if i > 0 && items[i-1] >= s {
			return false
		}
	}
	return true
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
