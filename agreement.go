package pactum

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

const approvalSignDomain = "pactum.approval.v1"

// Typed verification errors for programmatic inspection.
var (
	ErrInvalidProposal   = errors.New("invalid proposal")
	ErrInvalidApproval   = errors.New("invalid approval")
	ErrInvalidAgreement  = errors.New("invalid agreement")
	ErrStaleAmendment    = errors.New("stale amendment")
	ErrUntrustedKey      = errors.New("untrusted or missing party public key")
	ErrSignatureMismatch = errors.New("approval signature verification failed")
)

// Keypair holds a party's Ed25519 signing key material.
type Keypair struct {
	Schema     string `json:"schema"`
	PartyID    string `json:"party_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// PublicKeyDoc is a shareable public-key document for pinning a party's identity.
type PublicKeyDoc struct {
	Schema    string `json:"schema"`
	PartyID   string `json:"party_id"`
	PublicKey string `json:"public_key"`
}

// Keyring maps party IDs to base64-encoded Ed25519 public keys.
type Keyring struct {
	Schema string            `json:"schema"`
	Keys   map[string]string `json:"keys"`
}

// Approval is a party's Ed25519 signature binding them to an exact TermsDigest,
// Revision, PredecessorDigest, and ProposalDigest.
type Approval struct {
	Schema            string `json:"schema"`
	PartyID           string `json:"party_id"`
	Revision          int    `json:"revision"`
	TermsDigest       string `json:"terms_digest"`
	PredecessorDigest string `json:"predecessor_digest"`
	ProposalDigest    string `json:"proposal_digest"`
	ApprovedAt        string `json:"approved_at,omitempty"`
	PublicKey         string `json:"public_key"`
	Signature         string `json:"signature"`
}

// Agreement is a finalized, tamper-evident two-party policy agreement binding
// both parties' approvals to exact terms and optional predecessor digest.
type Agreement struct {
	Schema            string     `json:"schema"`
	Revision          int        `json:"revision"`
	PredecessorDigest string     `json:"predecessor_digest"`
	Terms             Terms      `json:"terms"`
	TermsDigest       string     `json:"terms_digest"`
	ProposalDigest    string     `json:"proposal_digest"`
	Approvals         []Approval `json:"approvals"`
	AgreementDigest   string     `json:"agreement_digest"`
}

// VerifyOptions configures optional predecessor/staleness checks during verification.
type VerifyOptions struct {
	// ExpectedPredecessor, when non-nil, requires the agreement to be a direct
	// successor (revision == prev.Revision+1, predecessor_digest == prev.AgreementDigest,
	// identical parties). Mismatches return ErrStaleAmendment.
	ExpectedPredecessor *Agreement
}

// GenerateKeypair creates a new random Ed25519 keypair for partyID.
func GenerateKeypair(partyID string) (Keypair, error) {
	if err := validateIdentifier(partyID); err != nil {
		return Keypair{}, fmt.Errorf("invalid party_id: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keypair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return Keypair{
		Schema:     KeypairSchema,
		PartyID:    partyID,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}, nil
}

// KeypairFromSeed deterministically derives an Ed25519 keypair from a 32-byte
// seed. Intended for reproducible offline demos and unit tests.
func KeypairFromSeed(partyID string, seed [ed25519.SeedSize]byte) (Keypair, error) {
	if err := validateIdentifier(partyID); err != nil {
		return Keypair{}, fmt.Errorf("invalid party_id: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return Keypair{
		Schema:     KeypairSchema,
		PartyID:    partyID,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}, nil
}

// PublicDoc returns the public-only representation of a Keypair.
func (k Keypair) PublicDoc() PublicKeyDoc {
	return PublicKeyDoc{
		Schema:    PublicKeySchema,
		PartyID:   k.PartyID,
		PublicKey: k.PublicKey,
	}
}

func decodeEd25519PublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode public key base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func decodeEd25519PrivateKey(k Keypair) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if k.Schema != KeypairSchema {
		return nil, nil, fmt.Errorf("invalid keypair schema %q, expected %q", k.Schema, KeypairSchema)
	}
	if err := validateIdentifier(k.PartyID); err != nil {
		return nil, nil, fmt.Errorf("invalid keypair party_id: %w", err)
	}
	rawPriv, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decode private key base64: %w", err)
	}
	if len(rawPriv) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("invalid ed25519 private key length: got %d, want %d", len(rawPriv), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(rawPriv)
	derivedPub := priv.Public().(ed25519.PublicKey)
	declaredPub, err := decodeEd25519PublicKey(k.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if !derivedPub.Equal(declaredPub) {
		return nil, nil, errors.New("keypair public_key does not match private_key")
	}
	return priv, derivedPub, nil
}

// ValidateProposal checks that a Proposal is structurally valid and that its
// TermsDigest and ProposalDigest match its contents.
func ValidateProposal(p Proposal) error {
	if p.Schema != ProposalSchema {
		return fmt.Errorf("%w: expected schema %q, got %q", ErrInvalidProposal, ProposalSchema, p.Schema)
	}
	if p.Revision < 1 {
		return fmt.Errorf("%w: revision must be >= 1, got %d", ErrInvalidProposal, p.Revision)
	}
	if p.Revision == 1 && p.PredecessorDigest != "" {
		return fmt.Errorf("%w: revision 1 must not specify predecessor_digest", ErrInvalidProposal)
	}
	if p.Revision > 1 && !IsValidDigest(p.PredecessorDigest) {
		return fmt.Errorf("%w: revision %d requires valid sha256 predecessor_digest", ErrInvalidProposal, p.Revision)
	}
	if err := ValidateTerms(p.Terms); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	wantTermsDigest, err := computeTermsDigest(p.Terms)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if p.TermsDigest != wantTermsDigest {
		return fmt.Errorf("%w: terms_digest mismatch (got %s, computed %s)", ErrInvalidProposal, p.TermsDigest, wantTermsDigest)
	}
	wantPropDigest, err := computeProposalDigest(p.Revision, p.PredecessorDigest, p.Terms.Parties, wantTermsDigest)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if p.ProposalDigest != wantPropDigest {
		return fmt.Errorf("%w: proposal_digest mismatch (got %s, computed %s)", ErrInvalidProposal, p.ProposalDigest, wantPropDigest)
	}
	return nil
}

type approvalSignPayload struct {
	Domain            string `json:"domain"`
	PartyID           string `json:"party_id"`
	Revision          int    `json:"revision"`
	TermsDigest       string `json:"terms_digest"`
	PredecessorDigest string `json:"predecessor_digest"`
	ProposalDigest    string `json:"proposal_digest"`
	ApprovedAt        string `json:"approved_at,omitempty"`
	PublicKey         string `json:"public_key"`
}

func approvalSigningBytes(a Approval) ([]byte, error) {
	return CanonicalJSON(approvalSignPayload{
		Domain:            approvalSignDomain,
		PartyID:           a.PartyID,
		Revision:          a.Revision,
		TermsDigest:       a.TermsDigest,
		PredecessorDigest: a.PredecessorDigest,
		ProposalDigest:    a.ProposalDigest,
		ApprovedAt:        a.ApprovedAt,
		PublicKey:         a.PublicKey,
	})
}

// ApproveProposal signs a validated Proposal with key, binding the party's
// approval to the exact terms_digest, revision, predecessor_digest, and
// proposal_digest. approvedAt may be empty or a valid RFC3339 timestamp.
func ApproveProposal(proposal Proposal, key Keypair, approvedAt string) (Approval, error) {
	if err := ValidateProposal(proposal); err != nil {
		return Approval{}, err
	}
	priv, _, err := decodeEd25519PrivateKey(key)
	if err != nil {
		return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if key.PartyID != proposal.Terms.Parties[0] && key.PartyID != proposal.Terms.Parties[1] {
		return Approval{}, fmt.Errorf("%w: key party_id %q is not a party to proposal %v",
			ErrInvalidApproval, key.PartyID, proposal.Terms.Parties)
	}
	normalizedAt := ""
	if approvedAt != "" {
		ts, err := parseStrictRFC3339(approvedAt)
		if err != nil {
			return Approval{}, fmt.Errorf("%w: approved_at: %v", ErrInvalidApproval, err)
		}
		normalizedAt = ts.UTC().Format(time.RFC3339Nano)
	}

	app := Approval{
		Schema:            ApprovalSchema,
		PartyID:           key.PartyID,
		Revision:          proposal.Revision,
		TermsDigest:       proposal.TermsDigest,
		PredecessorDigest: proposal.PredecessorDigest,
		ProposalDigest:    proposal.ProposalDigest,
		ApprovedAt:        normalizedAt,
		PublicKey:         key.PublicKey,
	}
	payload, err := approvalSigningBytes(app)
	if err != nil {
		return Approval{}, err
	}
	sig := ed25519.Sign(priv, payload)
	app.Signature = base64.StdEncoding.EncodeToString(sig)
	return app, nil
}

type agreementDigestPayload struct {
	Schema            string     `json:"schema"`
	Revision          int        `json:"revision"`
	PredecessorDigest string     `json:"predecessor_digest"`
	Terms             Terms      `json:"terms"`
	TermsDigest       string     `json:"terms_digest"`
	ProposalDigest    string     `json:"proposal_digest"`
	Approvals         []Approval `json:"approvals"`
}

func computeAgreementDigest(a Agreement) (string, error) {
	return CanonicalDigest(agreementDigestPayload{
		Schema:            a.Schema,
		Revision:          a.Revision,
		PredecessorDigest: a.PredecessorDigest,
		Terms:             a.Terms,
		TermsDigest:       a.TermsDigest,
		ProposalDigest:    a.ProposalDigest,
		Approvals:         a.Approvals,
	})
}

// BindApprovals binds both parties' signed approvals to a validated Proposal
// (and optional predecessor Agreement for amendments), verifies both signatures
// against pinned trustedKeys, and produces a finalized Agreement with its
// tamper-evident AgreementDigest. Approval slice order does not affect output.
func BindApprovals(proposal Proposal, approvals []Approval, trustedKeys map[string]string, predecessor *Agreement) (Agreement, error) {
	if err := ValidateProposal(proposal); err != nil {
		return Agreement{}, err
	}
	if predecessor != nil {
		if err := VerifyAgreement(*predecessor, trustedKeys, VerifyOptions{}); err != nil {
			return Agreement{}, fmt.Errorf("predecessor verification failed: %w", err)
		}
		if err := checkPredecessorLink(proposal.Revision, proposal.PredecessorDigest, proposal.Terms.Parties, *predecessor); err != nil {
			return Agreement{}, err
		}
	}
	if len(approvals) != 2 {
		return Agreement{}, fmt.Errorf("%w: expected exactly 2 approvals, got %d", ErrInvalidApproval, len(approvals))
	}

	sortedApprovals := make([]Approval, len(approvals))
	copy(sortedApprovals, approvals)
	sort.Slice(sortedApprovals, func(i, j int) bool {
		return sortedApprovals[i].PartyID < sortedApprovals[j].PartyID
	})

	agreement := Agreement{
		Schema:            AgreementSchema,
		Revision:          proposal.Revision,
		PredecessorDigest: proposal.PredecessorDigest,
		Terms:             proposal.Terms,
		TermsDigest:       proposal.TermsDigest,
		ProposalDigest:    proposal.ProposalDigest,
		Approvals:         sortedApprovals,
	}
	digest, err := computeAgreementDigest(agreement)
	if err != nil {
		return Agreement{}, err
	}
	agreement.AgreementDigest = digest

	if err := VerifyAgreement(agreement, trustedKeys, VerifyOptions{ExpectedPredecessor: predecessor}); err != nil {
		return Agreement{}, err
	}
	return agreement, nil
}

// VerifyAgreement independently verifies an Agreement's digests, term invariants,
// predecessor linkage (when opts.ExpectedPredecessor is provided), and both
// parties' Ed25519 signatures against caller-pinned trustedKeys.
func VerifyAgreement(agreement Agreement, trustedKeys map[string]string, opts VerifyOptions) error {
	if err := validateAgreementIntegrity(agreement); err != nil {
		return err
	}

	if opts.ExpectedPredecessor != nil {
		if err := validateAgreementIntegrity(*opts.ExpectedPredecessor); err != nil {
			return fmt.Errorf("invalid expected predecessor: %w", err)
		}
		if err := checkPredecessorLink(agreement.Revision, agreement.PredecessorDigest, agreement.Terms.Parties, *opts.ExpectedPredecessor); err != nil {
			return err
		}
	}

	if len(agreement.Approvals) != 2 {
		return fmt.Errorf("%w: expected exactly 2 approvals, got %d", ErrInvalidAgreement, len(agreement.Approvals))
	}
	// Approvals must be canonically sorted to match Terms.Parties.
	for i, party := range agreement.Terms.Parties {
		app := agreement.Approvals[i]
		if app.PartyID != party {
			return fmt.Errorf("%w: approvals must match sorted parties %v, got approval[%d] for %q",
				ErrInvalidApproval, agreement.Terms.Parties, i, app.PartyID)
		}
		if err := verifyApprovalForAgreement(app, agreement, trustedKeys); err != nil {
			return err
		}
	}
	return nil
}

// VerifyAmendmentAgainstCurrent verifies that candidate is a valid, freshly
// chained amendment directly succeeding currentActive. If candidate targets an
// older predecessor or mismatched revision, ErrStaleAmendment is returned.
func VerifyAmendmentAgainstCurrent(candidate, currentActive Agreement, trustedKeys map[string]string) error {
	if err := VerifyAgreement(currentActive, trustedKeys, VerifyOptions{}); err != nil {
		return fmt.Errorf("current active agreement invalid: %w", err)
	}
	return VerifyAgreement(candidate, trustedKeys, VerifyOptions{ExpectedPredecessor: &currentActive})
}

// VerifyChain verifies an ordered chain of agreements [v1, v2, ..., vN] against
// pinned trustedKeys, ensuring revision continuity, unbroken predecessor digests,
// consistent parties, and valid dual signatures at every revision.
func VerifyChain(chain []Agreement, trustedKeys map[string]string) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: agreement chain must not be empty", ErrInvalidAgreement)
	}
	if chain[0].Revision != 1 || chain[0].PredecessorDigest != "" {
		return fmt.Errorf("%w: chain root must be revision 1 with empty predecessor_digest (got rev=%d pred=%q)",
			ErrStaleAmendment, chain[0].Revision, chain[0].PredecessorDigest)
	}
	if err := VerifyAgreement(chain[0], trustedKeys, VerifyOptions{}); err != nil {
		return fmt.Errorf("chain[0] (revision %d): %w", chain[0].Revision, err)
	}
	for i := 1; i < len(chain); i++ {
		prev := chain[i-1]
		if err := VerifyAgreement(chain[i], trustedKeys, VerifyOptions{ExpectedPredecessor: &prev}); err != nil {
			return fmt.Errorf("chain[%d] (revision %d): %w", i, chain[i].Revision, err)
		}
	}
	return nil
}

func validatePredecessorStructure(prev Agreement) error {
	if err := validateAgreementIntegrity(prev); err != nil {
		return fmt.Errorf("invalid predecessor agreement: %w", err)
	}
	if len(prev.Approvals) != 2 {
		return fmt.Errorf("%w: predecessor must have 2 approvals, got %d", ErrInvalidAgreement, len(prev.Approvals))
	}
	for i, party := range prev.Terms.Parties {
		if prev.Approvals[i].PartyID != party {
			return fmt.Errorf("%w: predecessor approvals do not match parties %v", ErrInvalidAgreement, prev.Terms.Parties)
		}
	}
	return nil
}

func validateAgreementIntegrity(a Agreement) error {
	if a.Schema != AgreementSchema {
		return fmt.Errorf("%w: expected schema %q, got %q", ErrInvalidAgreement, AgreementSchema, a.Schema)
	}
	if a.Revision < 1 {
		return fmt.Errorf("%w: revision must be >= 1, got %d", ErrInvalidAgreement, a.Revision)
	}
	if a.Revision == 1 && a.PredecessorDigest != "" {
		return fmt.Errorf("%w: revision 1 must not have predecessor_digest", ErrInvalidAgreement)
	}
	if a.Revision > 1 && !IsValidDigest(a.PredecessorDigest) {
		return fmt.Errorf("%w: revision %d requires valid sha256 predecessor_digest", ErrInvalidAgreement, a.Revision)
	}
	if err := ValidateTerms(a.Terms); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	wantTermsDigest, err := computeTermsDigest(a.Terms)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if a.TermsDigest != wantTermsDigest {
		return fmt.Errorf("%w: terms_digest mismatch (got %s, computed %s)", ErrInvalidAgreement, a.TermsDigest, wantTermsDigest)
	}
	wantPropDigest, err := computeProposalDigest(a.Revision, a.PredecessorDigest, a.Terms.Parties, wantTermsDigest)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if a.ProposalDigest != wantPropDigest {
		return fmt.Errorf("%w: proposal_digest mismatch (got %s, computed %s)", ErrInvalidAgreement, a.ProposalDigest, wantPropDigest)
	}
	wantAgreementDigest, err := computeAgreementDigest(a)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if a.AgreementDigest != wantAgreementDigest {
		return fmt.Errorf("%w: agreement_digest mismatch (got %s, computed %s)", ErrInvalidAgreement, a.AgreementDigest, wantAgreementDigest)
	}
	return nil
}

func checkPredecessorLink(revision int, predecessorDigest string, parties []string, expectedPrev Agreement) error {
	if !equalStringSlices(parties, expectedPrev.Terms.Parties) {
		return fmt.Errorf("%w: parties %v do not match predecessor parties %v",
			ErrPartyMismatch, parties, expectedPrev.Terms.Parties)
	}
	if revision != expectedPrev.Revision+1 {
		return fmt.Errorf("%w: expected revision %d following revision %d, got %d",
			ErrStaleAmendment, expectedPrev.Revision+1, expectedPrev.Revision, revision)
	}
	if predecessorDigest != expectedPrev.AgreementDigest {
		return fmt.Errorf("%w: expected predecessor_digest %s (rev %d), got %q",
			ErrStaleAmendment, expectedPrev.AgreementDigest, expectedPrev.Revision, predecessorDigest)
	}
	return nil
}

func verifyApprovalForAgreement(app Approval, agreement Agreement, trustedKeys map[string]string) error {
	if app.Schema != ApprovalSchema {
		return fmt.Errorf("%w: party %q has invalid approval schema %q", ErrInvalidApproval, app.PartyID, app.Schema)
	}
	if app.Revision != agreement.Revision {
		return fmt.Errorf("%w: party %q approval bound to revision %d, agreement is revision %d",
			ErrStaleAmendment, app.PartyID, app.Revision, agreement.Revision)
	}
	if app.PredecessorDigest != agreement.PredecessorDigest {
		return fmt.Errorf("%w: party %q approval bound to predecessor %q, agreement requires %q",
			ErrStaleAmendment, app.PartyID, app.PredecessorDigest, agreement.PredecessorDigest)
	}
	if app.TermsDigest != agreement.TermsDigest {
		return fmt.Errorf("%w: party %q approval bound to terms_digest %s, agreement has %s",
			ErrInvalidApproval, app.PartyID, app.TermsDigest, agreement.TermsDigest)
	}
	if app.ProposalDigest != agreement.ProposalDigest {
		return fmt.Errorf("%w: party %q approval bound to proposal_digest %s, agreement has %s",
			ErrInvalidApproval, app.PartyID, app.ProposalDigest, agreement.ProposalDigest)
	}
	if app.ApprovedAt != "" {
		if _, err := parseStrictRFC3339(app.ApprovedAt); err != nil {
			return fmt.Errorf("%w: party %q invalid approved_at: %v", ErrInvalidApproval, app.PartyID, err)
		}
	}

	pinnedKeyB64, ok := trustedKeys[app.PartyID]
	if !ok || pinnedKeyB64 == "" {
		return fmt.Errorf("%w: no pinned public key for party %q", ErrUntrustedKey, app.PartyID)
	}
	pinnedPub, err := decodeEd25519PublicKey(pinnedKeyB64)
	if err != nil {
		return fmt.Errorf("%w: invalid pinned public key for party %q: %v", ErrUntrustedKey, app.PartyID, err)
	}
	embeddedPub, err := decodeEd25519PublicKey(app.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: party %q invalid approval public_key: %v", ErrInvalidApproval, app.PartyID, err)
	}
	if !pinnedPub.Equal(embeddedPub) {
		return fmt.Errorf("%w: party %q approval public_key does not match pinned key", ErrUntrustedKey, app.PartyID)
	}

	sig, err := base64.StdEncoding.DecodeString(app.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: party %q malformed ed25519 signature", ErrSignatureMismatch, app.PartyID)
	}
	payload, err := approvalSigningBytes(app)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pinnedPub, payload, sig) {
		return fmt.Errorf("%w: party %q signature invalid for terms %s (rev %d)",
			ErrSignatureMismatch, app.PartyID, agreement.TermsDigest, agreement.Revision)
	}
	return nil
}

// File I/O helpers with strict JSON decoding.

// ParseProposal strictly decodes and validates a Proposal JSON document.
func ParseProposal(data []byte) (Proposal, error) {
	var p Proposal
	if err := decodeStrictJSONRequired(data, &p); err != nil {
		return Proposal{}, fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if err := ValidateProposal(p); err != nil {
		return Proposal{}, err
	}
	return p, nil
}

// LoadProposalFile reads and strictly validates a Proposal JSON file.
func LoadProposalFile(path string) (Proposal, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Proposal{}, fmt.Errorf("read proposal %s: %w", path, err)
	}
	return ParseProposal(data)
}

// ParseApproval strictly decodes an Approval JSON document.
func ParseApproval(data []byte) (Approval, error) {
	var a Approval
	if err := decodeStrictJSONRequired(data, &a); err != nil {
		return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if a.Schema != ApprovalSchema {
		return Approval{}, fmt.Errorf("%w: expected schema %q, got %q", ErrInvalidApproval, ApprovalSchema, a.Schema)
	}
	return a, nil
}

// LoadApprovalFile reads and strictly decodes an Approval JSON file.
func LoadApprovalFile(path string) (Approval, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Approval{}, fmt.Errorf("read approval %s: %w", path, err)
	}
	return ParseApproval(data)
}

// ParseAgreement strictly decodes an Agreement JSON document (without checking
// signatures; call VerifyAgreement with pinned keys to authenticate).
func ParseAgreement(data []byte) (Agreement, error) {
	var a Agreement
	if err := decodeStrictJSONRequired(data, &a); err != nil {
		return Agreement{}, fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if a.Schema != AgreementSchema {
		return Agreement{}, fmt.Errorf("%w: expected schema %q, got %q", ErrInvalidAgreement, AgreementSchema, a.Schema)
	}
	return a, nil
}

// LoadAgreementFile reads and strictly decodes an Agreement JSON file.
func LoadAgreementFile(path string) (Agreement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Agreement{}, fmt.Errorf("read agreement %s: %w", path, err)
	}
	return ParseAgreement(data)
}

// LoadKeypairFile reads and validates a Keypair JSON file.
func LoadKeypairFile(path string) (Keypair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Keypair{}, fmt.Errorf("read keypair %s: %w", path, err)
	}
	var k Keypair
	if err := decodeStrictJSONRequired(data, &k); err != nil {
		return Keypair{}, fmt.Errorf("parse keypair %s: %w", path, err)
	}
	if _, _, err := decodeEd25519PrivateKey(k); err != nil {
		return Keypair{}, fmt.Errorf("invalid keypair %s: %w", path, err)
	}
	return k, nil
}

// LoadPublicKeyFile reads and validates a PublicKeyDoc JSON file.
func LoadPublicKeyFile(path string) (PublicKeyDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PublicKeyDoc{}, fmt.Errorf("read public key %s: %w", path, err)
	}
	var d PublicKeyDoc
	if err := decodeStrictJSONRequired(data, &d); err != nil {
		return PublicKeyDoc{}, fmt.Errorf("parse public key %s: %w", path, err)
	}
	if d.Schema != PublicKeySchema {
		return PublicKeyDoc{}, fmt.Errorf("invalid public key schema %q, expected %q", d.Schema, PublicKeySchema)
	}
	if err := validateIdentifier(d.PartyID); err != nil {
		return PublicKeyDoc{}, fmt.Errorf("invalid public key party_id: %w", err)
	}
	if _, err := decodeEd25519PublicKey(d.PublicKey); err != nil {
		return PublicKeyDoc{}, fmt.Errorf("invalid public key %s: %w", path, err)
	}
	return d, nil
}

// LoadKeyringFile reads and validates a Keyring JSON file.
func LoadKeyringFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keyring %s: %w", path, err)
	}
	var kr Keyring
	if err := decodeStrictJSONRequired(data, &kr); err != nil {
		return nil, fmt.Errorf("parse keyring %s: %w", path, err)
	}
	if kr.Schema != KeyringSchema {
		return nil, fmt.Errorf("invalid keyring schema %q, expected %q", kr.Schema, KeyringSchema)
	}
	if len(kr.Keys) == 0 {
		return nil, errors.New("keyring contains no keys")
	}
	out := make(map[string]string, len(kr.Keys))
	for partyID, keyB64 := range kr.Keys {
		if err := validateIdentifier(partyID); err != nil {
			return nil, fmt.Errorf("invalid keyring party_id %q: %w", partyID, err)
		}
		if _, err := decodeEd25519PublicKey(keyB64); err != nil {
			return nil, fmt.Errorf("invalid keyring key for %q: %w", partyID, err)
		}
		out[partyID] = keyB64
	}
	return out, nil
}
