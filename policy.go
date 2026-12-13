package pactum

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Schema identifiers for Pactum JSON documents.
const (
	PolicySchema    = "pactum-policy/v1"
	ProposalSchema  = "pactum-proposal/v1"
	ApprovalSchema  = "pactum-approval/v1"
	AgreementSchema = "pactum-agreement/v1"
	KeypairSchema   = "pactum-keypair/v1"
	PublicKeySchema = "pactum-public-key/v1"
	KeyringSchema   = "pactum-keyring/v1"
)

// ErrValidation indicates one or more policy fields are missing or invalid.
var ErrValidation = errors.New("policy validation failed")

// ValidationError aggregates all field-level validation issues found in a policy.
type ValidationError struct {
	PartyID string
	Issues  []ValidationIssue
}

// ValidationIssue describes a single invalid or missing field in a policy document.
type ValidationIssue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ValidationError) Error() string {
	if len(e.Issues) == 0 {
		return ErrValidation.Error()
	}
	parts := make([]string, 0, len(e.Issues))
	for _, issue := range e.Issues {
		parts = append(parts, fmt.Sprintf("%s (%s): %s", issue.Field, issue.Code, issue.Message))
	}
	prefix := "policy validation failed"
	if e.PartyID != "" {
		prefix = fmt.Sprintf("policy %q validation failed", e.PartyID)
	}
	return prefix + ": " + strings.Join(parts, "; ")
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

// Policy defines one party's explicit constraints for a two-party negotiation.
// Pointer and slice fields are deliberately used so omitted or null JSON fields
// are rejected rather than silently defaulted to misleading zero values.
type Policy struct {
	Schema           string                  `json:"schema"`
	PartyID          string                  `json:"party_id"`
	Tools            *ToolPolicy             `json:"tools"`
	DataRegions      []string                `json:"data_regions"`
	Budget           *BudgetPolicy           `json:"budget"`
	CompletionWindow *CompletionWindowPolicy `json:"completion_window"`
	Review           *ReviewPolicy           `json:"review"`
}

// ToolPolicy declares which tools a party permits and which tools it requires.
type ToolPolicy struct {
	Allowed  []string `json:"allowed"`
	Required []string `json:"required"`
}

// BudgetPolicy declares an acceptable integer minor-unit budget range.
type BudgetPolicy struct {
	Currency *string `json:"currency"`
	MinCents *int64  `json:"min_cents"`
	MaxCents *int64  `json:"max_cents"`
}

// CompletionWindowPolicy declares acceptable UTC calendar bounds and duration bounds.
type CompletionWindowPolicy struct {
	Earliest           *string `json:"earliest"`
	Latest             *string `json:"latest"`
	MinDurationSeconds *int64  `json:"min_duration_seconds"`
	MaxDurationSeconds *int64  `json:"max_duration_seconds"`
}

// ReviewPolicy declares reviewer count bounds, boolean gates, and review modes.
type ReviewPolicy struct {
	MinReviewers              *int     `json:"min_reviewers"`
	MaxReviewers              *int     `json:"max_reviewers"`
	RequireIndependentWitness *bool    `json:"require_independent_witness"`
	RequireHumanApproval      *bool    `json:"require_human_approval"`
	AllowedModes              []string `json:"allowed_modes"`
	RequiredModes             []string `json:"required_modes"`
}

// ParsePolicy strictly decodes and validates a JSON policy document.
// It rejects unknown fields, duplicate JSON keys, trailing data, and any
// missing or null required fields.
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := decodeStrictJSON(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// LoadPolicyFile reads, strictly parses, and validates a JSON policy file.
func LoadPolicyFile(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy %s: %w", path, err)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return Policy{}, fmt.Errorf("policy %s: %w", path, err)
	}
	return p, nil
}

// Validate checks every policy field for missing values, malformed entries,
// and internal contradictions.
func (p Policy) Validate() error {
	var issues []ValidationIssue
	add := func(field, code, msg string) {
		issues = append(issues, ValidationIssue{Field: field, Code: code, Message: msg})
	}

	if p.Schema == "" {
		add("schema", "missing_field", fmt.Sprintf("schema is required and must equal %q", PolicySchema))
	} else if p.Schema != PolicySchema {
		add("schema", "invalid_value", fmt.Sprintf("expected schema %q, got %q", PolicySchema, p.Schema))
	}

	if err := validateIdentifier(p.PartyID); err != nil {
		if p.PartyID == "" {
			add("party_id", "missing_field", "party_id is required")
		} else {
			add("party_id", "invalid_value", err.Error())
		}
	}

	// Tools
	if p.Tools == nil {
		add("tools", "missing_field", "tools object is required")
	} else {
		var allowedSet map[string]struct{}
		if p.Tools.Allowed == nil {
			add("tools.allowed", "missing_field", "tools.allowed is required and must not be null")
		} else if len(p.Tools.Allowed) == 0 {
			add("tools.allowed", "invalid_value", "tools.allowed must declare at least one tool")
		} else {
			allowedSet = make(map[string]struct{}, len(p.Tools.Allowed))
			for i, t := range p.Tools.Allowed {
				if err := validateIdentifier(t); err != nil {
					add(fmt.Sprintf("tools.allowed[%d]", i), "invalid_value", err.Error())
					continue
				}
				allowedSet[t] = struct{}{}
			}
		}

		if p.Tools.Required == nil {
			add("tools.required", "missing_field", "tools.required is required (use [] if none are required)")
		} else {
			for i, t := range p.Tools.Required {
				if err := validateIdentifier(t); err != nil {
					add(fmt.Sprintf("tools.required[%d]", i), "invalid_value", err.Error())
					continue
				}
				if allowedSet != nil {
					if _, ok := allowedSet[t]; !ok {
						add("tools.required", "self_contradiction", fmt.Sprintf("required tool %q is not in party's own tools.allowed", t))
					}
				}
			}
		}
	}

	// Data regions
	if p.DataRegions == nil {
		add("data_regions", "missing_field", "data_regions is required and must not be null")
	} else if len(p.DataRegions) == 0 {
		add("data_regions", "invalid_value", "data_regions must declare at least one allowable region")
	} else {
		for i, r := range p.DataRegions {
			if err := validateIdentifier(r); err != nil {
				add(fmt.Sprintf("data_regions[%d]", i), "invalid_value", err.Error())
			}
		}
	}

	// Budget
	if p.Budget == nil {
		add("budget", "missing_field", "budget object is required")
	} else {
		if p.Budget.Currency == nil {
			add("budget.currency", "missing_field", "budget.currency is required")
		} else if err := validateCurrency(*p.Budget.Currency); err != nil {
			add("budget.currency", "invalid_value", err.Error())
		}
		if p.Budget.MinCents == nil {
			add("budget.min_cents", "missing_field", "budget.min_cents is required (explicitly set 0 if zero)")
		} else if *p.Budget.MinCents < 0 {
			add("budget.min_cents", "invalid_value", "budget.min_cents must be >= 0")
		}
		if p.Budget.MaxCents == nil {
			add("budget.max_cents", "missing_field", "budget.max_cents is required")
		} else if *p.Budget.MaxCents < 0 {
			add("budget.max_cents", "invalid_value", "budget.max_cents must be >= 0")
		}
		if p.Budget.MinCents != nil && p.Budget.MaxCents != nil && *p.Budget.MinCents > *p.Budget.MaxCents {
			add("budget", "invalid_range", fmt.Sprintf("budget.min_cents (%d) exceeds budget.max_cents (%d)", *p.Budget.MinCents, *p.Budget.MaxCents))
		}
	}

	// Completion window
	if p.CompletionWindow == nil {
		add("completion_window", "missing_field", "completion_window object is required")
	} else {
		var earliest, latest time.Time
		var haveEarliest, haveLatest bool
		if p.CompletionWindow.Earliest == nil {
			add("completion_window.earliest", "missing_field", "completion_window.earliest RFC3339 timestamp is required")
		} else {
			t, err := parseStrictRFC3339(*p.CompletionWindow.Earliest)
			if err != nil {
				add("completion_window.earliest", "invalid_value", err.Error())
			} else {
				earliest = t
				haveEarliest = true
			}
		}
		if p.CompletionWindow.Latest == nil {
			add("completion_window.latest", "missing_field", "completion_window.latest RFC3339 timestamp is required")
		} else {
			t, err := parseStrictRFC3339(*p.CompletionWindow.Latest)
			if err != nil {
				add("completion_window.latest", "invalid_value", err.Error())
			} else {
				latest = t
				haveLatest = true
			}
		}
		if haveEarliest && haveLatest && !latest.After(earliest) {
			add("completion_window", "invalid_range", "completion_window.latest must be strictly after completion_window.earliest")
		}

		if p.CompletionWindow.MinDurationSeconds == nil {
			add("completion_window.min_duration_seconds", "missing_field", "completion_window.min_duration_seconds is required")
		} else if *p.CompletionWindow.MinDurationSeconds <= 0 {
			add("completion_window.min_duration_seconds", "invalid_value", "completion_window.min_duration_seconds must be > 0")
		}
		if p.CompletionWindow.MaxDurationSeconds == nil {
			add("completion_window.max_duration_seconds", "missing_field", "completion_window.max_duration_seconds is required")
		} else if *p.CompletionWindow.MaxDurationSeconds <= 0 {
			add("completion_window.max_duration_seconds", "invalid_value", "completion_window.max_duration_seconds must be > 0")
		}
		if p.CompletionWindow.MinDurationSeconds != nil && p.CompletionWindow.MaxDurationSeconds != nil &&
			*p.CompletionWindow.MinDurationSeconds > *p.CompletionWindow.MaxDurationSeconds {
			add("completion_window", "invalid_range", fmt.Sprintf("min_duration_seconds (%d) exceeds max_duration_seconds (%d)",
				*p.CompletionWindow.MinDurationSeconds, *p.CompletionWindow.MaxDurationSeconds))
		}
		if haveEarliest && haveLatest && latest.After(earliest) && p.CompletionWindow.MinDurationSeconds != nil && *p.CompletionWindow.MinDurationSeconds > 0 {
			spanSeconds := int64(latest.Sub(earliest) / time.Second)
			if spanSeconds < *p.CompletionWindow.MinDurationSeconds {
				add("completion_window", "self_contradiction",
					fmt.Sprintf("window span (%ds) is shorter than min_duration_seconds (%ds)", spanSeconds, *p.CompletionWindow.MinDurationSeconds))
			}
		}
	}

	// Review requirements
	if p.Review == nil {
		add("review", "missing_field", "review object is required")
	} else {
		if p.Review.MinReviewers == nil {
			add("review.min_reviewers", "missing_field", "review.min_reviewers is required (explicitly set 0 if none)")
		} else if *p.Review.MinReviewers < 0 {
			add("review.min_reviewers", "invalid_value", "review.min_reviewers must be >= 0")
		}
		if p.Review.MaxReviewers == nil {
			add("review.max_reviewers", "missing_field", "review.max_reviewers is required")
		} else if *p.Review.MaxReviewers < 0 {
			add("review.max_reviewers", "invalid_value", "review.max_reviewers must be >= 0")
		}
		if p.Review.MinReviewers != nil && p.Review.MaxReviewers != nil && *p.Review.MinReviewers > *p.Review.MaxReviewers {
			add("review", "invalid_range", fmt.Sprintf("review.min_reviewers (%d) exceeds review.max_reviewers (%d)",
				*p.Review.MinReviewers, *p.Review.MaxReviewers))
		}
		if p.Review.RequireIndependentWitness == nil {
			add("review.require_independent_witness", "missing_field", "review.require_independent_witness is required (explicit true or false)")
		}
		if p.Review.RequireHumanApproval == nil {
			add("review.require_human_approval", "missing_field", "review.require_human_approval is required (explicit true or false)")
		}
		if p.Review.MaxReviewers != nil && *p.Review.MaxReviewers == 0 {
			if p.Review.RequireIndependentWitness != nil && *p.Review.RequireIndependentWitness {
				add("review", "self_contradiction", "review.max_reviewers cannot be 0 when require_independent_witness is true")
			}
			if p.Review.RequireHumanApproval != nil && *p.Review.RequireHumanApproval {
				add("review", "self_contradiction", "review.max_reviewers cannot be 0 when require_human_approval is true")
			}
		}

		var allowedModes map[string]struct{}
		if p.Review.AllowedModes == nil {
			add("review.allowed_modes", "missing_field", "review.allowed_modes is required and must not be null")
		} else if len(p.Review.AllowedModes) == 0 {
			add("review.allowed_modes", "invalid_value", "review.allowed_modes must declare at least one review mode")
		} else {
			allowedModes = make(map[string]struct{}, len(p.Review.AllowedModes))
			for i, m := range p.Review.AllowedModes {
				if err := validateIdentifier(m); err != nil {
					add(fmt.Sprintf("review.allowed_modes[%d]", i), "invalid_value", err.Error())
					continue
				}
				allowedModes[m] = struct{}{}
			}
		}

		if p.Review.RequiredModes == nil {
			add("review.required_modes", "missing_field", "review.required_modes is required (use [] if no specific mode is required)")
		} else {
			for i, m := range p.Review.RequiredModes {
				if err := validateIdentifier(m); err != nil {
					add(fmt.Sprintf("review.required_modes[%d]", i), "invalid_value", err.Error())
					continue
				}
				if allowedModes != nil {
					if _, ok := allowedModes[m]; !ok {
						add("review.required_modes", "self_contradiction", fmt.Sprintf("required review mode %q is not in party's own review.allowed_modes", m))
					}
				}
			}
		}
	}

	if len(issues) > 0 {
		sort.Slice(issues, func(i, j int) bool {
			if issues[i].Field != issues[j].Field {
				return issues[i].Field < issues[j].Field
			}
			if issues[i].Code != issues[j].Code {
				return issues[i].Code < issues[j].Code
			}
			return issues[i].Message < issues[j].Message
		})
		return &ValidationError{PartyID: p.PartyID, Issues: issues}
	}
	return nil
}

func validateIdentifier(s string) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("value %q must not have leading or trailing whitespace", s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("value %q contains control characters", s)
		}
	}
	return nil
}

func validateCurrency(s string) error {
	if len(s) != 3 {
		return fmt.Errorf("currency %q must be a 3-letter uppercase ISO code (e.g. USD)", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return fmt.Errorf("currency %q must be uppercase ASCII letters (e.g. USD)", s)
		}
	}
	return nil
}

func parseStrictRFC3339(s string) (time.Time, error) {
	if strings.TrimSpace(s) != s || s == "" {
		return time.Time{}, errors.New("timestamp must be a non-empty RFC3339/RFC3339Nano string without surrounding whitespace")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid RFC3339/RFC3339Nano timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

// decodeStrictJSON rejects invalid UTF-8, exact or case-variant duplicate keys,
// non-exact/unknown schema field names, and trailing tokens. Policy parsing uses
// requireNonOmitEmpty=false so Policy.Validate can aggregate all missing or null
// policy fields into a structured *ValidationError.
func decodeStrictJSON(data []byte, dst any) error {
	return decodeStrictJSONMode(data, dst, false)
}

// decodeStrictJSONRequired applies all decodeStrictJSON checks and additionally
// requires every non-omitempty struct field to be explicitly present and non-null
// recursively (preventing omitted or null fields from silently decoding as Go
// zero values such as false or 0).
func decodeStrictJSONRequired(data []byte, dst any) error {
	return decodeStrictJSONMode(data, dst, true)
}

func decodeStrictJSONMode(data []byte, dst any, requireNonOmitEmpty bool) error {
	if !utf8.Valid(data) {
		return errors.New("input contains invalid UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty JSON input")
	}
	targetType := reflect.TypeOf(dst)
	if targetType != nil && targetType.Kind() == reflect.Pointer {
		targetType = targetType.Elem()
	}
	if err := validateJSONStructure(data, targetType, requireNonOmitEmpty); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

type structFieldSpec struct {
	typ       reflect.Type
	omitEmpty bool
}

func structJSONFields(t reflect.Type) map[string]structFieldSpec {
	fields := make(map[string]structFieldSpec)
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		name := parts[0]
		if name == "" {
			name = sf.Name
		}
		omitEmpty := false
		for _, opt := range parts[1:] {
			if opt == "omitempty" {
				omitEmpty = true
				break
			}
		}
		fields[name] = structFieldSpec{typ: sf.Type, omitEmpty: omitEmpty}
	}
	return fields
}

func validateJSONStructure(data []byte, expected reflect.Type, requireNonOmitEmpty bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateJSONValueAgainstType(dec, expected, "$", requireNonOmitEmpty); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON token")
		}
		return err
	}
	return nil
}

func validateJSONValueAgainstType(dec *json.Decoder, expected reflect.Type, path string, requireNonOmitEmpty bool) error {
	for expected != nil && expected.Kind() == reflect.Pointer {
		expected = expected.Elem()
	}

	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		if requireNonOmitEmpty {
			return fmt.Errorf("null value is not allowed at %s", path)
		}
		return nil
	}

	delim, ok := tok.(json.Delim)
	if !ok {
		if path == "$" && expected != nil && expected.Kind() == reflect.Struct {
			return fmt.Errorf("expected JSON object at %s", path)
		}
		return nil
	}

	switch delim {
	case '{':
		if expected != nil && expected.Kind() == reflect.Struct {
			specs := structJSONFields(expected)
			seenExact := make(map[string]struct{}, len(specs))
			seenKeys := make([]string, 0, len(specs))
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("expected string key at %s", path)
				}
				keyPath := path + "." + key
				for _, prev := range seenKeys {
					if strings.EqualFold(prev, key) {
						if prev == key {
							return fmt.Errorf("duplicate JSON key %q", keyPath)
						}
						return fmt.Errorf("duplicate JSON key %q (case-variant conflict with %q)", keyPath, prev)
					}
				}
				spec, known := specs[key]
				if !known {
					return fmt.Errorf("unknown field %q (exact schema field name required)", keyPath)
				}
				seenKeys = append(seenKeys, key)
				seenExact[key] = struct{}{}
				if err := validateJSONValueAgainstType(dec, spec.typ, keyPath, requireNonOmitEmpty); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil {
				return err
			}
			if endTok != json.Delim('}') {
				return fmt.Errorf("expected closing '}' at %s", path)
			}
			if requireNonOmitEmpty {
				missing := make([]string, 0)
				for name, spec := range specs {
					if spec.omitEmpty {
						continue
					}
					if _, present := seenExact[name]; !present {
						missing = append(missing, name)
					}
				}
				if len(missing) > 0 {
					sort.Strings(missing)
					return fmt.Errorf("missing required JSON field %q", path+"."+missing[0])
				}
			}
			return nil
		}

		// Map or untyped object: reject duplicate keys (exact for map keys, case-folded otherwise).
		isMap := expected != nil && expected.Kind() == reflect.Map
		var elemType reflect.Type
		if isMap {
			elemType = expected.Elem()
		}
		seenExact := make(map[string]struct{})
		seenKeys := make([]string, 0)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected string key at %s", path)
			}
			keyPath := path + "." + key
			if isMap {
				if _, dup := seenExact[key]; dup {
					return fmt.Errorf("duplicate JSON key %q", keyPath)
				}
				seenExact[key] = struct{}{}
			} else {
				for _, prev := range seenKeys {
					if strings.EqualFold(prev, key) {
						if prev == key {
							return fmt.Errorf("duplicate JSON key %q", keyPath)
						}
						return fmt.Errorf("duplicate JSON key %q (case-variant conflict with %q)", keyPath, prev)
					}
				}
				seenKeys = append(seenKeys, key)
			}
			if err := validateJSONValueAgainstType(dec, elemType, keyPath, requireNonOmitEmpty); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return fmt.Errorf("expected closing '}' at %s", path)
		}
	case '[':
		var elemType reflect.Type
		if expected != nil && (expected.Kind() == reflect.Slice || expected.Kind() == reflect.Array) {
			elemType = expected.Elem()
		}
		idx := 0
		for dec.More() {
			if err := validateJSONValueAgainstType(dec, elemType, fmt.Sprintf("%s[%d]", path, idx), requireNonOmitEmpty); err != nil {
				return err
			}
			idx++
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return fmt.Errorf("expected closing ']' at %s", path)
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q at %s", delim, path)
	}
	return nil
}
