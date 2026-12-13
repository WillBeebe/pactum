package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/pactum"
)

func TestCLIDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited %d, stderr=%q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on demo success, got %q", stderr.String())
	}

	// Verify stdout contains strictly ONE JSON object with no trailing data.
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var report struct {
		Schema  string         `json:"schema"`
		Project string         `json:"project"`
		Status  string         `json:"status"`
		Summary string         `json:"summary"`
		Result  map[string]any `json:"result"`
	}
	if err := dec.Decode(&report); err != nil {
		t.Fatalf("decode demo stdout JSON: %v\nstdout=%s", err, stdout.String())
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("expected exactly one JSON object on stdout, found trailing data: %v", extra)
	}

	if report.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", report.Schema)
	}
	if report.Project != "pactum" {
		t.Fatalf("project = %q, want pactum", report.Project)
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q, want ok", report.Status)
	}
	if report.Summary == "" {
		t.Fatal("summary must be a non-empty human sentence")
	}
	if report.Result["automatic_execution"] != false {
		t.Fatalf("expected automatic_execution=false, got %v", report.Result["automatic_execution"])
	}
	if report.Result["commutativity_verified"] != true {
		t.Fatalf("expected commutativity_verified=true, got %v", report.Result["commutativity_verified"])
	}
	if report.Result["stale_amendment_rejected"] != true {
		t.Fatalf("expected stale_amendment_rejected=true, got %v", report.Result["stale_amendment_rejected"])
	}
}

func TestCLIDemoRejectsFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo", "--unexpected"}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("expected exitUsage (%d), got %d", exitUsage, code)
	}
}

func TestCLIEndToEndRealFilesAndAmendmentChain(t *testing.T) {
	tmp := t.TempDir()
	examplesDir := filepath.Join("..", "..", "examples")
	acmePolicy := filepath.Join(examplesDir, "policy_acme.json")
	novaPolicy := filepath.Join(examplesDir, "policy_nova.json")
	novaAmendPolicy := filepath.Join(examplesDir, "policy_nova_amendment.json")

	acmePriv := filepath.Join(tmp, "acme.priv.json")
	acmePub := filepath.Join(tmp, "acme.pub.json")
	novaPriv := filepath.Join(tmp, "nova.priv.json")
	novaPub := filepath.Join(tmp, "nova.pub.json")

	// 1. Keygen for both parties.
	for _, tc := range []struct{ party, priv, pub string }{
		{"acme-requester", acmePriv, acmePub},
		{"nova-executor", novaPriv, novaPub},
	} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"keygen", "--party", tc.party, "--priv-out", tc.priv, "--pub-out", tc.pub}, &out, &errBuf); code != exitOK {
			t.Fatalf("keygen %s failed (%d): %s", tc.party, code, errBuf.String())
		}
		info, err := os.Stat(tc.priv)
		if err != nil {
			t.Fatalf("stat priv key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private key mode 0600, got %o", info.Mode().Perm())
		}
	}

	// 2. Negotiate v1 in both orders and verify identical digest.
	propV1 := filepath.Join(tmp, "proposal_v1.json")
	var negAB, negBA, errBuf bytes.Buffer
	if code := run([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaPolicy, "--out", propV1}, &negAB, &errBuf); code != exitOK {
		t.Fatalf("negotiate v1 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"negotiate", "--policy-a", novaPolicy, "--policy-b", acmePolicy}, &negBA, &errBuf); code != exitOK {
		t.Fatalf("negotiate v1 reversed failed (%d): %s", code, errBuf.String())
	}
	if negAB.String() != negBA.String() {
		t.Fatalf("CLI negotiate not commutative:\nAB=%s\nBA=%s", negAB.String(), negBA.String())
	}

	// 3. Approve & bind v1.
	appAcmeV1 := filepath.Join(tmp, "acme_v1.approval.json")
	appNovaV1 := filepath.Join(tmp, "nova_v1.approval.json")
	agV1 := filepath.Join(tmp, "agreement_v1.json")

	var out bytes.Buffer
	if code := run([]string{"approve", "--proposal", propV1, "--key", acmePriv, "--approved-at", "2026-12-13T18:00:00Z", "--out", appAcmeV1}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve acme v1 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"approve", "--proposal", propV1, "--key", novaPriv, "--approved-at", "2026-12-13T18:01:00Z", "--out", appNovaV1}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve nova v1 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"bind", "--proposal", propV1, "--approval-a", appAcmeV1, "--approval-b", appNovaV1, "--pub", acmePub, "--pub", novaPub, "--out", agV1}, &out, &errBuf); code != exitOK {
		t.Fatalf("bind v1 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"verify", "--agreement", agV1, "--pub", acmePub, "--pub", novaPub}, &out, &errBuf); code != exitOK {
		t.Fatalf("verify v1 failed (%d): %s", code, errBuf.String())
	}

	// 4. Negotiate, approve, bind, and verify revision-2 amendment.
	propV2 := filepath.Join(tmp, "proposal_v2.json")
	appAcmeV2 := filepath.Join(tmp, "acme_v2.approval.json")
	appNovaV2 := filepath.Join(tmp, "nova_v2.approval.json")
	agV2 := filepath.Join(tmp, "agreement_v2.json")

	if code := run([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaAmendPolicy, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", propV2}, &out, &errBuf); code != exitOK {
		t.Fatalf("negotiate v2 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"approve", "--proposal", propV2, "--key", acmePriv, "--out", appAcmeV2}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve acme v2 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"approve", "--proposal", propV2, "--key", novaPriv, "--out", appNovaV2}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve nova v2 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"bind", "--proposal", propV2, "--approval-a", appNovaV2, "--approval-b", appAcmeV2, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", agV2}, &out, &errBuf); code != exitOK {
		t.Fatalf("bind v2 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"verify", "--agreement", agV2, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub}, &out, &errBuf); code != exitOK {
		t.Fatalf("verify v2 failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"verify-chain", "--pub", acmePub, "--pub", novaPub, agV1, agV2}, &out, &errBuf); code != exitOK {
		t.Fatalf("verify-chain failed (%d): %s", code, errBuf.String())
	}

	// 5. Stale amendment targeting v1 after v2 is active must fail CLI verify --current v2.
	propStale := filepath.Join(tmp, "proposal_stale.json")
	appAcmeStale := filepath.Join(tmp, "acme_stale.approval.json")
	appNovaStale := filepath.Join(tmp, "nova_stale.approval.json")
	agStale := filepath.Join(tmp, "agreement_stale.json")

	if code := run([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaPolicy, "--predecessor", agV1, "--out", propStale}, &out, &errBuf); code != exitOK {
		t.Fatalf("negotiate stale failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"approve", "--proposal", propStale, "--key", acmePriv, "--out", appAcmeStale}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve stale acme failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"approve", "--proposal", propStale, "--key", novaPriv, "--out", appNovaStale}, &out, &errBuf); code != exitOK {
		t.Fatalf("approve stale nova failed (%d): %s", code, errBuf.String())
	}
	if code := run([]string{"bind", "--proposal", propStale, "--approval-a", appAcmeStale, "--approval-b", appNovaStale, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", agStale}, &out, &errBuf); code != exitOK {
		t.Fatalf("bind stale failed (%d): %s", code, errBuf.String())
	}

	var staleOut, staleErr bytes.Buffer
	code := run([]string{"verify", "--agreement", agStale, "--current", agV2, "--pub", acmePub, "--pub", novaPub}, &staleOut, &staleErr)
	if code != exitFailure {
		t.Fatalf("expected exitFailure (%d) for stale amendment, got %d", exitFailure, code)
	}
	var verifyResp map[string]any
	if err := json.Unmarshal(staleOut.Bytes(), &verifyResp); err != nil {
		t.Fatalf("decode stale verify response: %v", err)
	}
	if verifyResp["verified"] != false || verifyResp["stale_amendment"] != true {
		t.Fatalf("expected verified=false stale_amendment=true, got %+v", verifyResp)
	}
}

func TestCLIConflictAndFailureExits(t *testing.T) {
	examplesDir := filepath.Join("..", "..", "examples")
	acmePolicy := filepath.Join(examplesDir, "policy_acme.json")
	conflictPolicy := filepath.Join(examplesDir, "policy_conflict.json")

	t.Run("policy_conflict_exit_3", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", conflictPolicy}, &stdout, &stderr)
		if code != exitConflict {
			t.Fatalf("expected exitConflict (%d), got %d (stderr=%q)", exitConflict, code, stderr.String())
		}
		var res pactum.NegotiationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode conflict JSON: %v", err)
		}
		if res.Feasible || len(res.Conflicts) < 5 {
			t.Fatalf("expected infeasible result with multiple field conflicts, got %+v", res)
		}
	})

	t.Run("missing_value_policy_exit_1", func(t *testing.T) {
		badPath := filepath.Join(t.TempDir(), "missing.json")
		badJSON := []byte(`{"schema":"pactum-policy/v1","party_id":"bad","tools":{"allowed":["go-test"]}}`)
		if err := os.WriteFile(badPath, badJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", badPath}, &stdout, &stderr)
		if code != exitFailure {
			t.Fatalf("expected exitFailure (%d), got %d", exitFailure, code)
		}
	})

	t.Run("unknown_command_exit_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"nonexistent"}, &stdout, &stderr); code != exitUsage {
			t.Fatalf("expected exitUsage (%d), got %d", exitUsage, code)
		}
	})

	t.Run("missing_required_flags_exit_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"negotiate", "--policy-a", acmePolicy}, &stdout, &stderr); code != exitUsage {
			t.Fatalf("expected exitUsage (%d), got %d", exitUsage, code)
		}
	})
}
