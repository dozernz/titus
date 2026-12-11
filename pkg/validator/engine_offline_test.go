package validator

import (
	"context"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/netpolicy"
	"github.com/praetorian-inc/titus/pkg/types"
)

type countingValidator struct{ calls int }

func (v *countingValidator) Name() string                   { return "counting" }
func (v *countingValidator) CanValidate(ruleID string) bool { return true }
func (v *countingValidator) Validate(context.Context, *types.Match) (*types.ValidationResult, error) {
	v.calls++
	return types.NewValidationResult(types.StatusValid, 1, "ok"), nil
}

func TestEngine_OfflineRefusesToValidate(t *testing.T) {
	t.Setenv(netpolicy.EnvVar, "")
	netpolicy.SetOnline(false)
	t.Cleanup(func() { netpolicy.SetOnline(true) })

	v := &countingValidator{}
	e := NewEngine(1, v)
	match := &types.Match{RuleID: "r", NamedGroups: map[string][]byte{"secret": []byte("s3cret")}}

	res, err := e.ValidateMatch(context.Background(), match)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != types.StatusUndetermined || !strings.Contains(res.Message, "network access is disabled") {
		t.Fatalf("offline result = %s %q", res.Status, res.Message)
	}
	res = <-e.ValidateAsync(context.Background(), match)
	if res.Status != types.StatusUndetermined || v.calls != 0 {
		t.Fatalf("offline async result = %s, validator calls = %d", res.Status, v.calls)
	}

	netpolicy.SetOnline(true)
	res, _ = e.ValidateMatch(context.Background(), match)
	if res.Status != types.StatusValid || v.calls != 1 {
		t.Fatalf("online result = %s, validator calls = %d", res.Status, v.calls)
	}
}
