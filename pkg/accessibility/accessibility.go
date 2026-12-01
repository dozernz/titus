// Package accessibility resolves and applies code-visibility modifiers to
// finding scores. It is shared between the CLI (cmd/titus) and the
// programmatic API (titus.go).
package accessibility

import (
	"regexp"
	"strings"

	"github.com/praetorian-inc/titus/pkg/types"
)

// Accessibility represents the determined or user-specified visibility of the
// code being scanned. Private code receives a score penalty because a secret
// found there is not world-readable and therefore less immediately dangerous.
type Accessibility int

const (
	Auto    Accessibility = iota // legacy mode; resolved to Private without network access
	Public                       // code is world-readable; no score penalty
	Private                      // code is NOT world-readable; score penalty applied
)

// Penalty is the delta applied to all finding scores when code is private.
const Penalty = -25

// ModifierName is the audit-trail name shown in Score.Applied.
const ModifierName = "code-accessibility"

// githubRepoPattern matches "github.com/owner/repo" (with or without .git suffix).
var githubRepoPattern = regexp.MustCompile(`github\.com[:/]([^/]+)/([^/.]+?)(?:\.git)?$`)

// GitHubRepoPattern returns the compiled expression for GitHub remote URLs.
func GitHubRepoPattern() *regexp.Regexp {
	return githubRepoPattern
}

// Resolve returns Public only when explicitly requested. Private is the
// default, including the legacy "auto" mode. Target and token are retained
// for API compatibility but never used. No network requests are made.
func Resolve(mode, _, _ string) Accessibility {
	if strings.EqualFold(mode, "public") {
		return Public
	}
	return Private
}

// Apply applies the private-code score penalty to a finding's Score in-place.
// It appends a ScoreModifier entry and re-clamps the Final score.
// Must be called AFTER engine.Score() so it appears last in Applied.
func Apply(score *types.Score) {
	if score == nil {
		return
	}
	score.Applied = append(score.Applied, types.ScoreModifier{
		Name:     ModifierName,
		Scorer:   "scan-context",
		Kind:     "delta",
		Value:    Penalty,
		Priority: 0,
	})
	score.Final += Penalty
	if score.Final < 0 {
		score.Final = 0
	}
	if score.Final > 100 {
		score.Final = 100
	}
	score.SuggestedSeverity = types.SeverityForScore(score.Final)
}
