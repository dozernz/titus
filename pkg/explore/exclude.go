package explore

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// excludeRegexPrefix marks an exclusion pattern as a regular expression for
// the matched text instead of a substring of repository and image names.
const excludeRegexPrefix = "re:"

// excludeBreaks are the characters that end the unbroken text before a match.
const excludeBreaks = " \t\r\n\"'`<>"

// maxExcludeToken limits how much text before a match a regex can see.
const maxExcludeToken = 256

// excludeRegex is a compiled "re:" pattern with its result for each finding.
// Matches do not change after load, so each finding is tested only once.
type excludeRegex struct {
	re      *regexp.Regexp // nil when the pattern is invalid, which excludes nothing
	results map[*findingRow]bool
}

// excludes reports whether every match of f fits the regex. A finding that was
// also matched in another context stays.
func (e *excludeRegex) excludes(f *findingRow) bool {
	if e.re == nil || len(f.Matches) == 0 {
		return false
	}
	result, ok := e.results[f]
	if !ok {
		result = !slices.ContainsFunc(f.Matches, func(mr *matchRow) bool { return !e.re.Match(excludeText(mr)) })
		e.results[f] = result
	}
	return result
}

// excludeText is the text a regex is tested against: the matched text and the
// unbroken text right before it, such as the "sha512-" in front of a match that
// starts inside a hash.
func excludeText(mr *matchRow) []byte {
	before := mr.Snippet.Before
	before = before[max(0, len(before)-maxExcludeToken):]
	return slices.Concat(before[bytes.LastIndexAny(before, excludeBreaks)+1:], mr.Snippet.Matching)
}

// checkExcludePattern returns why a pattern cannot be used, or nil.
func checkExcludePattern(pattern string) error {
	if expr, ok := strings.CutPrefix(pattern, excludeRegexPrefix); ok {
		_, err := regexp.Compile(expr)
		return err
	}
	return nil
}

// matchesExclusion returns true if an active exclusion pattern excludes the
// finding: a "re:" pattern by its matched text, any other pattern as a
// case-sensitive substring of a repo path or image name.
func (m *Model) matchesExclusion(f *findingRow) bool {
	for _, pattern := range m.excludePatterns {
		if expr, ok := strings.CutPrefix(pattern, excludeRegexPrefix); ok {
			if m.excludeRegex(expr).excludes(f) {
				return true
			}
			continue
		}
		contains := func(name string) bool { return strings.Contains(name, pattern) }
		if slices.ContainsFunc(f.Repositories, contains) || slices.ContainsFunc(f.Images, contains) {
			return true
		}
	}
	return false
}

// excludeRegex returns the compiled form of expr.
func (m *Model) excludeRegex(expr string) *excludeRegex {
	e, ok := m.excludeRegexes[expr]
	if !ok {
		re, _ := regexp.Compile(expr)
		e = &excludeRegex{re: re, results: make(map[*findingRow]bool)}
		if m.excludeRegexes == nil {
			m.excludeRegexes = make(map[string]*excludeRegex)
		}
		m.excludeRegexes[expr] = e
	}
	return e
}
