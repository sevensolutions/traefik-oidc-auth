package rules

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/sevensolutions/traefik-oidc-auth/src/logging"
)

type RequestCondition struct {
	Match func(logger *logging.Logger, request *http.Request) bool
}

func ParseRequestCondition(rule string) (*RequestCondition, error) {
	var matcherNames []string
	for matcher := range httpFuncs {
		matcherNames = append(matcherNames, matcher)
	}

	parser, err := NewParser(matcherNames)
	if err != nil {
		return nil, err
	}

	parse, err := parser.Parse(rule)
	if err != nil {
		return nil, err
	}

	buildTree, ok := parse.(TreeBuilder)
	if !ok {
		return nil, fmt.Errorf("error while parsing rule %s", rule)
	}

	tree := buildTree()

	var matchers requestConditionTree
	err = matchers.addRule(tree, httpFuncs)
	if err != nil {
		return nil, fmt.Errorf("error while adding rule %s: %w", rule, err)
	}

	usesPath := matchers.usesPath()

	return &RequestCondition{
		Match: func(logger *logging.Logger, request *http.Request) bool {
			// Path rules match the path as received. If the path contains segments
			// an upstream may resolve differently (eg. "..", "..;", encoded slashes),
			// a path rule could be tricked into matching a different resource than
			// the one actually served. Never let such a request match, regardless
			// of how the rule is composed or negated.
			if usesPath && isAmbiguousPath(request.URL.Path) {
				logger.Log(logging.LevelDebug, "Rule not matched: request path %q is not canonical.", request.URL.Path)
				return false
			}

			return matchers.match(logger, request)
		},
	}, nil
}

type requestConditionTree struct {
	// matcher is a matcher func used to match HTTP request properties.
	// If matcher is not nil, it means that this matcherTree is a leaf of the tree.
	// It is therefore mutually exclusive with left and right.
	matcher func(logger *logging.Logger, request *http.Request) bool

	// isPathMatcher is true if matcher evaluates the request path.
	isPathMatcher bool

	// operator to combine the evaluation of left and right leaves.
	operator string
	// Mutually exclusive with matcher.
	left  *requestConditionTree
	right *requestConditionTree
}

func (m *requestConditionTree) match(logger *logging.Logger, request *http.Request) bool {
	if m == nil {
		// This should never happen as it should have been detected during parsing.
		logger.Log(logging.LevelWarn, "Rule matcher is nil")
		return false
	}

	if m.matcher != nil {
		return m.matcher(logger, request)
	}

	switch m.operator {
	case "or":
		return m.left.match(logger, request) || m.right.match(logger, request)
	case "and":
		return m.left.match(logger, request) && m.right.match(logger, request)
	default:
		// This should never happen as it should have been detected during parsing.
		logger.Log(logging.LevelWarn, "Invalid rule operator %s", m.operator)
		return false
	}
}

func (m *requestConditionTree) usesPath() bool {
	if m == nil {
		return false
	}

	return m.isPathMatcher || m.left.usesPath() || m.right.usesPath()
}

// isAmbiguousPath reports whether the (decoded) request path contains dot segments,
// also when hidden behind path parameters (eg. "..;"), backslashes or leftover
// percent-encoded separators. Upstream servers may normalize such paths, so the
// path a rule sees would differ from the resource that is actually served.
func isAmbiguousPath(p string) bool {
	if strings.Contains(p, "\\") {
		return true
	}

	for _, segment := range strings.Split(p, "/") {
		lower := strings.ToLower(segment)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") ||
			strings.Contains(lower, "%5c") || strings.Contains(lower, "%3b") {
			return true
		}

		if i := strings.IndexByte(segment, ';'); i >= 0 {
			segment = segment[:i]
		}

		if segment == "." || segment == ".." {
			return true
		}
	}

	return false
}

type matcherFuncs map[string]func(*requestConditionTree, ...string) error

func (m *requestConditionTree) addRule(rule *Tree, funcs matcherFuncs) error {
	switch rule.Matcher {
	case "and", "or":
		m.operator = rule.Matcher
		m.left = &requestConditionTree{}
		err := m.left.addRule(rule.RuleLeft, funcs)
		if err != nil {
			return fmt.Errorf("error while adding rule %s: %w", rule.Matcher, err)
		}

		m.right = &requestConditionTree{}
		return m.right.addRule(rule.RuleRight, funcs)
	default:
		err := CheckRule(rule)
		if err != nil {
			return fmt.Errorf("error while checking rule %s: %w", rule.Matcher, err)
		}

		err = funcs[rule.Matcher](m, rule.Value...)
		if err != nil {
			return fmt.Errorf("error while adding rule %s: %w", rule.Matcher, err)
		}

		if rule.Not {
			matcherFunc := m.matcher
			m.matcher = func(logger *logging.Logger, request *http.Request) bool {
				return !matcherFunc(logger, request)
			}
		}
	}

	return nil
}
