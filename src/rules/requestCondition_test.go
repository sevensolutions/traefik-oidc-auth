package rules

import (
	"net/http"
	"testing"

	"github.com/sevensolutions/traefik-oidc-auth/src/logging"
)

func TestRequestConditionHeader(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Header(`abc`, `def`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test", nil)

	request.Header.Set("abc", "def")

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test", nil)

	request.Header.Set("abc", "xyz")

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionHeaderRegexp(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("HeaderRegexp(`abc`, `d.*`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test", nil)

	request.Header.Set("abc", "def")

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test", nil)

	request.Header.Set("abc", "xef")

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionHost(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Host(`example.com`)")

	request, _ := http.NewRequest(http.MethodPost, "http://example.com", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionHostRegexp(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("HostRegexp(`[a-z]+\\.example\\.com`)")

	request, _ := http.NewRequest(http.MethodPost, "http://abc.example.com", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://example.com", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionPath(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Path(`/products/socks`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/socks", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test/products/shirts", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionPathPrefix(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("PathPrefix(`/products/socks`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/socks/34", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test/products/shirts/34", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionPathRegexp(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("PathRegexp(`^/products/(shoes|socks)/[0-9]+$`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/socks/23", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test/products/shirts/23", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionMethod(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Method(`POST`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPut, "http://test", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionLogicalAnd(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("PathPrefix(`/products`) && HeaderRegexp(`abc`, `.*`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/23", nil)

	request.Header.Set("abc", "def")

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}
}

func TestRequestConditionNegatedMethod(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("!Method(`POST`)")

	request, _ := http.NewRequest(http.MethodPut, "http://test", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionQuery(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Query(`apikey`, `1234`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/socks?apikey=1234", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test/products/socks?apikey=1235", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionQueryRegexp(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("QueryRegexp(`apikey`, `^[0-9]abc$`)")

	request, _ := http.NewRequest(http.MethodPost, "http://test/products/socks/23?apikey=4abc", nil)

	result := rule.Match(logger, request)

	if !result {
		t.Fail()
	}

	request, _ = http.NewRequest(http.MethodPost, "http://test/products/socks/23?apikey=abcd", nil)

	result = rule.Match(logger, request)

	if result {
		t.Fail()
	}
}

func TestRequestConditionPathRejectsAmbiguousPaths(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rules := []string{
		"PathPrefix(`/public`)",
		"PathRegexp(`^/public/`)",
		"PathRegexp(`/public/`)",
		"!PathPrefix(`/admin`)",
		"PathPrefix(`/public`) || Header(`X-Internal`, `1`)",
	}

	ambiguous := []string{
		"/public/../admin/secret.txt",
		"/public/%2e%2e/admin/secret.txt",
		"/public/%2E%2e/admin/secret.txt",
		"/public/..;/admin/secret.txt",
		"/public/..%3b/admin/secret.txt",
		"/public/..;jsessionid=x/admin/secret.txt",
		"/public/./../admin/secret.txt",
		"/public%2f..%2fadmin/secret.txt",
		"/public/..%5cadmin/secret.txt",
		"/public/..\\admin/secret.txt",
		"/public/%252e%252e/admin/secret.txt",
	}

	for _, r := range rules {
		rule, err := ParseRequestCondition(r)
		if err != nil {
			t.Fatalf("failed to parse rule %s: %v", r, err)
		}

		for _, p := range ambiguous {
			request, err := http.NewRequest(http.MethodGet, "http://test"+p, nil)
			if err != nil {
				t.Fatalf("failed to create request for %s: %v", p, err)
			}

			if rule.Match(logger, request) {
				t.Errorf("rule %s must not match ambiguous path %s", r, p)
			}
		}
	}
}

func TestRequestConditionPathAllowsCanonicalPaths(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("PathPrefix(`/public`)")

	paths := []string{
		"/public",
		"/public/",
		"/public/index.html",
		"/public/file..name.txt",
		"/public/.well-known/foo",
		"/public/page;jsessionid=abc",
		"/public//double-slash",
	}

	for _, p := range paths {
		request, _ := http.NewRequest(http.MethodGet, "http://test"+p, nil)

		if !rule.Match(logger, request) {
			t.Errorf("rule must match canonical path %s", p)
		}
	}
}

func TestRequestConditionNonPathRuleIgnoresPathShape(t *testing.T) {
	logger := logging.CreateLogger(logging.LevelDebug)

	rule, _ := ParseRequestCondition("Header(`X-Internal`, `1`)")

	request, _ := http.NewRequest(http.MethodGet, "http://test/public/..;/admin", nil)
	request.Header.Set("X-Internal", "1")

	if !rule.Match(logger, request) {
		t.Error("non-path rule must not be affected by the path shape")
	}
}
