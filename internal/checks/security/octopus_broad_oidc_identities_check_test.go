package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestBroadSubjectReason(t *testing.T) {
	tests := []struct {
		subject  string
		expected string
	}{
		{"*", "matches any subject"},
		{"**", "matches any subject"},
		{"?*", "matches any subject"},
		{"*:ref:refs/heads/main", "starts with a wildcard, so it matches subjects with any prefix"},
		{"repo:*", "matches repositories of any GitHub owner"},
		{"repo:*/app:ref:refs/heads/main", "matches repositories of any GitHub owner"},
		{"repo:my-org/*", "matches every repository of the GitHub owner my-org whose name matches *"},
		{"repo:my-org/app-*:environment:Production", "matches every repository of the GitHub owner my-org whose name matches app-*"},
		// A single repository is fine, even with a wildcard branch or environment
		{"repo:my-org/app:*", ""},
		{"repo:my-org/app:ref:refs/heads/*", ""},
		{"repo:my-org/app:environment:Production", ""},
		// Escaped wildcards are literals
		{`\*`, ""},
		{`repo:my-org/\*`, ""},
		{"system:serviceaccount:octopus:deployer", ""},
		{"", ""},
	}

	for _, test := range tests {
		if actual := broadSubjectReason(test.subject); actual != test.expected {
			t.Errorf("subject %q: expected %q, got %q", test.subject, test.expected, actual)
		}
	}
}

func TestBroadOidcIdentityFinding(t *testing.T) {
	user := octopusUser{Id: "Users-1", Username: "github-deployer", IsService: true, IsActive: true}

	var identity oidcIdentity
	if err := json.Unmarshal([]byte(`{
		"Id": "serviceaccountoidcidentities-1",
		"ServiceAccountId": "Users-1",
		"Name": "GitHub",
		"Issuer": "https://token.actions.githubusercontent.com",
		"Subject": "repo:my-org/*",
		"Audience": "api://octopus",
		"ClaimConditions": []
	}`), &identity); err != nil {
		t.Fatal(err)
	}

	finding, ok := broadOidcIdentityFinding(user, identity)
	expected := checks.OctopusCheckFinding{
		SourceID:          "serviceaccountoidcidentities-1",
		SourceDescription: `OIDC identity "GitHub" of service account "github-deployer"`,
		Type:              "broad-oidc-subject",
		Value:             "repo:my-org/*",
		Details:           "The subject matches every repository of the GitHub owner my-org whose name matches *. Issuer: https://token.actions.githubusercontent.com. Audience: api://octopus",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// A claim condition that pins an exact repository limits the identity
	if err := json.Unmarshal([]byte(`{"ClaimConditions": [{"Claim": "repository", "Values": ["my-org/app", "my-org/api"]}]}`), &identity); err != nil {
		t.Fatal(err)
	}
	if _, ok := broadOidcIdentityFinding(user, identity); ok {
		t.Error("expected an identity limited by a repository claim condition not to be reported")
	}

	// Conditions with wildcards, or on other claims, don't
	for _, conditions := range []string{
		`[{"Claim": "repository", "Values": ["my-org/*"]}]`,
		`[{"Claim": "ref", "Values": ["refs/heads/main"]}]`,
		`[{"Claim": "repository", "Values": []}]`,
	} {
		identity.ClaimConditions = nil
		if err := json.Unmarshal([]byte(`{"ClaimConditions": `+conditions+`}`), &identity); err != nil {
			t.Fatal(err)
		}
		if _, ok := broadOidcIdentityFinding(user, identity); !ok {
			t.Errorf("expected an identity with claim conditions %s to be reported", conditions)
		}
	}
}

func TestOidcIdentitiesDecoding(t *testing.T) {
	var page oidcIdentities
	if err := json.Unmarshal([]byte(`{
		"ServerUrl": "https://example.octopus.app",
		"ExternalId": "00000000-0000-0000-0000-000000000000",
		"OidcIdentities": [{"Id": "serviceaccountoidcidentities-1", "Name": "GitHub", "Subject": "*"}],
		"Count": 1
	}`), &page); err != nil {
		t.Fatal(err)
	}
	if page.Count != 1 || len(page.OidcIdentities) != 1 || page.OidcIdentities[0].Subject != "*" {
		t.Fatalf("unexpected page %+v", page)
	}
}
