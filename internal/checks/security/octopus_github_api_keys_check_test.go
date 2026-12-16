package security

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestGitHubPurposePattern(t *testing.T) {
	for _, purpose := range []string{
		"GitHub Actions test",
		"Android App Github Workflow",
		"github",
		"Git Hub deployments",
		"git-hub",
		"Git_Hub",
		"GHA deploy",
		"Used by gha",
		"GH Actions",
		"gh-action",
		"Deploy from .github/workflows/release.yml",
	} {
		if !gitHubPurposePattern.MatchString(purpose) {
			t.Errorf("expected %q to match", purpose)
		}
	}

	for _, purpose := range []string{
		"",
		"Terraform",
		"Azure DevOps pipeline",
		"GitLab CI",
		"Bitbucket Pipelines",
		// Generic words that also describe Octopus runbooks and other CI systems
		"Runbook actions",
		"Release workflow",
		// "gha" and "gh" must be whole words
		"Ghana office",
		"Afghan team",
		"ghost",
	} {
		if gitHubPurposePattern.MatchString(purpose) {
			t.Errorf("expected %q not to match", purpose)
		}
	}
}

func TestGitHubApiKeyFinding(t *testing.T) {
	lastUsed := time.Date(2026, 11, 3, 23, 0, 0, 0, time.FixedZone("AEST", 10*60*60))
	expires := time.Date(2027, 4, 10, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		user     octopusUser
		key      apiKeyDetails
		expected *checks.OctopusCheckFinding
	}{
		{
			name: "service account key that never expires",
			user: octopusUser{Username: "github-deployer", IsService: true},
			key: apiKeyDetails{
				Id: "apikeys-1", Purpose: "GitHub Actions deploy",
				LastUsedTimeStamp: &lastUsed, IsLastUsedTimestampKnown: true,
			},
			expected: &checks.OctopusCheckFinding{
				SourceID:          "apikeys-1",
				SourceDescription: `Service account "github-deployer"`,
				Type:              "github-api-key",
				Value:             "GitHub Actions deploy",
				// Dates are reported in UTC
				Details: "Last used on 2026-11-03; never expires",
			},
		},
		{
			name: "user key with an expiry and unknown last use",
			user: octopusUser{Username: "jane.doe"},
			key:  apiKeyDetails{Id: "apikeys-2", Purpose: "Android App Github Workflow", Expires: &expires},
			expected: &checks.OctopusCheckFinding{
				SourceID:          "apikeys-2",
				SourceDescription: `User "jane.doe"`,
				Type:              "github-api-key",
				Value:             "Android App Github Workflow",
				Details:           "Last use unknown; expires on 2027-04-10",
			},
		},
		{
			// A timestamp that the server says isn't known is not reported as a last use
			name: "last use timestamp not known",
			user: octopusUser{Username: "jane.doe"},
			key:  apiKeyDetails{Id: "apikeys-3", Purpose: "GHA", LastUsedTimeStamp: &lastUsed, IsLastUsedTimestampKnown: false},
			expected: &checks.OctopusCheckFinding{
				SourceID:          "apikeys-3",
				SourceDescription: `User "jane.doe"`,
				Type:              "github-api-key",
				Value:             "GHA",
				Details:           "Last use unknown; never expires",
			},
		},
		{
			name: "unrelated key",
			user: octopusUser{Username: "jane.doe"},
			key:  apiKeyDetails{Id: "apikeys-4", Purpose: "Terraform"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding, ok := gitHubApiKeyFinding(tc.user, tc.key)

			if tc.expected == nil {
				if ok {
					t.Fatalf("expected no finding, got %+v", finding)
				}
				return
			}

			if !ok || !reflect.DeepEqual(finding, *tc.expected) {
				t.Fatalf("expected %+v, got %+v (%v)", *tc.expected, finding, ok)
			}
		})
	}
}

// TestGitHubApiKeysDecoding checks the field names against a response shaped like the Octopus Server's
// /api/users/{id}/apikeys response.
func TestGitHubApiKeysDecoding(t *testing.T) {
	response := `{
		"ItemType": "ApiKey",
		"TotalResults": 1,
		"Items": [{
			"Id": "apikeys-DRHRKKsXvk6sFxMstgcishrOlk",
			"Purpose": "GitHub Actions test",
			"UserId": "Users-1",
			"ApiKey": {"HasValue": true, "Hint": "API-ABC"},
			"Created": "2025-01-02T03:04:05.000+00:00",
			"Expires": null,
			"LastUsedTimeStamp": "2026-11-03T13:00:00.000+00:00",
			"IsLastUsedTimestampKnown": true,
			"ActorType": "User",
			"AccessLevel": "Full"
		}]
	}`

	var page resources.Resources[apiKeyDetails]
	if err := json.Unmarshal([]byte(response), &page); err != nil {
		t.Fatal(err)
	}

	if len(page.Items) != 1 {
		t.Fatalf("expected one key, got %+v", page.Items)
	}
	key := page.Items[0]
	if key.Id != "apikeys-DRHRKKsXvk6sFxMstgcishrOlk" || key.Purpose != "GitHub Actions test" || key.Expires != nil ||
		!key.IsLastUsedTimestampKnown || key.LastUsedTimeStamp == nil ||
		!key.LastUsedTimeStamp.Equal(time.Date(2026, 11, 3, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected key %+v", key)
	}
}
