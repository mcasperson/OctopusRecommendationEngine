package security

import (
	"reflect"
	"testing"
	"time"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestOidcServiceAccountApiKeyFindings(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	expired := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	user := octopusUser{Id: "Users-1", Username: "github-deployer", IsService: true, IsActive: true}

	keys := []apiKeyDetails{
		{Id: "apikeys-1", Purpose: "Old deploy key", LastUsedTimeStamp: &lastUsed, IsLastUsedTimestampKnown: true},
		{Id: "apikeys-2", Purpose: "Expired key", Expires: &expired},
		{Id: "apikeys-3", Purpose: "Backup key", Expires: &expires},
	}

	findings := oidcServiceAccountApiKeyFindings(user, 1, keys, now)
	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "apikeys-1",
			SourceDescription: `Service account "github-deployer"`,
			Type:              "oidc-service-account-api-key",
			Value:             "Old deploy key",
			Details:           "Has 1 OIDC identity. Last used on 2026-11-02; never expires",
		},
		{
			SourceID:          "apikeys-3",
			SourceDescription: `Service account "github-deployer"`,
			Type:              "oidc-service-account-api-key",
			Value:             "Backup key",
			Details:           "Has 1 OIDC identity. Last use unknown; expires on 2027-06-01",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}

	if findings := oidcServiceAccountApiKeyFindings(user, 2, keys[:1], now); findings[0].Details != "Has 2 OIDC identities. Last used on 2026-11-02; never expires" {
		t.Errorf("unexpected details %q", findings[0].Details)
	}

	// Service accounts without OIDC identities aren't reported
	if findings := oidcServiceAccountApiKeyFindings(user, 0, keys, now); len(findings) != 0 {
		t.Errorf("expected no findings, got %+v", findings)
	}
}
