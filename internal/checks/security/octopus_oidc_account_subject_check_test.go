package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestOidcAccountSubjectFinding(t *testing.T) {
	var accounts []accountSummary
	if err := json.Unmarshal([]byte(`[
		{"Id": "Accounts-1", "Name": "Azure prod", "AccountType": "AzureOidc", "DeploymentSubjectKeys": ["space", "project"], "HealthCheckSubjectKeys": [], "AccountTestSubjectKeys": []},
		{"Id": "Accounts-2", "Name": "AWS shared", "AccountType": "AmazonWebServicesOidcAccount", "DeploymentSubjectKeys": ["space"]},
		{"Id": "Accounts-3", "Name": "Azure default", "AccountType": "AzureOidc", "DeploymentSubjectKeys": []},
		{"Id": "Accounts-4", "Name": "GCP per environment", "AccountType": "GoogleCloudOidcAccount", "DeploymentSubjectKeys": ["space", "environment"]},
		{"Id": "Accounts-5", "Name": "Azure secret", "AccountType": "AzureServicePrincipal"},
		{"Id": "Accounts-6", "Name": "Invalid keys", "AccountType": "GenericOidcAccount", "DeploymentSubjectKeys": ["target", "feed"]}
	]`), &accounts); err != nil {
		t.Fatal(err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, account := range accounts {
		if finding, ok := oidcAccountSubjectFinding(account); ok {
			findings = append(findings, finding)
		}
	}

	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "Accounts-1",
			SourceDescription: `Account "Azure prod"`,
			Type:              "oidc-subject-without-environment",
			Value:             "AzureOidc",
			Details:           "The subject is built from space, project, and doesn't include the environment",
		},
		{
			SourceID:          "Accounts-2",
			SourceDescription: `Account "AWS shared"`,
			Type:              "oidc-subject-without-environment",
			Value:             "AmazonWebServicesOidcAccount",
			Details:           "The subject is built from space, and doesn't include the environment or the project",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}

func TestEffectiveSubjectKeys(t *testing.T) {
	if keys := effectiveSubjectKeys(nil); keys != nil {
		t.Errorf("expected the default keys, got %v", keys)
	}
	// Keys that can't be used for deployments are ignored, and the default keys are used if none are left
	if keys := effectiveSubjectKeys([]string{"target", "smtp"}); keys != nil {
		t.Errorf("expected the default keys, got %v", keys)
	}
	if keys := effectiveSubjectKeys([]string{"space", "target", "space", "tenant"}); !reflect.DeepEqual(keys, []string{"space", "tenant"}) {
		t.Errorf("unexpected keys %v", keys)
	}
}
