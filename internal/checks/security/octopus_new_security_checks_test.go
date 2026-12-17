package security

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func feedFromJSON(t *testing.T, text string) feedSummary {
	var feed feedSummary
	if err := json.Unmarshal([]byte(text), &feed); err != nil {
		t.Fatal(err)
	}
	return feed
}

func TestFeedStoredSecret(t *testing.T) {
	for text, expected := range map[string]string{
		`{"FeedType": "Docker", "Password": {"HasValue": true}}`:                       "a password",
		`{"FeedType": "Docker", "Password": {"HasValue": false}}`:                      "",
		`{"FeedType": "NuGet"}`:                                                        "",
		`{"FeedType": "AwsElasticContainerRegistry", "SecretKey": {"HasValue": true}}`: "an access key",
		`{"FeedType": "GcsStorage", "ServiceAccountJsonKey": {"HasValue": true}}`:      "a service account JSON key",
		// A feed using OIDC or the machine's own credentials doesn't use its stored secret
		`{"FeedType": "AzureContainerRegistry", "Password": {"HasValue": true}, "OidcAuthentication": {"ClientId": "x"}}`: "",
		`{"FeedType": "AwsElasticContainerRegistry", "SecretKey": {"HasValue": true}, "UseMachineCredentials": true}`:     "",
		// An explicit null means no OIDC
		`{"FeedType": "AzureContainerRegistry", "Password": {"HasValue": true}, "OidcAuthentication": null}`: "a password",
	} {
		if got := feedFromJSON(t, text).storedSecret(); got != expected {
			t.Errorf("expected %q for %s, got %q", expected, text, got)
		}
	}
}

func TestStaticFeedCredentialFinding(t *testing.T) {
	acr := feedFromJSON(t, `{"Id": "Feeds-1", "Name": "ACR", "FeedType": "AzureContainerRegistry", "Password": {"HasValue": true}}`)
	finding, ok := staticFeedCredentialFinding(acr)
	expected := checks.OctopusCheckFinding{
		SourceID:          "Feeds-1",
		SourceDescription: "ACR",
		Type:              "static-feed-credential",
		Value:             "AzureContainerRegistry",
		Details:           "Uses a password. Azure Container Registry feeds support OpenID Connect",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// Feed types without OpenID Connect support aren't reported by this check
	if _, ok := staticFeedCredentialFinding(feedFromJSON(t, `{"Id": "Feeds-2", "FeedType": "Docker", "Password": {"HasValue": true}}`)); ok {
		t.Fatal("expected a Docker feed not to be reported")
	}
	if _, ok := staticFeedCredentialFinding(feedFromJSON(t, `{"Id": "Feeds-3", "FeedType": "GoogleContainerRegistry", "OidcAuthentication": {"Audience": "x"}}`)); ok {
		t.Fatal("expected a feed using OIDC not to be reported")
	}
}

func TestUnrotatedFeedCredentialFinding(t *testing.T) {
	feed := feedFromJSON(t, `{"Id": "Feeds-6133", "Name": "GitHub SecondBrain", "FeedType": "Maven", "Password": {"HasValue": true}}`)
	expected := checks.OctopusCheckFinding{
		SourceID:          "Feeds-6133",
		SourceDescription: "GitHub SecondBrain",
		Type:              "unrotated-feed-credential",
		Value:             "Maven",
		Details:           "Stores a password that has not been changed in the last 90 days",
	}
	if got := unrotatedFeedCredentialFinding(feed, feed.storedSecret()); !reflect.DeepEqual(got, expected) {
		t.Fatalf("expected %+v, got %+v", expected, got)
	}
}

func TestScriptProperties(t *testing.T) {
	var properties map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{
		"Octopus.Action.Script.ScriptBody": "Write-Host hello",
		"Octopus.Action.CustomScripts.PreDeploy.ps1": "Write-Host before",
		"Octopus.Action.Script.Syntax": "PowerShell",
		"Octopus.Action.CustomScripts.PostDeploy.sh": "   ",
		"Octopus.Action.Password": {"HasValue": true}
	}`), &properties); err != nil {
		t.Fatal(err)
	}

	// Other properties, blank scripts and sensitive values are skipped
	expected := []stepScript{
		{label: " (PreDeploy.ps1)", body: "Write-Host before"},
		{label: "", body: "Write-Host hello"},
	}
	if got := scriptProperties(properties); !reflect.DeepEqual(got, expected) {
		t.Fatalf("expected %+v, got %+v", expected, got)
	}
}

func TestScanProcessFindsSecrets(t *testing.T) {
	scanner, _, err := getSecretScanners()
	if err != nil {
		t.Fatal(err)
	}

	var p process
	if err := json.Unmarshal([]byte(`{"Steps": [{"Name": "Deploy", "Actions": [{"Name": "Call API", "Properties": {
		"Octopus.Action.Script.ScriptBody": "Write-Host starting\n$token = \"`+fakeGitHubToken+`\"\nInvoke-RestMethod -Headers @{Authorization = $token}"
	}}]}]}`), &p); err != nil {
		t.Fatal(err)
	}

	findings := []checks.OctopusCheckFinding{}
	scanProcess(func(location string, sourceID string, script string) {
		for _, f := range scanForSecrets(scanner, location, script, false) {
			f.SourceID = sourceID
			findings = append(findings, f)
		}
	}, `Project "Web"`, "Projects-1", p)

	if len(findings) == 0 {
		t.Fatal("expected the token in the script to be found")
	}
	f := findings[0]
	if f.SourceID != "Projects-1" || f.SourceDescription != `Project "Web" step "Call API"` || !reflect.DeepEqual(f.Lines, []int{2}) || f.Value != "" {
		t.Fatalf("expected the project, step and line 2 without the value, got %+v", f)
	}
}

func TestScriptModulePattern(t *testing.T) {
	if !scriptModulePattern.MatchString("Octopus.Script.Module[Helpers]") {
		t.Fatal("expected a script module variable to match")
	}
	if scriptModulePattern.MatchString("Octopus.Script.Module.Language[Helpers]") {
		t.Fatal("expected the script module language variable not to match")
	}
}

func TestLifecycleEnvironmentCount(t *testing.T) {
	lifecycle := func(text string) lifecycleSummary {
		var l lifecycleSummary
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}

	for text, expected := range map[string]int{
		// No phases means every environment
		`{"Phases": []}`: 4,
		// A phase listing no environments can deploy to any environment
		`{"Phases": [{"AutomaticDeploymentTargets": ["Environments-1"]}, {"AutomaticDeploymentTargets": [], "OptionalDeploymentTargets": []}]}`: 4,
		`{"Phases": [{"AutomaticDeploymentTargets": ["Environments-1"]}, {"OptionalDeploymentTargets": ["Environments-2", "Environments-1"]}]}`: 2,
		`{"Phases": [{"AutomaticDeploymentTargets": ["Environments-1"]}]}`:                                                                      1,
	} {
		if got := lifecycleEnvironmentCount(lifecycle(text), 4); got != expected {
			t.Errorf("expected %d for %s, got %d", expected, text, got)
		}
	}
}

func TestIsUnscopedSensitive(t *testing.T) {
	variable := func(text string) scopedVariable {
		var v scopedVariable
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	if !variable(`{"Name": "Db.Password", "IsSensitive": true, "Scope": {}}`).isUnscopedSensitive() {
		t.Fatal("expected an unscoped sensitive variable to be reported")
	}
	// A role or machine scope still applies in every environment, so only environment scopes count
	if !variable(`{"Name": "Db.Password", "IsSensitive": true, "Scope": {"Role": ["web"]}}`).isUnscopedSensitive() {
		t.Fatal("expected a sensitive variable scoped only to a role to be reported")
	}
	if variable(`{"Name": "Db.Password", "IsSensitive": true, "Scope": {"Environment": ["Environments-1"]}}`).isUnscopedSensitive() {
		t.Fatal("expected a sensitive variable scoped to an environment not to be reported")
	}
	if variable(`{"Name": "Db.Host", "IsSensitive": false, "Scope": {}}`).isUnscopedSensitive() {
		t.Fatal("expected a variable that isn't sensitive not to be reported")
	}
}

func TestSharedSetDetails(t *testing.T) {
	if got := sharedSetDetails(1); !strings.Contains(got, "the project that uses it") {
		t.Fatalf("expected the singular wording, got %q", got)
	}
	if got := sharedSetDetails(3); !strings.Contains(got, "the 3 projects") {
		t.Fatalf("expected the plural wording, got %q", got)
	}
}
