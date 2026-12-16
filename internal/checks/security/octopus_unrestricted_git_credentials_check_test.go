package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func gitCredentialWithRestrictions(enabled bool, allowed ...string) gitCredential {
	credential := gitCredential{Id: "GitCredentials-1", Name: "GitHub"}
	credential.Details.Type = "UsernamePassword"
	credential.RepositoryRestrictions.Enabled = enabled
	credential.RepositoryRestrictions.AllowedRepositories = allowed
	return credential
}

func TestIsUnrestrictedGitCredential(t *testing.T) {
	if !isUnrestrictedGitCredential(gitCredentialWithRestrictions(false)) {
		t.Fatal("expected a credential with restrictions turned off to be reported")
	}
	if isUnrestrictedGitCredential(gitCredentialWithRestrictions(true, "https://github.com/example/*")) {
		t.Fatal("expected a credential restricted to repositories not to be reported")
	}
	// With restrictions on and no allowed repositories, the credential can't be used with any repository
	if isUnrestrictedGitCredential(gitCredentialWithRestrictions(true)) {
		t.Fatal("expected a credential with restrictions on and no allowed repositories not to be reported")
	}
}

func TestUnrestrictedGitCredentialFinding(t *testing.T) {
	usage := func(others int, names ...string) *gitCredentialUsage {
		u := &gitCredentialUsage{OtherProjects: others}
		for _, n := range names {
			u.Projects = append(u.Projects, struct {
				Name string `json:"Name"`
			}{Name: n})
		}
		return u
	}

	for _, tc := range []struct {
		name    string
		usage   *gitCredentialUsage
		details string
	}{
		{name: "used by projects", usage: usage(0, "Web", "API"), details: "Used by Web, API"},
		{name: "used by more projects than are listed", usage: usage(3, "Web", "API"), details: "Used by Web, API and 3 other projects"},
		{name: "only a count", usage: usage(4), details: "Used by 4 projects"},
		{name: "not used", usage: usage(0), details: "Not used by any project"},
		// The usage couldn't be read, but the credential is still reported
		{name: "usage unknown", usage: nil, details: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := checks.OctopusCheckFinding{
				SourceID:          "GitCredentials-1",
				SourceDescription: "GitHub",
				Type:              "unrestricted-git-credential",
				Value:             "UsernamePassword",
				Details:           tc.details,
			}
			if got := unrestrictedGitCredentialFinding(gitCredentialWithRestrictions(false), tc.usage); !reflect.DeepEqual(got, expected) {
				t.Fatalf("expected %+v, got %+v", expected, got)
			}
		})
	}
}

// TestUnrestrictedGitCredentialsDecoding checks the field names against responses shaped like the Octopus Server's
// /api/{space}/git-credentials and /api/{space}/git-credentials/{id}/usage responses.
func TestUnrestrictedGitCredentialsDecoding(t *testing.T) {
	credentialsResponse := `{
		"ItemType": "GitCredential",
		"TotalResults": 1,
		"Items": [{
			"Id": "GitCredentials-641",
			"SpaceId": "Spaces-3711",
			"Name": "GitHub",
			"Description": "",
			"Details": {"Type": "UsernamePassword", "Username": "octopus", "Password": {"HasValue": true, "NewValue": null}},
			"RepositoryRestrictions": {"Enabled": false, "AllowedRepositories": []},
			"Links": {"Self": "/api/Spaces-3711/git-credentials/GitCredentials-641"}
		}]
	}`

	var page resources.Resources[gitCredential]
	if err := json.Unmarshal([]byte(credentialsResponse), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("expected one credential, got %+v", page.Items)
	}
	credential := page.Items[0]
	if credential.Id != "GitCredentials-641" || credential.Name != "GitHub" || credential.Details.Type != "UsernamePassword" ||
		credential.RepositoryRestrictions.Enabled || len(credential.RepositoryRestrictions.AllowedRepositories) != 0 {
		t.Fatalf("unexpected credential %+v", credential)
	}

	usageResponse := `{
		"Projects": [{"ProjectId": "Projects-1", "Slug": "web", "Name": "Web", "RepositoryUrl": "https://github.com/example/web.git"}],
		"OtherProjects": 2
	}`

	var usage gitCredentialUsage
	if err := json.Unmarshal([]byte(usageResponse), &usage); err != nil {
		t.Fatal(err)
	}
	if describeGitCredentialUsage(&usage) != "Used by Web and 2 other projects" {
		t.Fatalf("unexpected usage %+v", usage)
	}
}
