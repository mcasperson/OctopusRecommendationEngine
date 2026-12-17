package security

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestInsecureGitURLProblems(t *testing.T) {
	tests := []struct {
		url      string
		expected []string
	}{
		{"http://git.example.com/org/repo.git", []string{"Uses HTTP"}},
		{"HTTP://git.example.com/org/repo.git", []string{"Uses HTTP"}},
		{"https://user:secret@github.com/org/repo.git", []string{"Has a user name and password in the URL"}},
		{"http://user:secret@git.example.com/org/repo.git", []string{"Uses HTTP", "Has a user name and password in the URL"}},
		{"https://ghp_token@github.com/org/repo.git", []string{"Has a user name in the URL, which may be an access token"}},
		{"https://github.com/org/repo.git", []string{}},
		{"git@github.com:org/repo.git", []string{}},
		{"ssh://git@github.com/org/repo.git", []string{}},
		{"#{GitRepositoryUrl}", []string{}},
		{"", []string{}},
	}

	for _, test := range tests {
		if actual := insecureGitURLProblems(test.url); !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("url %q: expected %v, got %v", test.url, test.expected, actual)
		}
	}
}

func TestRedactURLCredentials(t *testing.T) {
	tests := []struct {
		url      string
		expected string
	}{
		{"https://user:secret@github.com/org/repo.git", "https://REDACTED@github.com/org/repo.git"},
		{"https://ghp_token@github.com/org/repo.git", "https://REDACTED@github.com/org/repo.git"},
		{"http://git.example.com/org/repo.git", "http://git.example.com/org/repo.git"},
		// An @ in the path isn't a credential
		{"https://github.com/org/repo@v1.git", "https://github.com/org/repo@v1.git"},
		{"git@github.com:org/repo.git", "git@github.com:org/repo.git"},
	}

	for _, test := range tests {
		if actual := redactURLCredentials(test.url); actual != test.expected {
			t.Errorf("url %q: expected %q, got %q", test.url, test.expected, actual)
		}
	}
}

func TestProcessRepositoryFindings(t *testing.T) {
	var p process
	if err := json.Unmarshal([]byte(`{
		"Steps": [
			{
				"Name": "Deploy manifests",
				"Actions": [
					{
						"Name": "Deploy manifests",
						"Properties": {"Octopus.Action.Script.ScriptSource": "GitRepository"},
						"GitDependencies": [
							{"Name": "", "RepositoryUri": "https://deploy:hunter2@git.example.com/org/manifests.git", "DefaultBranch": "main"},
							{"Name": "scripts", "RepositoryUri": "https://github.com/org/scripts.git", "DefaultBranch": "main"}
						]
					}
				]
			},
			{"Name": "Notify", "Actions": [{"Name": "", "Properties": {}, "GitDependencies": [{"RepositoryUri": "http://git.example.com/org/notify.git"}]}]}
		]
	}`), &p); err != nil {
		t.Fatal(err)
	}

	findings := processRepositoryFindings(`Project "Web"`, "Projects-1", p)
	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Deploy manifests"`,
			Type:              "insecure-git-repository",
			Value:             "https://REDACTED@git.example.com/org/manifests.git",
			Details:           "Has a user name and password in the URL",
		},
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Notify"`,
			Type:              "insecure-git-repository",
			Value:             "http://git.example.com/org/notify.git",
			Details:           "Uses HTTP",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}

	// The password must never be printed
	for _, finding := range findings {
		if strings.Contains(finding.String(), "hunter2") {
			t.Fatalf("finding printed the password: %s", finding.String())
		}
	}
}
