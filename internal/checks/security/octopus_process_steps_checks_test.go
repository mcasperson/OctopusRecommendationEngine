package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestManualInterventionFindings(t *testing.T) {
	var p process
	if err := json.Unmarshal([]byte(`{
		"Steps": [
			{"Name": "Approve", "Actions": [{"Name": "Approve", "ActionType": "Octopus.Manual", "Properties": {"Octopus.Action.Manual.Instructions": "Check the release notes"}}]},
			{"Name": "Teams only", "Actions": [{"Name": "Teams only", "ActionType": "Octopus.Manual", "Properties": {"Octopus.Action.Manual.ResponsibleTeamIds": "Teams-1,Teams-2", "Octopus.Action.Manual.PreventAgentResponses": "False"}}]},
			{"Name": "Agents blocked", "Actions": [{"Name": "Agents blocked", "ActionType": "Octopus.Manual", "Properties": {"Octopus.Action.Manual.PreventAgentResponses": "True"}}]},
			{"Name": "Locked down", "Actions": [{"Name": "Locked down", "ActionType": "Octopus.Manual", "Properties": {"Octopus.Action.Manual.ResponsibleTeamIds": "Teams-1", "Octopus.Action.Manual.PreventAgentResponses": "True"}}]},
			{"Name": "Legacy team", "Actions": [{"Name": "Legacy team", "ActionType": "Octopus.Manual", "Properties": {"Octopus.Action.Manual.ResponsibleTeamId": "Teams-1", "Octopus.Action.Manual.PreventAgentResponses": "#{BlockAgents}"}}]},
			{"Name": "Disabled", "Actions": [{"Name": "Disabled", "ActionType": "Octopus.Manual", "IsDisabled": true, "Properties": {}}]},
			{"Name": "Script", "Actions": [{"Name": "Script", "ActionType": "Octopus.Script", "Properties": {}}]}
		]
	}`), &p); err != nil {
		t.Fatal(err)
	}

	findings := manualInterventionFindings(`Project "Web"`, "Projects-1", p)
	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Approve"`,
			Type:              "unrestricted-manual-intervention",
			Details: "Has no responsible teams, so anyone who can respond to manual interventions can approve it, including " +
				"the person who started the deployment. Doesn't block AI agents, so an AI agent can approve it",
		},
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Teams only"`,
			Type:              "unrestricted-manual-intervention",
			Details:           "Doesn't block AI agents, so an AI agent can approve it",
		},
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Agents blocked"`,
			Type:              "unrestricted-manual-intervention",
			Details:           "Has no responsible teams, so anyone who can respond to manual interventions can approve it, including the person who started the deployment",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}

func TestMutableImageProblem(t *testing.T) {
	tests := []struct {
		image    string
		expected string
	}{
		{"octopusdeploy/worker-tools", "Has no tag, so it uses latest"},
		{"octopusdeploy/worker-tools:latest", "Uses the latest tag"},
		{"octopusdeploy/worker-tools:LATEST", "Uses the latest tag"},
		{"registry.example.com:5000/tools", "Has no tag, so it uses latest"},
		{"registry.example.com:5000/tools:latest", "Uses the latest tag"},
		{"octopusdeploy/worker-tools:6.3.0-ubuntu.22.04", ""},
		{"registry.example.com:5000/tools:1.2.3", ""},
		{"octopusdeploy/worker-tools@sha256:0123456789abcdef", ""},
		{"octopusdeploy/worker-tools:latest@sha256:0123456789abcdef", ""},
		{"#{WorkerImage}", ""},
		{"", ""},
	}

	for _, test := range tests {
		if actual := mutableImageProblem(test.image); actual != test.expected {
			t.Errorf("image %q: expected %q, got %q", test.image, test.expected, actual)
		}
	}
}

func TestMutableContainerImageFindings(t *testing.T) {
	var p process
	if err := json.Unmarshal([]byte(`{
		"Steps": [
			{"Name": "Deploy", "Actions": [{"Name": "Deploy", "ActionType": "Octopus.Script", "Container": {"Image": "octopusdeploy/worker-tools:latest", "FeedId": "Feeds-1"}, "Properties": {}}]},
			{"Name": "Pinned", "Actions": [{"Name": "Pinned", "ActionType": "Octopus.Script", "Container": {"Image": "octopusdeploy/worker-tools:6.3.0-ubuntu.22.04", "FeedId": "Feeds-1"}, "Properties": {}}]},
			{"Name": "No container", "Actions": [{"Name": "No container", "ActionType": "Octopus.Script", "Container": {"Image": null, "FeedId": null}, "Properties": {}}]},
			{"Name": "Disabled", "Actions": [{"Name": "Disabled", "IsDisabled": true, "Container": {"Image": "ubuntu"}, "Properties": {}}]}
		]
	}`), &p); err != nil {
		t.Fatal(err)
	}

	findings := mutableContainerImageFindings(`Project "Web" runbook "Restart"`, "Projects-1", p)
	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" runbook "Restart" step "Deploy"`,
			Type:              "mutable-container-image",
			Value:             "octopusdeploy/worker-tools:latest",
			Details:           "Uses the latest tag",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}
