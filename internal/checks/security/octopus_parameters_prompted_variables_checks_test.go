package security

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestNonSensitiveSecretParameterFindings(t *testing.T) {
	// The shape of /api/{space}/actiontemplates/all
	var templates []templateOwner
	if err := json.Unmarshal([]byte(`[{
		"Id": "ActionTemplates-1",
		"Name": "Call API",
		"Parameters": [
			{"Id": "1", "Name": "CallApi.ApiKey", "Label": "API key", "DefaultValue": "abc123", "DisplaySettings": {"Octopus.ControlType": "SingleLineText"}},
			{"Id": "2", "Name": "CallApi.Body", "Label": "Client secret", "DefaultValue": "", "DisplaySettings": {"Octopus.ControlType": "MultiLineText"}},
			{"Id": "3", "Name": "CallApi.Password", "Label": "Password", "DefaultValue": {"HasValue": true, "NewValue": null}, "DisplaySettings": {"Octopus.ControlType": "Sensitive"}},
			{"Id": "4", "Name": "CallApi.ExportSecrets", "Label": "Export secrets", "DefaultValue": "False", "DisplaySettings": {"Octopus.ControlType": "Checkbox"}},
			{"Id": "5", "Name": "CallApi.TokenType", "Label": "Token type", "DefaultValue": "Bearer", "DisplaySettings": {"Octopus.ControlType": "Select", "Octopus.SelectOptions": "Bearer|Bearer\nBasic|Basic"}},
			{"Id": "6", "Name": "CallApi.Url", "Label": "URL", "DefaultValue": "https://example.com", "DisplaySettings": {"Octopus.ControlType": "SingleLineText"}},
			{"Id": "7", "Name": "CallApi.Token", "Label": "Token", "DefaultValue": null, "DisplaySettings": {}}
		]
	}]`), &templates); err != nil {
		t.Fatal(err)
	}

	findings := nonSensitiveSecretParameterFindings(templates[0].Id, `Step template "Call API"`, "parameter", templates[0].Parameters)

	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "ActionTemplates-1",
			SourceDescription: `Step template "Call API" parameter "CallApi.ApiKey"`,
			Type:              "non-sensitive-secret-parameter",
			Value:             "CallApi.ApiKey",
			Details:           "Control type is SingleLineText, and it has a default value, which is stored in plain text",
		},
		{
			SourceID:          "ActionTemplates-1",
			SourceDescription: `Step template "Call API" parameter "CallApi.Body"`,
			Type:              "non-sensitive-secret-parameter",
			Value:             "CallApi.Body",
			Details:           "Control type is MultiLineText",
		},
		{
			SourceID:          "ActionTemplates-1",
			SourceDescription: `Step template "Call API" parameter "CallApi.Token"`,
			Type:              "non-sensitive-secret-parameter",
			Value:             "CallApi.Token",
			Details:           "Control type is SingleLineText (the default)",
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}

	// The default value itself is never reported
	for _, finding := range findings {
		if strings.Contains(finding.String(), "abc123") {
			t.Fatalf("finding printed the default value: %s", finding.String())
		}
	}
}

func TestProductionPromptedVariableFindings(t *testing.T) {
	// The shape of /api/{space}/variables/{id}
	var variableSet variables.VariableSet
	if err := json.Unmarshal([]byte(`{
		"Id": "variableset-Projects-1",
		"Variables": [
			{"Id": "v1", "Name": "ConnectionString", "Value": "Server=prod", "IsSensitive": false, "Scope": {"Environment": ["Environments-3"]},
			 "Prompt": {"Label": "Connection string", "Description": "", "Required": true, "DisplaySettings": {}}},
			{"Id": "v2", "Name": "ImageTag", "Value": "latest", "IsSensitive": false, "Scope": {},
			 "Prompt": {"Label": "Image tag", "Description": "", "Required": false, "DisplaySettings": {}}},
			{"Id": "v3", "Name": "DebugFlag", "Value": "false", "IsSensitive": false, "Scope": {"Environment": ["Environments-1"]},
			 "Prompt": {"Label": "Debug", "Description": "", "Required": false, "DisplaySettings": {}}},
			{"Id": "v4", "Name": "AdminPassword", "Value": null, "IsSensitive": true, "Scope": {"Environment": ["Environments-3", "Environments-4"]},
			 "Prompt": {"Label": "Admin password", "Description": "", "Required": true, "DisplaySettings": {}}},
			{"Id": "v5", "Name": "Region", "Value": "us-east-1", "IsSensitive": false, "Scope": {}, "Prompt": null}
		]
	}`), &variableSet); err != nil {
		t.Fatal(err)
	}

	production := map[string]string{"Environments-3": "Production", "Environments-4": "Prod DR"}
	findings := productionPromptedVariableFindings("Projects-1", "Web", variableSet.Variables, production)

	got := map[string]string{}
	for _, finding := range findings {
		got[finding.Value] = finding.Details
	}

	expected := map[string]string{
		"ConnectionString": "Prompted, and applies in Production. A value is required",
		"ImageTag":         "Prompted, and not restricted to environments, so it applies in every environment, including production",
		"AdminPassword":    "Prompted, and applies in Prod DR, Production. A value is required. The variable is sensitive",
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("expected %v, got %v", expected, got)
	}

	if findings[0].SourceDescription != `Project "Web" variable "ConnectionString"` || findings[0].SourceID != "Projects-1" {
		t.Fatalf("unexpected finding %+v", findings[0])
	}

	// The same variable read from the database and from Git is only reported once
	doubled := append(append([]*variables.Variable{}, variableSet.Variables...), variableSet.Variables...)
	if len(productionPromptedVariableFindings("Projects-1", "Web", doubled, production)) != 3 {
		t.Fatal("expected each variable to be reported once")
	}
}
