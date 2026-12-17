package security

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func decodeSmtp(t *testing.T, body string) smtpConfiguration {
	t.Helper()
	var smtp smtpConfiguration
	if err := json.Unmarshal([]byte(body), &smtp); err != nil {
		t.Fatal(err)
	}
	return smtp
}

func TestSmtpTlsFinding(t *testing.T) {
	// The shape of /api/smtpconfiguration
	smtp := decodeSmtp(t, `{
		"Id": "smtp", "SmtpHost": "smtp.example.com", "SmtpPort": 587, "SendEmailFrom": "octopus@example.com",
		"EnableSsl": false, "Timeout": null,
		"Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "octopus", "SmtpPassword": {"HasValue": true, "NewValue": null}}
	}`)

	finding, ok := smtpTlsFinding(smtp)
	expected := checks.OctopusCheckFinding{
		SourceID:          "smtp",
		SourceDescription: "SMTP settings",
		Type:              "smtp-credentials-without-tls",
		Value:             "smtp.example.com:587",
		Details:           "Signs in with a username and password, and EnableSsl is turned off",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	for name, body := range map[string]string{
		"TLS required":     `{"SmtpHost": "smtp.example.com", "EnableSsl": true, "Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "octopus"}}`,
		"OAuth":            `{"SmtpHost": "smtp.office365.com", "EnableSsl": false, "Details": {"CredentialType": "AzureOAuth"}}`,
		"no credentials":   `{"SmtpHost": "smtp.example.com", "EnableSsl": false, "Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "", "SmtpPassword": {"HasValue": false}}}`,
		"no details":       `{"SmtpHost": "smtp.example.com", "EnableSsl": false, "Details": null}`,
		"not configured":   `{"SmtpHost": null, "EnableSsl": false}`,
		"localhost relay":  `{"SmtpHost": "localhost", "EnableSsl": false, "Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "octopus"}}`,
		"loopback address": `{"SmtpHost": "127.0.0.1", "EnableSsl": false, "Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "octopus"}}`,
	} {
		if _, ok := smtpTlsFinding(decodeSmtp(t, body)); ok {
			t.Errorf("%s: expected no finding", name)
		}
	}

	// A password with no login is still a credential
	if _, ok := smtpTlsFinding(decodeSmtp(t, `{"SmtpHost": "smtp.example.com", "EnableSsl": false, "Details": {"CredentialType": "UsernamePassword", "SmtpLogin": "", "SmtpPassword": {"HasValue": true}}}`)); !ok {
		t.Error("expected a password without a login to be reported")
	}
}

func TestInsecureIntegrationFindings(t *testing.T) {
	var serviceNow integrationValues
	if err := json.Unmarshal([]byte(`{
		"Connections": [
			{"Id": "a9ba951d", "ConnectionName": "Production", "BaseUrl": "http://servicenow.example.com", "OAuthClientId": "client", "OAuthClientSecret": {"HasValue": true}, "Username": "octopus", "UserPassword": {"HasValue": true}},
			{"Id": "6d45f5bd", "ConnectionName": "Secure", "BaseUrl": "https://servicenow.example.com"}
		],
		"IsEnabled": true, "WorkNotesIsEnabled": true, "Id": "servicenow-integration"
	}`), &serviceNow); err != nil {
		t.Fatal(err)
	}

	findings := insecureIntegrationFindings("servicenow-integration", "ServiceNow", serviceNow)
	expected := []checks.OctopusCheckFinding{{
		SourceID:          "servicenow-integration/a9ba951d",
		SourceDescription: `ServiceNow integration connection "Production"`,
		Type:              "insecure-integration",
		Value:             "http://servicenow.example.com",
	}}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}

	// Integrations with a single URL, with credentials in the URL redacted
	jira := integrationValues{IsEnabled: true, BaseUrl: "http://admin:secret@jira.example.com"}
	findings = insecureIntegrationFindings("jira-integration", "Jira", jira)
	if len(findings) != 1 || findings[0].Value != "http://REDACTED@jira.example.com" || findings[0].SourceDescription != "Jira integration" {
		t.Fatalf("unexpected findings %+v", findings)
	}
	if strings.Contains(findings[0].String(), "secret") {
		t.Fatalf("finding printed the password: %s", findings[0].String())
	}

	// Disabled integrations aren't reported
	jira.IsEnabled = false
	if findings := insecureIntegrationFindings("jira-integration", "Jira", jira); len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestAdministrativeAccess(t *testing.T) {
	roles := map[string]userRole{
		"userroles-spacemanager":     {Id: "userroles-spacemanager", Name: "Space manager", GrantedSpacePermissions: []string{"ProjectEdit", "TeamEdit", "UserRoleEdit"}},
		"userroles-systemmanager":    {Id: "userroles-systemmanager", Name: "System manager", GrantedSystemPermissions: []string{"ConfigureServer", "SpaceCreate"}},
		"userroles-projectdeployer":  {Id: "userroles-projectdeployer", Name: "Project deployer", GrantedSpacePermissions: []string{"DeploymentCreate"}},
		"userroles-runbookconsumer":  {Id: "userroles-runbookconsumer", Name: "Runbook consumer", GrantedSpacePermissions: []string{"RunbookRunCreate"}},
		"userroles-unknownpermisson": {Id: "userroles-unknownpermisson", Name: "Custom", GrantedSpacePermissions: []string{}},
	}
	spaces := map[string]string{"Spaces-1": "Default"}

	team := octopusTeam{Id: "Teams-1", Name: "AI agents", SpaceId: "Spaces-1"}

	reason := administrativeAccess(team, []scopedUserRole{
		{UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1"},
		{UserRoleId: "userroles-spacemanager", SpaceId: "Spaces-1"},
		{UserRoleId: "userroles-systemmanager"},
	}, roles, spaces)
	expected := `The role "Space manager" in space "Default" grants TeamEdit, UserRoleEdit. The role "System manager" grants ConfigureServer, SpaceCreate`
	if reason != expected {
		t.Fatalf("expected %q, got %q", expected, reason)
	}

	if reason := administrativeAccess(team, []scopedUserRole{{UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1"}, {UserRoleId: "userroles-runbookconsumer", SpaceId: "Spaces-1"}}, roles, spaces); reason != "" {
		t.Fatalf("expected no administrative access, got %q", reason)
	}

	// Built-in administrator teams don't need their roles read
	for _, id := range []string{"teams-administrators", "teams-managers", "teams-spacemanagers-Spaces-1"} {
		if reason := administrativeAccess(octopusTeam{Id: id}, nil, roles, spaces); reason != "The team is a built-in administrator team" {
			t.Errorf("%s: unexpected reason %q", id, reason)
		}
	}
}

func TestAiAgentAdministratorFinding(t *testing.T) {
	var users []octopusUser
	if err := json.Unmarshal([]byte(`[{"Id": "Users-1", "Username": "copilot", "IsService": true, "IsActive": true, "ServiceAccountType": "Agent"}]`), &users); err != nil {
		t.Fatal(err)
	}
	if users[0].ServiceAccountType != agentServiceAccountType {
		t.Fatalf("unexpected service account type %q", users[0].ServiceAccountType)
	}

	finding := aiAgentAdministratorFinding(users[0], octopusTeam{Id: "teams-spacemanagers-Spaces-1", Name: "Space Managers", SpaceId: "Spaces-1"}, map[string]string{"Spaces-1": "Default"}, "The team is a built-in administrator team")
	expected := checks.OctopusCheckFinding{
		SourceID:          "Users-1",
		SourceDescription: `AI agent service account "copilot"`,
		Type:              "ai-agent-administrator",
		Value:             "Space Managers",
		Details:           `Member of the team "Space Managers" in space "Default". The team is a built-in administrator team`,
	}
	if !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v", expected, finding)
	}

	finding = aiAgentAdministratorFinding(users[0], octopusTeam{Id: "teams-administrators", Name: "Octopus Administrators"}, nil, "The team is a built-in administrator team")
	if finding.Details != `Member of the system team "Octopus Administrators". The team is a built-in administrator team` {
		t.Fatalf("unexpected details %q", finding.Details)
	}
}
