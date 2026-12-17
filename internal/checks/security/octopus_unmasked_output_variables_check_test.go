package security

import (
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestUnmaskedOutputVariableFindings(t *testing.T) {
	tests := []struct {
		name     string
		script   string
		expected []string
	}{
		{"PowerShell named", `Set-OctopusVariable -name "DbPassword" -value $password`, []string{"DbPassword"}},
		{"PowerShell positional", `Set-OctopusVariable 'ApiKey' $key`, []string{"ApiKey"}},
		{"PowerShell sensitive", `Set-OctopusVariable -name "DbPassword" -value $password -sensitive`, nil},
		{"PowerShell sensitive with value", `Set-OctopusVariable -name "DbPassword" -value $password -Sensitive:$true`, nil},
		{"PowerShell sensitive turned off", `Set-OctopusVariable -name "DbPassword" -value $password -sensitive:$false`, []string{"DbPassword"}},
		{"PowerShell continued line", "Set-OctopusVariable -name \"DbPassword\" `\n  -value $password `\n  -sensitive", nil},
		{"Bash", `set_octopusvariable "ACCESS_TOKEN" "$TOKEN"`, []string{"ACCESS_TOKEN"}},
		{"Bash sensitive", `set_octopusvariable "ACCESS_TOKEN" "$TOKEN" -sensitive`, nil},
		{"Bash continued line", "set_octopusvariable \"ACCESS_TOKEN\" \\\n  \"$TOKEN\" -sensitive", nil},
		{"Python", `set_octopusvariable("client_secret", secret)`, []string{"client_secret"}},
		{"Python sensitive", `set_octopusvariable("client_secret", secret, True)`, nil},
		{"Python sensitive keyword", `set_octopusvariable("client_secret", secret, sensitive=True)`, nil},
		{"C#", `Octopus.SetVariable("ConnectionString", connectionString);`, []string{"ConnectionString"}},
		{"C# sensitive", `SetVariable("ConnectionString", connectionString, true);`, nil},
		{"ordinary name", `Set-OctopusVariable -name "AppUrl" -value $url`, nil},
		{"thumbprint", `Set-OctopusVariable -name "CertificateThumbprint" -value $thumbprint`, nil},
		{"name from a variable", `Set-OctopusVariable -name $name -value $password`, nil},
		{"reading a variable", `$password = $OctopusParameters["Octopus.Action[Create].Output.DbPassword"]`, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			names := []string{}
			for _, finding := range unmaskedOutputVariableFindings("location", "id", test.script) {
				names = append(names, finding.Value)
			}
			if len(names) == 0 {
				names = nil
			}
			if !reflect.DeepEqual(names, test.expected) {
				t.Fatalf("expected %v, got %v", test.expected, names)
			}
		})
	}
}

func TestUnmaskedOutputVariableFindingFields(t *testing.T) {
	script := "Write-Host \"Creating the database\"\n" +
		"$password = New-Password\n" +
		"Set-OctopusVariable -name \"DbPassword\" -value $password\n" +
		"Set-OctopusVariable -name \"DbUser\" -value \"app\"\n"

	findings := unmaskedOutputVariableFindings(`Project "Web" step "Create database"`, "Projects-1", script)
	expected := []checks.OctopusCheckFinding{{
		SourceID:          "Projects-1",
		SourceDescription: `Project "Web" step "Create database"`,
		Type:              "unmasked-secret-output-variable",
		Value:             "DbPassword",
		Lines:             []int{3},
		Details:           "Set without marking it sensitive",
	}}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}
