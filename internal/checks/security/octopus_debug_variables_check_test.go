package security

import (
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
)

func TestDebugVariableFinding(t *testing.T) {
	for _, tc := range []struct {
		name     string
		variable *variables.Variable
		expected string
	}{
		{
			name:     "print variables on",
			variable: &variables.Variable{Name: "OctopusPrintVariables", Value: "True"},
			expected: `Project "Web": debug-variable-enabled "OctopusPrintVariables"`,
		},
		{
			name:     "print evaluated variables on",
			variable: &variables.Variable{Name: "OctopusPrintEvaluatedVariables", Value: "True"},
			expected: `Project "Web": debug-variable-enabled "OctopusPrintEvaluatedVariables"`,
		},
		{
			name:     "names and values are not case-sensitive, and whitespace is ignored",
			variable: &variables.Variable{Name: "octopusprintvariables", Value: " true "},
			expected: `Project "Web": debug-variable-enabled "octopusprintvariables"`,
		},
		{
			name:     "an expression could evaluate to true",
			variable: &variables.Variable{Name: "OctopusPrintVariables", Value: "#{Debug.Enabled}"},
			expected: `Project "Web": debug-variable-enabled "OctopusPrintVariables" - set by an expression that may evaluate to true`,
		},
		{
			name: "a scoped value is still reported, and marked as scoped",
			variable: &variables.Variable{
				Name:  "OctopusPrintEvaluatedVariables",
				Value: "True",
				Scope: variables.VariableScope{Environments: []string{"Environments-1"}},
			},
			expected: `Project "Web": debug-variable-enabled "OctopusPrintEvaluatedVariables" - scoped`,
		},
		{
			name:     "explicitly off",
			variable: &variables.Variable{Name: "OctopusPrintVariables", Value: "False"},
		},
		{
			name:     "empty",
			variable: &variables.Variable{Name: "OctopusPrintVariables", Value: ""},
		},
		{
			// Octopus reads the flag with a boolean parse that only accepts true or false
			name:     "other truthy looking values are not treated as on",
			variable: &variables.Variable{Name: "OctopusPrintVariables", Value: "1"},
		},
		{
			name:     "other variables are ignored",
			variable: &variables.Variable{Name: "Debug", Value: "True"},
		},
		{
			name:     "names that only contain a debug variable name are ignored",
			variable: &variables.Variable{Name: "Project.OctopusPrintVariables", Value: "True"},
		},
		{
			name:     "nil",
			variable: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding, ok := debugVariableFinding("Projects-1", "Project \"Web\"", tc.variable)
			message := finding.String()

			if tc.expected == "" {
				if ok {
					t.Fatalf("expected no finding, got %q", message)
				}
				return
			}

			if !ok {
				t.Fatalf("expected the finding %q, got none", tc.expected)
			}
			if finding.SourceID != "Projects-1" {
				t.Fatalf("expected the owner ID as the source ID, got %q", finding.SourceID)
			}
			if message != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, message)
			}
		})
	}
}
