package checks

import (
	"reflect"
	"testing"
)

func TestFindingString(t *testing.T) {
	for _, tc := range []struct {
		finding  OctopusCheckFinding
		expected string
	}{
		{OctopusCheckFinding{SourceDescription: `Project "Web" variable "Key"`, Type: "aws-access-token"}, `Project "Web" variable "Key": aws-access-token`},
		{OctopusCheckFinding{SourceDescription: "log", Type: "jwt", Lines: []int{704}}, "log: jwt (line 704)"},
		{OctopusCheckFinding{SourceDescription: "log", Type: "EMAIL_ADDRESS", Lines: []int{1, 2}}, "log: EMAIL_ADDRESS (lines 1, 2)"},
		{OctopusCheckFinding{SourceDescription: "log", Type: "EMAIL_ADDRESS", Lines: []int{1, 2, 3, 4, 5}}, "log: EMAIL_ADDRESS (lines 1, 2, 3, 4, 5)"},
		// The text lists the first 5 lines and counts the rest
		{OctopusCheckFinding{SourceDescription: "log", Type: "EMAIL_ADDRESS", Lines: []int{1, 2, 3, 4, 5, 6, 7, 8}}, "log: EMAIL_ADDRESS (lines 1, 2, 3, 4, 5 and 3 more)"},
		{OctopusCheckFinding{SourceDescription: "log", Type: "jwt", Lines: []int{7}, Value: "a\nb"}, `log: jwt (line 7) "a\nb"`},
		{OctopusCheckFinding{SourceDescription: "Web portal", Type: "cors-allows-all-origins", Value: "*", Details: "Any website can read API responses"}, `Web portal: cors-allows-all-origins "*" - Any website can read API responses`},
	} {
		if got := tc.finding.String(); got != tc.expected {
			t.Errorf("expected %q, got %q", tc.expected, got)
		}
	}
}

func TestResultWithFindings(t *testing.T) {
	findings := []OctopusCheckFinding{
		{SourceDescription: "log A", Type: "jwt", Lines: []int{704}},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{1313}},
	}
	result := NewOctopusCheckResultWithFindings("Heading", findings, "OctoLintTest", "", Warning, Security)

	if result.Summary() != "Heading" {
		t.Fatalf("expected the summary to be the heading, got %q", result.Summary())
	}
	if !reflect.DeepEqual(result.Findings(), findings) {
		t.Fatalf("expected the findings to be returned unchanged, got %+v", result.Findings())
	}

	expected := "Heading:\nlog A: jwt (line 704)\nlog A: aws-access-token (line 1313)"
	if result.Description() != expected {
		t.Fatalf("expected the description to list the findings, got %q", result.Description())
	}

	// Results without findings are unchanged
	plain := NewOctopusCheckResultImpl("All good", "OctoLintTest", "", Ok, Security)
	if plain.Description() != "All good" || plain.Summary() != "All good" || len(plain.Findings()) != 0 {
		t.Fatalf("expected a plain result to have no findings, got %q %q %v", plain.Description(), plain.Summary(), plain.Findings())
	}
}

func TestSortFindings(t *testing.T) {
	findings := []OctopusCheckFinding{
		{SourceDescription: "log B", Type: "jwt", Lines: []int{5}},
		{SourceDescription: "log A", Type: "jwt", Lines: []int{704}},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{1313}},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}, Value: "b"},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}, Value: "a"},
	}

	SortFindings(findings)

	expected := []OctopusCheckFinding{
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}, Value: "a"},
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{226}, Value: "b"},
		// Line numbers sort numerically, so 1313 comes after 226
		{SourceDescription: "log A", Type: "aws-access-token", Lines: []int{1313}},
		{SourceDescription: "log A", Type: "jwt", Lines: []int{704}},
		{SourceDescription: "log B", Type: "jwt", Lines: []int{5}},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}

// A finding that relates two resources, such as a variable duplicated in two projects, shows both.
func TestFindingWithDestination(t *testing.T) {
	finding := OctopusCheckFinding{
		SourceID:               "Projects-1",
		SourceDescription:      "Cart/MONGO_DB_HOSTNAME",
		DestinationID:          "Projects-2",
		DestinationDescription: "Orders/MONGO_DB_HOSTNAME",
		Type:                   "duplicated-variable",
	}

	expected := "Cart/MONGO_DB_HOSTNAME: duplicated-variable -> Orders/MONGO_DB_HOSTNAME"
	if got := finding.String(); got != expected {
		t.Fatalf("expected %q, got %q", expected, got)
	}

	findings := []OctopusCheckFinding{
		{SourceDescription: "Cart/X", Type: "duplicated-variable", DestinationDescription: "User/X"},
		{SourceDescription: "Cart/X", Type: "duplicated-variable", DestinationDescription: "Orders/X"},
	}
	SortFindings(findings)
	if findings[0].DestinationDescription != "Orders/X" {
		t.Fatalf("expected findings with the same source to be ordered by destination, got %+v", findings)
	}
}
