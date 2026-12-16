package checks

import (
	"errors"
	"strings"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
)

// slugMappingMessage is the ErrorMessage of an error seen from a version-controlled project; the details are in
// the API error's Errors list
const slugMappingMessage = "Error mapping from slugs to IDs for deployment process"

const gitRestrictionMessage = "The Git credential 'GitHub' can't be used for the Uri 'https://github.com/mcasperson/CopilotCacTest.git' " +
	"(see https://oc.to/GitCredentialRepositoryRestrictions for more details)"

func TestShouldContinue(t *testing.T) {
	handler := OctopusClientPermissiveErrorHandler{}

	for _, tc := range []struct {
		name     string
		err      error
		expected bool
	}{
		{name: "unauthorized", err: &core.APIError{StatusCode: 401}, expected: true},
		{name: "forbidden", err: &core.APIError{StatusCode: 403}, expected: true},
		{name: "not found", err: &core.APIError{StatusCode: 404}, expected: true},
		{name: "permission message", err: &core.APIError{StatusCode: 400, ErrorMessage: "You do not have permission to perform this action."}, expected: true},
		{name: "Git credential restriction", err: &core.APIError{StatusCode: 400, ErrorMessage: gitRestrictionMessage}, expected: true},
		{name: "Git credential restriction without the link", err: &core.APIError{StatusCode: 400, ErrorMessage: "The Git credential 'GitHub' can't be used for the Uri 'https://example.com/repo.git'"}, expected: true},
		{name: "Git reference mapping", err: &core.APIError{StatusCode: 400, ErrorMessage: slugMappingMessage}, expected: true},
		{name: "Git reference mapping, IDs to names", err: &core.APIError{StatusCode: 400, ErrorMessage: "Error mapping from IDs to names for variables"}, expected: true},
		{name: "mapping mentioned mid-message", err: &core.APIError{StatusCode: 400, ErrorMessage: "Validation failed. Error mapping from slugs to IDs"}, expected: false},
		{name: "Git configuration not found", err: &core.APIError{StatusCode: 400, ErrorMessage: "There was a problem with your request.", Errors: []string{"Octopus configuration not found in the \".octopus\" directory of reference refs/heads/master: The file 'schema_version.ocl' does not exist in the Git repository."}}, expected: true},
		{name: "internal server error", err: &core.APIError{StatusCode: 500, ErrorMessage: "Something went wrong"}, expected: true},
		{name: "bad gateway", err: &core.APIError{StatusCode: 502}, expected: true},
		{name: "gateway timeout", err: &core.APIError{StatusCode: 504}, expected: true},
		{name: "other client error", err: &core.APIError{StatusCode: 400, ErrorMessage: "The resource is invalid"}, expected: false},
		{name: "conflict", err: &core.APIError{StatusCode: 409}, expected: false},
		// Errors that aren't from the API, such as network errors, have always been ignored
		{name: "not an API error", err: errors.New("connection reset"), expected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := handler.ShouldContinue(tc.err); got != tc.expected {
				t.Fatalf("expected ShouldContinue to return %v, got %v", tc.expected, got)
			}
		})
	}
}

func TestHandleErrorMessages(t *testing.T) {
	handler := OctopusClientPermissiveErrorHandler{}

	for _, tc := range []struct {
		name   string
		err    error
		prefix string
	}{
		{name: "permission", err: &core.APIError{StatusCode: 403}, prefix: "You do not have permission to run the check: "},
		{name: "server error", err: &core.APIError{StatusCode: 500}, prefix: "The check could not run because Octopus returned an error: "},
		{name: "Git credential restriction", err: &core.APIError{StatusCode: 400, ErrorMessage: gitRestrictionMessage}, prefix: "The check could not run because Octopus returned an error: "},
		{name: "Git reference mapping", err: &core.APIError{StatusCode: 400, ErrorMessage: slugMappingMessage}, prefix: "The check could not run because Octopus returned an error: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := handler.HandleError("OctoLintTest", Security, tc.err)
			if err != nil {
				t.Fatalf("expected the error to be handled, got %v", err)
			}
			if result.Severity() != Permission {
				t.Fatalf("expected a Permission result, got severity %d", result.Severity())
			}
			if !strings.HasPrefix(result.Description(), tc.prefix) {
				t.Fatalf("expected the description to start with %q, got %q", tc.prefix, result.Description())
			}
		})
	}

	// Errors that can't be ignored are returned, failing the check
	if _, err := handler.HandleError("OctoLintTest", Security, &core.APIError{StatusCode: 400}); err == nil {
		t.Fatal("expected a 400 error to be returned")
	}
}
