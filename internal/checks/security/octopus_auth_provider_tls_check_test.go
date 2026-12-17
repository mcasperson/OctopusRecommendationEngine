package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestAuthProviderTlsFinding(t *testing.T) {
	finding, ok := authProviderTlsFinding("authentication-ldap", "LDAP", authenticationProviderValues{IsEnabled: true, IgnoreSslErrors: true})
	expected := checks.OctopusCheckFinding{
		SourceID:          "authentication-ldap",
		SourceDescription: "LDAP authentication provider",
		Type:              "auth-provider-ignores-tls-errors",
		Details:           "IgnoreSslErrors is turned on",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// Only enabled providers that ignore certificate errors are reported
	for _, values := range []authenticationProviderValues{
		{IsEnabled: false, IgnoreSslErrors: true},
		{IsEnabled: true, IgnoreSslErrors: false},
		{},
	} {
		if _, ok := authProviderTlsFinding("authentication-ldap", "LDAP", values); ok {
			t.Errorf("expected %+v not to be reported", values)
		}
	}
}

func TestAuthProviderValuesDecoding(t *testing.T) {
	var ldap authenticationProviderValues
	if err := json.Unmarshal([]byte(`{"Id": "authentication-ldap", "IsEnabled": true, "Server": "ldap.example.com", "Port": 636, "IgnoreSslErrors": true}`), &ldap); err != nil {
		t.Fatal(err)
	}
	if !ldap.IsEnabled || !ldap.IgnoreSslErrors {
		t.Fatalf("unexpected LDAP values %+v", ldap)
	}

	// Providers without the setting never ignore certificate errors
	var guest authenticationProviderValues
	if err := json.Unmarshal([]byte(`{"Id": "authentication-guest", "IsEnabled": true}`), &guest); err != nil {
		t.Fatal(err)
	}
	if !guest.IsEnabled || guest.IgnoreSslErrors {
		t.Fatalf("unexpected guest values %+v", guest)
	}
}

func TestIsMissingConfigurationSection(t *testing.T) {
	// The response the server returns when the LDAP provider isn't installed
	missing := &core.APIError{
		StatusCode:   400,
		ErrorMessage: "There was a problem with your request.",
		Errors:       []string{"Could not find a configuration set matching id authentication-ldap."},
	}
	if !isMissingConfigurationSection(missing) || !isMissingConfigurationSection(fmt.Errorf("wrapped: %w", missing)) {
		t.Fatal("expected a missing configuration section to be recognised")
	}
	if !isMissingConfigurationSection(&core.APIError{StatusCode: 404}) {
		t.Fatal("expected a 404 to be treated as a missing section")
	}

	for _, err := range []error{
		&core.APIError{StatusCode: 403, ErrorMessage: "You do not have permission to perform this action. Missing permission: AdministerSystem"},
		&core.APIError{StatusCode: 400, ErrorMessage: "Something else is wrong"},
		errors.New("connection reset"),
	} {
		if isMissingConfigurationSection(err) {
			t.Errorf("expected %v not to be treated as a missing section", err)
		}
	}
}

func TestUnreadableProvidersNote(t *testing.T) {
	if note := unreadableProvidersNote(nil); note != "" {
		t.Fatalf("expected no note, got %q", note)
	}
	expected := ". The settings of these providers couldn't be read, so they were not checked: Google Apps, Octopus ID"
	if note := unreadableProvidersNote([]string{"Octopus ID", "Google Apps"}); note != expected {
		t.Fatalf("expected %q, got %q", expected, note)
	}
}
