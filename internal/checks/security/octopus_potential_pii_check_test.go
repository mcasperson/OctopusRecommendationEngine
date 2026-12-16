package security

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

// All values below are made up. The card number is a well known test number, and the SSN is one the US Social
// Security Administration has published as invalid for real use.

func defaultPIIScanner(printValues bool) piiScanner {
	return newPIIScanner(0.5, []string{"DATE_TIME", "URL", "IP_ADDRESS"}, printValues)
}

func TestPIIScanVariableFindsPII(t *testing.T) {
	scanner := defaultPIIScanner(false)

	for _, tc := range []struct {
		name     string
		value    string
		expected []string
	}{
		{name: "Notify.Email", value: "ops-team@example.com", expected: []string{"v: EMAIL_ADDRESS"}},
		{name: "Support.Phone", value: "+1 415 555 0132", expected: []string{"v: PHONE_NUMBER"}},
		{name: "Customer.Card", value: "4111 1111 1111 1111", expected: []string{"v: CREDIT_CARD"}},
		{name: "Employee.SSN", value: "078-05-1120", expected: []string{"v: US_SSN"}},
		// Undelimited SSNs are still reported in variables. This one also passes the US bank routing number
		// checksum, so alcatraz reports both types.
		{name: "Employee.SSN", value: "078051120", expected: []string{"v: ABA_ROUTING", "v: US_SSN"}},
		{name: "Bank.Iban", value: "GB82 WEST 1234 5698 7654 32", expected: []string{"v: IBAN_CODE"}},
		// One message per type, sorted
		{name: "Contact", value: "jane.doe@example.com, card 4111111111111111", expected: []string{"v: CREDIT_CARD", "v: EMAIL_ADDRESS"}},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			messages := findingStrings(scanner.scanVariable("v", tc.name, tc.value))
			if !reflect.DeepEqual(messages, tc.expected) {
				t.Fatalf("expected %v, got %v", tc.expected, messages)
			}
		})
	}
}

func TestPIIScanVariableIgnoresNoise(t *testing.T) {
	scanner := defaultPIIScanner(false)

	for _, tc := range []struct{ name, value string }{
		// Ignored types
		{name: "Api.Url", value: "https://api.example.com/v1"},
		{name: "Database.Host", value: "10.0.4.17"},
		{name: "Release.Date", value: "2026-12-14"},
		// Values common in deployment configuration
		{name: "Octopus.Version", value: "2026.4.9031"},
		{name: "Azure.SubscriptionId", value: "3b1c2a9e-1111-4e2a-9c51-0d8e7f6a5b43"},
		{name: "Image", value: "ghcr.io/octopus/web:1.4.2"},
		{name: "Port", value: "8080"},
		// A bare 10 digit number scores 0.5 as a phone number, below the phone minimum
		{name: "Timeout", value: "1234567890"},
		// PII in the name, rather than the value, is not reported
		{name: "jane.doe@example.com", value: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if messages := findingStrings(scanner.scanVariable("v", tc.name, tc.value)); len(messages) != 0 {
				t.Fatalf("expected no findings for %s = %s, got %v", tc.name, tc.value, messages)
			}
		})
	}
}

func TestPIIScanLogReportsLines(t *testing.T) {
	scanner := defaultPIIScanner(false)

	log := strings.Join([]string{
		"10:22:01   Info     |   Deploying release 2026.12.14.203804 to Production",
		"10:22:02   Info     |   Build 4021 by jane.doe@example.com",
		"10:22:03   Info     |   Connecting to 10.0.4.17:5432",
		"10:22:04   Info     |   Uploaded 104857600 bytes",
		"10:22:05   Info     |   Started at 1765707721",
		"10:22:06   Info     |   Reviewed by jane.doe@example.com and john.smith@example.org",
		"10:22:07   Info     |   SSN 078-05-1120",
	}, "\n")

	messages := findingStrings(scanner.scanLog("log", log))

	// The byte count on line 4 passes the SSN checks, but undelimited SSNs are not reported in logs, and the
	// timestamp on line 5 scores too low as a phone number
	expected := []string{
		"log: EMAIL_ADDRESS (lines 2, 6)",
		"log: US_SSN (line 7)",
	}
	if !reflect.DeepEqual(messages, expected) {
		t.Fatalf("expected %v, got %v", expected, messages)
	}
}

func TestPIIScanLogLimitsExamples(t *testing.T) {
	scanner := defaultPIIScanner(false)

	lines := []string{}
	for i := 1; i <= 8; i++ {
		lines = append(lines, "Notifying user"+strconv.Itoa(i)+"@example.com")
	}

	messages := findingStrings(scanner.scanLog("log", strings.Join(lines, "\n")))

	expected := []string{"log: EMAIL_ADDRESS (lines 1, 2, 3, 4, 5 and 3 more)"}
	if !reflect.DeepEqual(messages, expected) {
		t.Fatalf("expected %v, got %v", expected, messages)
	}
}

func TestPIIPrintsValuesOnlyWhenAsked(t *testing.T) {
	const email = "ops-team@example.com"

	hidden := findingStrings(defaultPIIScanner(false).scanVariable("v", "Notify.Email", email))
	if len(hidden) != 1 || strings.Contains(hidden[0], email) {
		t.Fatalf("expected one finding without the value, got %v", hidden)
	}

	shown := findingStrings(defaultPIIScanner(true).scanVariable("v", "Notify.Email", email))
	expected := []string{`v: EMAIL_ADDRESS "ops-team@example.com"`}
	if !reflect.DeepEqual(shown, expected) {
		t.Fatalf("expected %v, got %v", expected, shown)
	}

	// Each distinct value is reported once, with the lines it appears on
	log := "by jane.doe@example.com\nby jane.doe@example.com\nby john.smith@example.org"
	shown = findingStrings(defaultPIIScanner(true).scanLog("log", log))
	expected = []string{
		`log: EMAIL_ADDRESS (lines 1, 2) "jane.doe@example.com"`,
		`log: EMAIL_ADDRESS (line 3) "john.smith@example.org"`,
	}
	if !reflect.DeepEqual(shown, expected) {
		t.Fatalf("expected %v, got %v", expected, shown)
	}
}

func TestPIIScannerSettings(t *testing.T) {
	// Ignored types are matched regardless of case and spacing
	scanner := newPIIScanner(0.5, []string{" email_address "}, false)
	if messages := findingStrings(scanner.scanVariable("v", "Notify.Email", "ops-team@example.com")); len(messages) != 0 {
		t.Fatalf("expected email addresses to be ignored, got %v", messages)
	}

	// A higher minimum score drops a bare email, which scores 0.5, but keeps a checksum-verified card number
	scanner = newPIIScanner(0.9, nil, false)
	if messages := findingStrings(scanner.scanVariable("v", "Contact", "jane.doe@example.com")); len(messages) != 0 {
		t.Fatalf("expected the bare email to score below 0.9, got %v", messages)
	}
	if messages := findingStrings(scanner.scanVariable("v", "Payment", "4111 1111 1111 1111")); len(messages) != 1 {
		t.Fatalf("expected the card number to be reported, got %v", messages)
	}

	// Ignoring every type is allowed, and finds nothing
	all := getPIIEngine().SupportedEntities("en")
	scanner = newPIIScanner(0, all, false)
	if messages := findingStrings(scanner.scanVariable("v", "Customer.Card", "4111 1111 1111 1111")); len(messages) != 0 {
		t.Fatalf("expected no findings when every type is ignored, got %v", messages)
	}
}

func TestLineNumber(t *testing.T) {
	text := "ab\ncd\n\nef"
	var lineStarts []int

	for offset, expected := range map[int]int{0: 1, 1: 1, 2: 1, 3: 2, 5: 2, 6: 3, 7: 4, 8: 4} {
		if line := lineNumber(text, &lineStarts, offset); line != expected {
			t.Fatalf("expected offset %d to be on line %d, got %d", offset, expected, line)
		}
	}
}

func TestIsPlausibleEmail(t *testing.T) {
	for _, tc := range []struct {
		text     string
		expected bool
	}{
		{text: "jane.doe@example.com", expected: true},
		{text: "ops-team@example.co.uk", expected: true},
		{text: "first.last+deploys@mail.example.io", expected: true},
		{text: "build-4021@ci.example.dev", expected: true},
		// Short hex is fine, only hash length runs are rejected
		{text: "a1b2c3d4@example.com", expected: true},
		// Package references seen in deployment logs
		{text: "Lcac3d04efd3a918704e3637b438335a63ffba59f@da39a3ee5e6b4b0d3255bfef95601890afd80709.zip", expected: false},
		{text: "https_github.com_OctopusSamples_OctoPetShop.git@O0.0.0.0.cac3d04efd3a918-da39a3e", expected: false},
		{text: "home/Octopus/Files/Feeds-1522/airflow@S7.13.2", expected: false},
		// Each rule on its own
		{text: "dir/user@example.com", expected: false},
		{text: `dir\user@example.com`, expected: false},
		{text: "user@example.c0m", expected: false},
		{text: "user@example.c", expected: false},
		{text: "user@d41d8cd98f00b204e9800998ecf8427e.example.com", expected: false},
		{text: "@example.com", expected: false},
		{text: "user@", expected: false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			if got := isPlausibleEmail(tc.text); got != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, got)
			}
		})
	}
}

// TestPIIScanLogIgnoresPackageReferences uses lines shaped like the deployment log lines that were reported as
// email addresses.
func TestPIIScanLogIgnoresPackageReferences(t *testing.T) {
	log := strings.Join([]string{
		"Found package Lcac3d04efd3a918704e3637b438335a63ffba59f@da39a3ee5e6b4b0d3255bfef95601890afd80709.zip in the cache",
		"Extracting https_github.com_OctopusSamples_OctoPetShop.git@O0.0.0.0.cac3d04efd3a918-da39a3e",
		"Package file: /home/Octopus/Files/Feeds-1522/airflow@S7.13.2.tgz",
		"Deployed by jane.doe@example.com",
	}, "\n")

	messages := findingStrings(defaultPIIScanner(true).scanLog("log", log))

	expected := []string{`log: EMAIL_ADDRESS (line 4) "jane.doe@example.com"`}
	if !reflect.DeepEqual(messages, expected) {
		t.Fatalf("expected %v, got %v", expected, messages)
	}
}

// TestPIIScanLogIgnoresServiceNowNumbers uses ServiceNow change numbers that were reported as Indian voter IDs.
func TestPIIScanLogIgnoresServiceNowNumbers(t *testing.T) {
	log := strings.Join([]string{
		"Creating change request CHG0030001",
		"Change request CHG6232025 approved",
		"Linked incident INC0010001 and problem PRB0040002",
		"Request REQ0012345 for requested item RITM0012345",
	}, "\n")

	if messages := findingStrings(defaultPIIScanner(true).scanLog("log", log)); len(messages) != 0 {
		t.Fatalf("expected ServiceNow numbers to be ignored, got %v", messages)
	}
}

// The allow list must only match a whole ServiceNow number, so other values are still reported.
func TestPIIServiceNowAllowListIsAnchored(t *testing.T) {
	pattern := regexp.MustCompile(serviceNowNumberPattern)

	for value, expected := range map[string]bool{
		"CHG0030001":     true,
		"RITM0012345":    true,
		"INC0010001234":  true,
		"ABC1234567":     false,
		"CHG003000":      false,
		"CHG0030001X":    false,
		"XCHG0030001":    false,
		"chg0030001":     false,
		"CHG0030001 now": false,
	} {
		if got := pattern.MatchString(value); got != expected {
			t.Errorf("expected the ServiceNow pattern to match %q: %v, got %v", value, expected, got)
		}
	}

	// A real voter ID is still reported
	messages := findingStrings(defaultPIIScanner(true).scanVariable("v", "Voter.Epic", "ABC1234567"))
	expected := []string{`v: IN_VOTER "ABC1234567"`}
	if !reflect.DeepEqual(messages, expected) {
		t.Fatalf("expected %v, got %v", expected, messages)
	}
}

// TestPIIFindingFields checks that the source, type, lines and value are reported in separate fields, which the
// JSON report relies on.
func TestPIIFindingFields(t *testing.T) {
	lines := []string{}
	for i := 1; i <= 7; i++ {
		lines = append(lines, "Notifying jane.doe@example.com")
	}
	log := strings.Join(lines, "\n")

	hidden := defaultPIIScanner(false).scanLog("Deployment log", log)
	expected := []checks.OctopusCheckFinding{{
		SourceDescription: "Deployment log",
		Type:              "EMAIL_ADDRESS",
		Lines:             []int{1, 2, 3, 4, 5, 6, 7},
	}}
	if !reflect.DeepEqual(hidden, expected) {
		t.Fatalf("expected %+v, got %+v", expected, hidden)
	}

	shown := defaultPIIScanner(true).scanLog("Deployment log", log)
	expected[0].Value = "jane.doe@example.com"
	if !reflect.DeepEqual(shown, expected) {
		t.Fatalf("expected %+v, got %+v", expected, shown)
	}

	// Variable values are a single line, so no lines are reported
	variable := defaultPIIScanner(false).scanVariable("Project \"Web\" variable \"Notify.Email\"", "Notify.Email", "ops-team@example.com")
	expected = []checks.OctopusCheckFinding{{SourceDescription: "Project \"Web\" variable \"Notify.Email\"", Type: "EMAIL_ADDRESS"}}
	if !reflect.DeepEqual(variable, expected) {
		t.Fatalf("expected %+v, got %+v", expected, variable)
	}
}
