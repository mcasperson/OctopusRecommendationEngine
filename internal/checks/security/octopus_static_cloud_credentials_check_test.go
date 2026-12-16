package security

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/accounts"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestStaticCloudCredentialFinding(t *testing.T) {
	for _, tc := range []struct {
		accountType string
		// A fragment of the expected message, or empty if the account should not be reported
		expected string
		severity int
	}{
		{accountType: "AzureServicePrincipal", expected: "uses a client secret. Replace it with an Azure OpenID Connect account.", severity: checks.Info},
		{accountType: "AmazonWebServicesAccount", expected: "uses an access key. Replace it with an AWS OpenID Connect account.", severity: checks.Info},
		{accountType: "GoogleCloudAccount", expected: "uses a JSON key file. Replace it with a Google Cloud OpenID Connect account.", severity: checks.Info},
		{accountType: "AzureSubscription", expected: "uses a deprecated Azure management certificate.", severity: checks.Warning},
		// OpenID Connect accounts store no secret
		{accountType: "AzureOidc"},
		{accountType: "AmazonWebServicesOidcAccount"},
		{accountType: "GoogleCloudOidcAccount"},
		{accountType: "GenericOidcAccount"},
		// Not cloud accounts, so there is no OpenID Connect alternative
		{accountType: "UsernamePassword"},
		{accountType: "SshKeyPair"},
		{accountType: "Token"},
		// Account type names are matched exactly, as the Octopus Server sends them
		{accountType: "azureserviceprincipal"},
		{accountType: ""},
	} {
		t.Run(tc.accountType, func(t *testing.T) {
			finding, severity, ok := staticCloudCredentialFinding("Accounts-1", "Production", tc.accountType)
			message := finding.String()

			if tc.expected == "" {
				if ok {
					t.Fatalf("expected no finding, got %q", message)
				}
				return
			}

			if !ok {
				t.Fatalf("expected a finding containing %q, got none", tc.expected)
			}
			if !strings.HasPrefix(message, "Production: static-cloud-credential ") || !strings.Contains(message, tc.expected) {
				t.Fatalf("expected a message naming the account and containing %q, got %q", tc.expected, message)
			}
			if finding.SourceID != "Accounts-1" || finding.Value != tc.accountType {
				t.Fatalf("expected the account ID and account type in separate fields, got %+v", finding)
			}
			if severity != tc.severity {
				t.Fatalf("expected severity %d, got %d", tc.severity, severity)
			}
		})
	}
}

// TestStaticCloudCredentialsAccountDecoding checks that the account type and name the check reads are populated
// from an item in the /api/{spaceId}/accounts response.
func TestStaticCloudCredentialsAccountDecoding(t *testing.T) {
	item := `{
		"Id": "Accounts-1",
		"Name": "Legacy Azure",
		"AccountType": "AzureSubscription",
		"SpaceId": "Spaces-1",
		"SubscriptionNumber": "00000000-0000-0000-0000-000000000000"
	}`

	var account accounts.AccountResource
	if err := json.Unmarshal([]byte(item), &account); err != nil {
		t.Fatal(err)
	}

	_, severity, ok := staticCloudCredentialFinding(account.GetID(), account.GetName(), string(account.GetAccountType()))
	if !ok || severity != checks.Warning {
		t.Fatalf("expected the decoded account to be reported as a warning, got name %q type %q", account.GetName(), account.GetAccountType())
	}
}
