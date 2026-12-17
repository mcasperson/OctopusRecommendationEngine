package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestOAuthRedirectAllowlistFinding(t *testing.T) {
	finding, ok := oauthRedirectAllowlistFinding(authorizationServerValues{IsRedirectUriAllowlistEnabled: false})
	expected := checks.OctopusCheckFinding{
		SourceID:          "authorization-server",
		SourceDescription: "Authorization Server settings",
		Type:              "oauth-redirect-allowlist-disabled",
		Details:           "IsRedirectUriAllowlistEnabled is turned off",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	if _, ok := oauthRedirectAllowlistFinding(authorizationServerValues{IsRedirectUriAllowlistEnabled: true}); ok {
		t.Error("expected an enforced allowlist not to be reported")
	}
}

func TestAuthorizationServerValuesDecoding(t *testing.T) {
	var values authorizationServerValues
	if err := json.Unmarshal([]byte(`{"IsRedirectUriAllowlistEnabled": true, "AllowLoopbackRedirectUris": true, "AllowedRedirectUriIdnHosts": ["example.com"]}`), &values); err != nil {
		t.Fatal(err)
	}
	if !values.IsRedirectUriAllowlistEnabled {
		t.Fatalf("unexpected values %+v", values)
	}
}

func TestSha1TentacleCertificatesFinding(t *testing.T) {
	finding, ok := sha1TentacleCertificatesFinding(machinesValues{AllowSha1Certificates: true})
	expected := checks.OctopusCheckFinding{
		SourceID:          "machines",
		SourceDescription: "Machines settings",
		Type:              "sha1-tentacle-certificates-allowed",
		Details:           "AllowSha1Certificates is turned on",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	if _, ok := sha1TentacleCertificatesFinding(machinesValues{AllowSha1Certificates: false}); ok {
		t.Error("expected SHA-1 certificates that aren't allowed not to be reported")
	}
}

func TestMachinesValuesDecoding(t *testing.T) {
	var values machinesValues
	if err := json.Unmarshal([]byte(`{"AllowSha1Certificates": true}`), &values); err != nil {
		t.Fatal(err)
	}
	if !values.AllowSha1Certificates {
		t.Fatalf("unexpected values %+v", values)
	}
}
