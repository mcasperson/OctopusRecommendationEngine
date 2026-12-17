package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestUnscopedCertificateFinding(t *testing.T) {
	archived := "2026-01-02T03:04:05.000+00:00"
	replacedBy := "Certificates-9"
	empty := ""

	finding, ok := unscopedCertificateFinding(certificateSummary{Id: "Certificates-1", Name: "Production TLS", SubjectCommonName: "www.example.com"}, 3)
	expected := checks.OctopusCheckFinding{
		SourceID:          "Certificates-1",
		SourceDescription: "Production TLS",
		Type:              "unscoped-certificate",
		Value:             "www.example.com",
		Details:           "Available in all 3 environments in the space",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// Empty archived and replaced values mean the certificate is current
	if _, ok := unscopedCertificateFinding(certificateSummary{Id: "Certificates-2", Archived: &empty, ReplacedBy: &empty}, 3); !ok {
		t.Fatal("expected a current certificate with empty archived and replaced values to be reported")
	}

	for name, certificate := range map[string]certificateSummary{
		"restricted to an environment": {Id: "Certificates-3", EnvironmentIds: []string{"Environments-1"}},
		"archived":                     {Id: "Certificates-4", Archived: &archived},
		"replaced by a newer one":      {Id: "Certificates-5", ReplacedBy: &replacedBy},
	} {
		if _, ok := unscopedCertificateFinding(certificate, 3); ok {
			t.Errorf("expected a certificate that is %s not to be reported", name)
		}
	}
}

// TestUnscopedCertificatesDecoding checks the field names against a certificate shaped like the Octopus Server's
// /api/{space}/certificates/all response.
func TestUnscopedCertificatesDecoding(t *testing.T) {
	response := `[{
		"Id": "Certificates-1",
		"Name": "Production TLS",
		"SubjectCommonName": "www.example.com",
		"Thumbprint": "ABC123",
		"NotAfter": "2027-01-01T00:00:00.000+00:00",
		"EnvironmentIds": [],
		"Archived": null,
		"ReplacedBy": null,
		"Password": {"HasValue": true, "NewValue": null},
		"CertificateData": {"HasValue": true, "NewValue": null}
	}]`

	var certificates []certificateSummary
	if err := json.Unmarshal([]byte(response), &certificates); err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 1 || certificates[0].Id != "Certificates-1" || certificates[0].SubjectCommonName != "www.example.com" ||
		len(certificates[0].EnvironmentIds) != 0 || certificates[0].Archived != nil || certificates[0].ReplacedBy != nil {
		t.Fatalf("unexpected certificates %+v", certificates)
	}
}
