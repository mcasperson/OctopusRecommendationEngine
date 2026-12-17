package security

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

// These are the example regular expressions documented on the OctoLintScriptRegex wiki page. Keep them in sync.
const (
	// disabledTlsChecksRegex finds scripts that turn off TLS certificate checks.
	disabledTlsChecksRegex = `(?i)\bcurl\b.*\s(?-i:-[a-zA-Z]*k[a-zA-Z]*)\b|--insecure\b|--no-check-certificate|-SkipCertificateCheck|ServerCertificateValidationCallback\s*=|verify\s*=\s*false\b|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*\S?0|sslVerify(\s*=\s*|\s+)false|GIT_SSL_NO_VERIFY|--insecure-skip-tls-verify`

	// httpDownloadAndRunRegex finds scripts that download code over HTTP and run it.
	httpDownloadAndRunRegex = `(?i)\b(curl|wget)\b[^|]*http://[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z|da)?sh\b.*[$<]\(\s*(curl|wget)\b[^)]*http://|\b(iex|Invoke-Expression)\b.*http://|http://.*\|\s*(iex|Invoke-Expression)\b`

	// downloadAndRunRegex also finds scripts that download code over HTTPS and run it.
	downloadAndRunRegex = `(?i)\b(curl|wget)\b[^|]*https?://[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z|da)?sh\b.*[$<]\(\s*(curl|wget)\b[^)]*https?://|\b(iex|Invoke-Expression)\b.*https?://|https?://.*\|\s*(iex|Invoke-Expression)\b`
)

func TestDisabledTlsChecksRegex(t *testing.T) {
	regex := regexp.MustCompile(disabledTlsChecksRegex)

	for _, line := range []string{
		`curl -k https://internal.example.com/api`,
		`curl -sSLk https://internal.example.com/install.sh -o install.sh`,
		`curl --insecure https://internal.example.com`,
		`wget --no-check-certificate https://internal.example.com/file.zip`,
		`Invoke-RestMethod -Uri $uri -SkipCertificateCheck`,
		`[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}`,
		`requests.get(url, verify=False)`,
		`ctx = ssl._create_unverified_context()`,
		`export NODE_TLS_REJECT_UNAUTHORIZED=0`,
		`process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`,
		`git config --global http.sslVerify false`,
		`git -c http.sslVerify=false clone https://git.example.com/repo.git`,
		`export GIT_SSL_NO_VERIFY=true`,
		`kubectl --insecure-skip-tls-verify get pods`,
		`helm upgrade --install app ./chart --insecure-skip-tls-verify`,
	} {
		if !regex.MatchString(line) {
			t.Errorf("expected a match for %q", line)
		}
	}

	for _, line := range []string{
		`curl -sSL https://example.com/install.sh -o install.sh`,
		`curl --cacert ca.pem https://internal.example.com`,
		`curl -K curl.config`,
		`curl -H "X-Api-Key: $KEY" https://example.com`,
		`Invoke-RestMethod -Uri $uri`,
		`requests.get(url, verify="/etc/ssl/ca.pem")`,
		`git config --global http.sslVerify true`,
		`kubectl get pods`,
	} {
		if regex.MatchString(line) {
			t.Errorf("expected no match for %q", line)
		}
	}
}

func TestHttpDownloadAndRunRegex(t *testing.T) {
	regex := regexp.MustCompile(httpDownloadAndRunRegex)
	httpsRegex := regexp.MustCompile(downloadAndRunRegex)

	httpLines := []string{
		`curl -sSL http://example.com/install.sh | bash`,
		`curl http://example.com/install.sh | sudo sh`,
		`wget -qO- http://example.com/install.sh | sh`,
		`bash -c "$(curl -fsSL http://example.com/install.sh)"`,
		`bash <(curl -s http://example.com/install.sh)`,
		`iex (iwr http://example.com/install.ps1 -UseBasicParsing)`,
		`Invoke-Expression ((New-Object Net.WebClient).DownloadString("http://example.com/install.ps1"))`,
		`iwr http://example.com/install.ps1 | iex`,
	}
	httpsLines := []string{
		`curl -sSL https://example.com/install.sh | bash`,
		`iex ((New-Object System.Net.WebClient).DownloadString("https://chocolatey.org/install.ps1"))`,
	}
	safeLines := []string{
		`curl -sSL http://example.com/file.zip -o file.zip`,
		`curl -sSL https://example.com/data.json | jq .version`,
		`wget http://example.com/file.zip`,
		`Invoke-WebRequest -Uri http://example.com/file.zip -OutFile file.zip`,
		`iex $command`,
	}

	for _, line := range httpLines {
		if !regex.MatchString(line) {
			t.Errorf("expected the HTTP regex to match %q", line)
		}
		if !httpsRegex.MatchString(line) {
			t.Errorf("expected the HTTP or HTTPS regex to match %q", line)
		}
	}

	for _, line := range httpsLines {
		if regex.MatchString(line) {
			t.Errorf("expected the HTTP regex not to match %q", line)
		}
		if !httpsRegex.MatchString(line) {
			t.Errorf("expected the HTTP or HTTPS regex to match %q", line)
		}
	}

	for _, line := range safeLines {
		if regex.MatchString(line) || httpsRegex.MatchString(line) {
			t.Errorf("expected no match for %q", line)
		}
	}
}

// combinedExampleRegex is the documented regular expression that checks for both, with the second (?i) removed
// because the first applies to all of it.
const combinedExampleRegex = `(?i)\bcurl\b.*\s(?-i:-[a-zA-Z]*k[a-zA-Z]*)\b|--insecure\b|--no-check-certificate|-SkipCertificateCheck|ServerCertificateValidationCallback\s*=|verify\s*=\s*false\b|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*\S?0|sslVerify(\s*=\s*|\s+)false|GIT_SSL_NO_VERIFY|--insecure-skip-tls-verify|\b(curl|wget)\b[^|]*http://[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z|da)?sh\b.*[$<]\(\s*(curl|wget)\b[^)]*http://|\b(iex|Invoke-Expression)\b.*http://|http://.*\|\s*(iex|Invoke-Expression)\b`

func TestCombinedExampleRegex(t *testing.T) {
	if combinedExampleRegex != disabledTlsChecksRegex+"|"+strings.TrimPrefix(httpDownloadAndRunRegex, "(?i)") {
		t.Fatal("the combined example should be the two examples joined with |")
	}

	combined := regexp.MustCompile(combinedExampleRegex)
	tls := regexp.MustCompile(disabledTlsChecksRegex)
	http := regexp.MustCompile(httpDownloadAndRunRegex)

	// The combined regular expression matches exactly what either of the examples matches, including case insensitively
	for _, line := range []string{
		`curl -k https://example.com`,
		`CURL --INSECURE https://example.com`,
		`curl http://example.com/install.sh | bash`,
		`IWR HTTP://example.com/install.ps1 | IEX`,
		`curl -K curl.config`,
		`curl -sSL https://example.com/install.sh | bash`,
		`echo hello`,
	} {
		if combined.MatchString(line) != (tls.MatchString(line) || http.MatchString(line)) {
			t.Errorf("the combined regex disagrees with the examples for %q", line)
		}
	}
}

func TestScriptRegexFindings(t *testing.T) {
	regex := regexp.MustCompile(disabledTlsChecksRegex)
	script := "#!/bin/bash\r\n" +
		"set -e\r\n" +
		"curl -k https://internal.example.com/health\r\n" +
		"echo done\r\n" +
		"git -c http.sslVerify=false clone https://git.example.com/repo.git\r\n"

	findings := scriptRegexFindings(regex, `Project "Web" step "Deploy"`, "Projects-1", script)
	expected := []checks.OctopusCheckFinding{
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Deploy"`,
			Type:              "script-regex-match",
			Value:             "curl -k",
			Lines:             []int{3},
		},
		{
			SourceID:          "Projects-1",
			SourceDescription: `Project "Web" step "Deploy"`,
			Type:              "script-regex-match",
			Value:             "sslVerify=false",
			Lines:             []int{5},
		},
	}
	if !reflect.DeepEqual(findings, expected) {
		t.Fatalf("expected %+v, got %+v", expected, findings)
	}
}

func TestScriptRegexFindingsTruncatesLongMatches(t *testing.T) {
	regex := regexp.MustCompile(`x+`)
	long := make([]byte, maxScriptMatchLength+50)
	for i := range long {
		long[i] = 'x'
	}

	findings := scriptRegexFindings(regex, "location", "id", string(long))
	if len(findings) != 1 || len(findings[0].Value) != maxScriptMatchLength+len("...") {
		t.Fatalf("unexpected findings %+v", findings)
	}
}
