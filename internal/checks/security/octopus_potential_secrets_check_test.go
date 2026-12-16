package security

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// fakeGitHubToken is built at runtime so secret scanners don't flag this source file. It is not a real token.
var fakeGitHubToken = "ghp_" + "aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5"

func getScanners(t *testing.T) (*scan.Scanner, *scan.Scanner) {
	logScanner, variableScanner, err := getSecretScanners()
	if err != nil {
		t.Fatal(err)
	}
	return logScanner, variableScanner
}

func TestScanForSecretsFindsTokenWithoutRevealingIt(t *testing.T) {
	_, variableScanner := getScanners(t)

	messages := findingStrings(scanForSecrets(variableScanner, "Project \"Web\" variable \"GitHubToken\"", "GitHubToken = "+fakeGitHubToken, false))

	if len(messages) == 0 {
		t.Fatal("expected the GitHub token to be found")
	}

	for _, m := range messages {
		if !strings.HasPrefix(m, "Project \"Web\" variable \"GitHubToken\": ") {
			t.Fatalf("expected the message to name the variable, got %q", m)
		}
		if strings.Contains(m, fakeGitHubToken) || strings.Contains(m, fakeGitHubToken[4:]) {
			t.Fatalf("the message must not contain the secret, got %q", m)
		}
	}
}

func TestScanForSecretsPrintsValuesOnlyWhenAsked(t *testing.T) {
	logScanner, variableScanner := getScanners(t)

	const password = "qzvmtrplkwxnb7@3"

	hidden := findingStrings(scanForSecrets(variableScanner, "test", "Secret = "+password, false))
	if len(hidden) == 0 {
		t.Fatal("expected the password to be found")
	}
	for _, m := range hidden {
		if strings.Contains(m, password) {
			t.Fatalf("the value must not be printed by default, got %q", m)
		}
	}

	shown := findingStrings(scanForSecrets(variableScanner, "test", "Secret = "+password, true))
	if len(shown) == 0 || !strings.HasSuffix(shown[0], " \""+password+"\"") {
		t.Fatalf("expected the message to end with the quoted value, got %v", shown)
	}

	// Values from logs are printed too, still on one line with the line number
	log := "10:00:01   Info     |   Starting deployment\n" +
		"10:00:02   Verbose  |   Using token " + fakeGitHubToken + "\n"
	shown = findingStrings(scanForSecrets(logScanner, "Deployment log", log, true))
	if len(shown) == 0 || !strings.Contains(shown[0], "(line 2) \""+fakeGitHubToken+"\"") {
		t.Fatalf("expected the message to include the line number and the quoted token, got %v", shown)
	}
}

func TestScanForSecretsReportsLogLine(t *testing.T) {
	logScanner, _ := getScanners(t)

	log := "10:00:01   Info     |   Starting deployment\n" +
		"10:00:02   Verbose  |   Using token " + fakeGitHubToken + "\n" +
		"10:00:03   Info     |   Deployment complete\n"

	messages := findingStrings(scanForSecrets(logScanner, "Deployment log", log, false))

	if len(messages) == 0 {
		t.Fatal("expected the GitHub token to be found")
	}

	if !strings.Contains(messages[0], "(line 2)") {
		t.Fatalf("expected the message to report line 2, got %q", messages[0])
	}
}

// Values with symbols such as "@" are missed by the default generic API key rule, so the
// octopus-secret-named-variable rule has to catch them based on the variable name.
func TestScanForSecretsFindsPasswordLikeValuesInCredentialNamedVariables(t *testing.T) {
	_, variableScanner := getScanners(t)

	for _, content := range []string{
		"Secret = qzvmtrplkwxnb7@3",
		"Database.Password = Xq7#vR2!mK9$pL4w",
		"ApiKey = r8!Tq2@zLm4#",
		"Octopus.Token = hv9$Pq2&Lx7*",
		// Short, low entropy credentials that the generic API key rule filters out
		"creds = kq7-zmvb2xw",
		"Database.Creds = kq7-zmvb2xw",
	} {
		messages := findingStrings(scanForSecrets(variableScanner, "test", content, false))
		if len(messages) == 0 {
			t.Fatalf("expected a finding for %q", content)
		}
	}
}

func TestScanForSecretsIgnoresOrdinaryValues(t *testing.T) {
	_, variableScanner := getScanners(t)

	for _, content := range []string{
		"Environment = Production",
		"DatabaseHost = db.example.com",
		"Replicas = 3",
		"Password = ********",
		// References to other variables, not secrets
		"Secret = #{Project.Database.Password}",
		"ApiKey = #{Octopus.Action[Get Key].Output.Key}",
		// Names that describe a secret rather than hold one
		"SecretName = my-k8s-app-secret",
		"Token.Url = https://login.example.com/oauth2/token",
		"ApiKeyId = 8f14e45fceea167a",
		"Database.Creds.Username = svc-octopus-deployer",
		"Git.Credential.User = octopus-ci-bot1",
		// Low entropy or placeholder values
		"Secret = changeme",
		"Password = aaaaaaaaaaaa",
	} {
		if messages := findingStrings(scanForSecrets(variableScanner, "test", content, false)); len(messages) != 0 {
			t.Fatalf("expected no findings for %q, got %v", content, messages)
		}
	}
}

// The variable-only rule must not run against deployment logs, where lines are not "Name = Value" pairs.
func TestLogScannerDoesNotUseVariableRule(t *testing.T) {
	logScanner, _ := getScanners(t)

	for _, f := range logScanner.ScanString("Secret = qzvmtrplkwxnb7@3") {
		if f.RuleID == secretNamedVariableRule.ID {
			t.Fatalf("the log scanner should not include the %s rule", secretNamedVariableRule.ID)
		}
	}
}

var secretNamedVariablePattern = regexp.MustCompile(secretNamedVariableRegex)

// TestSecretNamedVariableRegexMatches covers each credential word the regex accepts in a variable name, and
// checks that the captured group is exactly the value. These tests exercise the regex only; the rule's filter,
// which discards low entropy values, references and the like, is covered by the scanner tests above.
func TestSecretNamedVariableRegexMatches(t *testing.T) {
	const value = "qzvmtrplkwxnb7@3"

	for _, name := range []string{
		// Each credential word
		"Secret",
		"Token",
		"Password",
		"Passwd",
		"Pwd",
		"ApiKey",
		"Api_Key",
		"Api-Key",
		"Api.Key",
		"AccessKey",
		"Access_Key",
		"PrivateKey",
		"Private.Key",
		"Api Key",
		"Access Key",
		"Private Key",
		"Cred",
		"Creds",
		"Credential",
		"Credentials",
		// Case does not matter
		"SECRET",
		"secret",
		"apikey",
		// The word can be anywhere in the name
		"Database.Password",
		"Octopus.Token.Value",
		"MyClientSecretValue",
		"Project[Web].Creds",
		"Azure Storage Access Key",
	} {
		content := name + " = " + value

		match := secretNamedVariablePattern.FindStringSubmatch(content)
		if match == nil {
			t.Errorf("expected %q to match", content)
			continue
		}
		if match[1] != value {
			t.Errorf("expected %q to capture %q, got %q", content, value, match[1])
		}
		if !containsRuleKeyword(content) {
			t.Errorf("%q matches the regex but contains none of the rule keywords, so the scanner would skip it", content)
		}
	}
}

// TestSecretNamedVariableRegexValueBounds checks the length and character limits on the captured value.
func TestSecretNamedVariableRegexValueBounds(t *testing.T) {
	for _, tc := range []struct {
		value   string
		matches bool
	}{
		{value: strings.Repeat("a", 7), matches: false},
		{value: strings.Repeat("a", 8), matches: true},
		{value: strings.Repeat("a", 250), matches: true},
		{value: strings.Repeat("a", 251), matches: false},
		// Symbols are allowed, unlike the generic API key rule
		{value: `!@#$%^&*()+[]{}|;:',.<>?/~` + "`", matches: true},
		// Whitespace is not
		{value: "correct horse battery staple", matches: false},
		{value: "abcd\tefgh", matches: false},
		{value: "abcd\r\nefgh", matches: false},
	} {
		content := "Secret = " + tc.value
		if got := secretNamedVariablePattern.MatchString(content); got != tc.matches {
			t.Errorf("expected match=%v for a %d character value %q, got %v", tc.matches, len(tc.value), tc.value, got)
		}
	}
}

func TestSecretNamedVariableRegexDoesNotMatch(t *testing.T) {
	for _, content := range []string{
		// No credential word in the name
		"Environment = qzvmtrplkwxnb7@3",
		"Database.Host = qzvmtrplkwxnb7@3",
		// A credential word in the value but not the name
		"Environment = mysecretvalue1",
		"Description = token-qzvmtrplkwxnb7",
		// Words that only look similar
		"Pass = qzvmtrplkwxnb7@3",
		"Key = qzvmtrplkwxnb7@3",
		"Access = qzvmtrplkwxnb7@3",
		"ApiUrlKey = qzvmtrplkwxnb7@3",
		// Fragments not in the "Name = Value" form produced by scanVariable
		"Secret=qzvmtrplkwxnb7@3",
		"Secret: qzvmtrplkwxnb7@3",
		"Secret qzvmtrplkwxnb7@3",
		// Values spanning lines, or followed by more text
		"Secret = qzvmtrplkwxnb7@3\n",
		"Secret = qzvm\ntrplkwxnb7@3",
		"Secret = qzvmtrplkwxnb7@3 extra",
		// A credential word on a different line from the assignment
		"Secret\nEnvironment = qzvmtrplkwxnb7@3",
	} {
		if secretNamedVariablePattern.MatchString(content) {
			t.Errorf("expected %q not to match", content)
		}
	}
}

// containsRuleKeyword reports whether content contains one of the rule's keywords, which the scanner compares
// case-insensitively.
func containsRuleKeyword(content string) bool {
	lower := strings.ToLower(content)
	for _, keyword := range secretNamedVariableRule.Keywords {
		if strings.Contains(lower, strings.ToLower(keyword)) {
			return true
		}
	}
	return false
}

// findingStrings returns the text form of each finding, as the plain text report shows it.
func findingStrings(findings []checks.OctopusCheckFinding) []string {
	result := make([]string, len(findings))
	for i, f := range findings {
		result[i] = f.String()
	}
	return result
}

// TestScanForSecretsFindingFields checks that the source, type, line and value are reported in separate fields,
// which the JSON report relies on.
func TestScanForSecretsFindingFields(t *testing.T) {
	logScanner, _ := getScanners(t)

	log := "10:00:01   Info     |   Starting deployment\n" +
		"10:00:02   Verbose  |   Using token " + fakeGitHubToken + "\n"

	hidden := scanForSecrets(logScanner, "Deployment log", log, false)
	if len(hidden) == 0 {
		t.Fatal("expected the GitHub token to be found")
	}
	if hidden[0].SourceDescription != "Deployment log" || hidden[0].Type == "" || !reflect.DeepEqual(hidden[0].Lines, []int{2}) || hidden[0].Value != "" {
		t.Fatalf("expected the source, a type and line 2 without the value, got %+v", hidden[0])
	}

	shown := scanForSecrets(logScanner, "Deployment log", log, true)
	if len(shown) == 0 || shown[0].Value != fakeGitHubToken {
		t.Fatalf("expected the value to be set when printing values, got %+v", shown)
	}

	// Variable values are a single line, so no line is reported
	_, variableScanner := getScanners(t)
	variable := scanForSecrets(variableScanner, "Project \"Web\" variable \"GitHubToken\"", "GitHubToken = "+fakeGitHubToken, false)
	if len(variable) == 0 || len(variable[0].Lines) != 0 {
		t.Fatalf("expected a finding without lines for a variable, got %+v", variable)
	}
}
