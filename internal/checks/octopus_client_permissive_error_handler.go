package checks

import (
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
	"net/http"
	"strings"
)

// OctopusClientPermissiveErrorHandler treats almost every 400 HTTP error as a permissions error and returns
// a result at the Permission level.
type OctopusClientPermissiveErrorHandler struct {
}

func (o OctopusClientPermissiveErrorHandler) HandleError(id string, group string, err error) (OctopusCheckResult, error) {
	if o.ShouldContinue(err) {
		message := "You do not have permission to run the check: "
		if apiError, ok := err.(*core.APIError); ok && !isPermissionError(apiError) {
			message = "The check could not run because Octopus returned an error: "
		}

		return NewOctopusCheckResultImpl(
			message+err.Error(),
			id,
			"",
			Permission,
			group), nil
	}
	return nil, err
}

// ShouldContinue is used to determine if an error can be ignored. Permission errors are ignored: things like 404s
// are also treated as permission errors (we saw this a lot trying to get deployment processes). Interestingly we
// also saw a lot of StatusCode's set to 0, so this function also reads the error to work out what is going on.
//
// Errors that only affect one resource are ignored too, so a check can carry on with the others:
//   - Server errors (5xx), e.g. one project the server fails to load.
//   - A version-controlled project whose Git credential is restricted to other repositories.
//   - A version-controlled project whose files in Git refer to something Octopus doesn't have, e.g. a deleted
//     project's slug.
//   - A version-controlled project whose Git repository has no Octopus configuration on the branch being read,
//     e.g. "Octopus configuration not found in the ".octopus" directory of reference refs/heads/main".
func (o OctopusClientPermissiveErrorHandler) ShouldContinue(err error) bool {
	apiError, ok := err.(*core.APIError)
	if ok {
		return isPermissionError(apiError) ||
			isServerError(apiError) ||
			IsGitCredentialRestrictionError(apiError.ErrorMessage) ||
			IsGitReferenceMappingError(apiError.ErrorMessage) ||
			IsGitConfigurationNotFoundError(apiError)
	}
	return true
}

func isPermissionError(apiError *core.APIError) bool {
	return apiError.StatusCode == http.StatusUnauthorized ||
		apiError.StatusCode == http.StatusForbidden ||
		apiError.StatusCode == http.StatusNotFound ||
		strings.Index(strings.ToLower(apiError.ErrorMessage), "you do not have permission") != -1 ||
		strings.Index(strings.ToLower(apiError.ErrorMessage), "invalid username or password") != -1 ||
		strings.Index(strings.ToLower(apiError.ErrorMessage), "support for password authentication was removed") != -1
}

func isServerError(apiError *core.APIError) bool {
	return apiError.StatusCode >= http.StatusInternalServerError && apiError.StatusCode <= 599
}

// gitCredentialRestrictionLink is included in every error Octopus raises when a Git credential's repository
// restrictions don't allow the repository a project uses (see ReferenceRepositoryGitCredential in the Octopus
// Server source). For example:
//
//	The Git credential 'GitHub' can't be used for the Uri 'https://github.com/example/repo.git'
//	(see https://oc.to/GitCredentialRepositoryRestrictions for more details)
const gitCredentialRestrictionLink = "oc.to/gitcredentialrepositoryrestrictions"

// IsGitCredentialRestrictionError reports whether an Octopus API error message says a Git credential can't be used
// for a project's repository.
func IsGitCredentialRestrictionError(message string) bool {
	lower := strings.ToLower(message)
	return strings.Contains(lower, gitCredentialRestrictionLink) ||
		(strings.Contains(lower, "git credential") && strings.Contains(lower, "can't be used for the uri"))
}

// gitReferenceMappingPrefix starts every error Octopus raises when it can't convert the references in a
// version-controlled project's files, e.g. "Error mapping from slugs to IDs for deployment process". The other
// conversions are names to IDs, IDs to names, IDs to slugs and names to slugs (see TinyTypeMappingException in the
// Octopus Server source).
const gitReferenceMappingPrefix = "error mapping from "

// IsGitReferenceMappingError reports whether an Octopus API error message says the references in a
// version-controlled project's files could not be converted.
func IsGitReferenceMappingError(message string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(message)), gitReferenceMappingPrefix)
}

// gitConfigurationNotFoundMessage is raised when a version-controlled project is read from a Git ref that holds no
// Octopus configuration, e.g. an empty repository or a branch that doesn't contain the ".octopus" directory. The
// detail is usually in the API error's Errors list, with a generic ErrorMessage:
//
//	There was a problem with your request. [Octopus configuration not found in the ".octopus" directory of
//	reference refs/heads/main: The file 'schema_version.ocl' does not exist in the Git repository.]
const gitConfigurationNotFoundMessage = "octopus configuration not found in the"

// IsGitConfigurationNotFoundError reports whether an Octopus API error says a Git ref has no Octopus configuration.
func IsGitConfigurationNotFoundError(apiError *core.APIError) bool {
	if strings.Contains(strings.ToLower(apiError.ErrorMessage), gitConfigurationNotFoundMessage) {
		return true
	}
	for _, e := range apiError.Errors {
		if strings.Contains(strings.ToLower(e), gitConfigurationNotFoundMessage) {
			return true
		}
	}
	return false
}
