package sshca

import (
	"fmt"
	"strings"

	"github.com/certonid/certonid/utils"
	"github.com/spf13/viper"
)

// requestCertType mirrors the signer: every type other than host is a user certificate.
func requestCertType(req *CertificateRequest) string {
	if req.CertType == utils.HostCertType {
		return utils.HostCertType
	}
	return utils.UserCertType
}

func kmsAuthRequired() bool {
	return viper.GetBool("kmsauth.required")
}

// validateRequestPolicy applies the optional certificates.allowed_types and
// kmsauth.required settings. Both are off by default.
func validateRequestPolicy(req *CertificateRequest) error {
	certType := requestCertType(req)

	if allowed := viper.GetStringSlice("certificates.allowed_types"); len(allowed) > 0 {
		found := false
		for _, allowedType := range allowed {
			found = found || strings.EqualFold(strings.TrimSpace(allowedType), certType)
		}
		if !found {
			return fmt.Errorf("Certificate type %q is not allowed", certType)
		}
	}

	if kmsAuthRequired() {
		for _, key := range []string{"kmsauth.key_id", "kmsauth.service_id", "kmsauth.region"} {
			if strings.TrimSpace(viper.GetString(key)) == "" {
				return fmt.Errorf("kmsauth.required needs %s", key)
			}
		}
		// KMSAuth tokens authenticate users only.
		if certType != utils.UserCertType {
			return fmt.Errorf("kmsauth.required allows only user certificates")
		}
		// The token is bound to the exact username, the certificate to the trimmed one.
		if req.Username == "" || req.Username != strings.TrimSpace(req.Username) {
			return fmt.Errorf("kmsauth.required needs a username without surrounding whitespace")
		}
	}

	return nil
}
